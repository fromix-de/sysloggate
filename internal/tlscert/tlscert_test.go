package tlscert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
)

// testService connects a Service with a helper in a temporary directory.
func testService(t *testing.T) (*Service, Files) {
	t.Helper()
	files := Files{Dir: filepath.ToSlash(t.TempDir())}
	return NewService(func(_ context.Context, args []string, stdin []byte) ([]byte, error) {
		var out bytes.Buffer
		err := helper{files: files, now: time.Now(), uid: -1, gid: -1}.answer(args[len(args)-1], bytes.NewReader(stdin), &out)
		return out.Bytes(), err
	}, "/etc/config.yaml"), files
}

// sign issues a certificate for csrPEM with a new CA.
func sign(t *testing.T, csrPEM string, usage x509.ExtKeyUsage) (certificate, ca []byte) {
	t.Helper()
	caPEM, caKeyPEM, err := cert.NewCA(cert.CARequest{CommonName: "Test CA", KeyType: cert.KeyTypes[0], ValidityYears: 1}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	authority, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: csr.Subject, DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(240 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, template, authority, csr.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM
}

func TestCertificateLifecycle(t *testing.T) {
	ctx := context.Background()
	service, files := testService(t)
	status, err := service.Status(ctx)
	if err != nil || status.Slots[Server].Found || !errors.Is(status.Check(Needs{Server: true}), ErrNoServerCertificate) {
		t.Fatalf("empty status = %+v, %v", status, err)
	}
	if err := service.CreateCSR(ctx, CSRRequest{Slot: Server, CommonName: "log.example.com", DNSNames: []string{"log.example.com"}, KeyType: cert.KeyTypes[0]}); err != nil {
		t.Fatal(err)
	}
	status, err = service.Status(ctx)
	if err != nil || status.Slots[Server].Pending == nil || status.Slots[Client].Pending != nil {
		t.Fatalf("status after the CSR = %+v, %v", status, err)
	}
	csr := status.Slots[Server].Pending.CSR
	wrongUsage, _ := sign(t, csr, x509.ExtKeyUsageClientAuth)
	if err := service.Install(ctx, Server, wrongUsage); err == nil {
		t.Error("a client certificate was installed for the listeners")
	}
	certificate, ca := sign(t, csr, x509.ExtKeyUsageServerAuth)
	if err := service.Install(ctx, Server, certificate); err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	for want, upload := range map[error][]byte{ErrBundleNotCA: certificate, ErrBundleContent: append(key, ca...), ErrBundleCount: []byte("text")} {
		if err := service.Trust(ctx, Sources, upload); !errors.Is(err, want) {
			t.Errorf("rejected CA bundle: %v, want %v", err, want)
		}
	}
	if err := service.Trust(ctx, Sources, ca); err != nil {
		t.Fatal(err)
	}
	status, err = service.Status(ctx)
	slot := status.Slots[Server]
	if err != nil || !slot.Found || slot.Pending != nil || status.Check(Needs{Server: true, SourcesCA: true}) != nil ||
		slot.ExpiresWithin(time.Now(), 24*time.Hour) || !slot.ExpiresWithin(time.Now(), 30*24*time.Hour) {
		t.Fatalf("status after the installation = %+v, %v", status, err)
	}
	answer, err := json.Marshal(status)
	if err != nil || strings.Contains(string(answer), "PRIVATE KEY") {
		t.Errorf("the status contains a private key or cannot be encoded: %v", err)
	}

	// A key that does not belong to the certificate makes it unusable.
	_, keyFile := files.Certificate(Server)
	if err := errors.Join(os.Remove(keyFile), os.WriteFile(keyFile, []byte("broken"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if status, err = service.Refresh(ctx); err != nil || status.Slots[Server].Found || status.Slots[Server].Problem == "" {
		t.Errorf("status with a broken key = %+v, %v", status.Slots[Server], err)
	}
}

func TestHelperRefusesUnknownNames(t *testing.T) {
	ctx := context.Background()
	service, files := testService(t)
	if service.Discard(ctx, "../../etc/passwd") == nil || service.Trust(ctx, "../x", nil) == nil || service.Install(ctx, "x", nil) == nil {
		t.Error("an unknown name was accepted")
	}
	if err := service.CreateCSR(ctx, CSRRequest{Slot: Client, CommonName: "gate", KeyType: cert.KeyTypes[0], DNSNames: []string{"gate.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := service.Discard(ctx, Client); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(files.Dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("files left: %v, %v", entries, err)
	}
}
