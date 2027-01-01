// Package tlscert manages the certificates of the TLS listeners and targets.
// Their keys must never be readable by the web interface; everything that
// touches them runs in the certificate helper (see package certhelper), which
// the web interface calls through Service.
package tlscert

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"time"

	"github.com/fromix-de/libgate/cert"
)

// Slot is a certificate with its own key.
type Slot string

const (
	// Server is presented by the TLS listeners.
	Server Slot = "server"
	// Client is presented to targets that require a certificate.
	Client Slot = "client"
)

// Slots lists the certificates in display order.
var Slots = []Slot{Server, Client}

// usage is the extended key usage a certificate of the slot needs.
func (s Slot) usage() (x509.ExtKeyUsage, bool) {
	switch s {
	case Server:
		return x509.ExtKeyUsageServerAuth, true
	case Client:
		return x509.ExtKeyUsageClientAuth, true
	}
	return 0, false
}

// Bundle is a file with trusted CA certificates.
type Bundle string

const (
	// Sources checks the certificates of senders.
	Sources Bundle = "sources"
	// Targets checks the certificates of targets with an own CA.
	Targets Bundle = "targets"
)

// Bundles lists the CA bundles in display order.
var Bundles = []Bundle{Sources, Targets}

func (b Bundle) valid() bool { return b == Sources || b == Targets }

// Files are the paths of the certificates below a directory.
type Files struct{ Dir string }

// Certificate returns certificate and key file of a slot.
func (f Files) Certificate(slot Slot) (certFile, keyFile string) {
	return path.Join(f.Dir, string(slot)+".pem"), path.Join(f.Dir, string(slot)+".key")
}

// Bundle returns the file of a CA bundle.
func (f Files) Bundle(bundle Bundle) string { return path.Join(f.Dir, string(bundle)+"-ca.pem") }

// pending are key and CSR of a slot that wait for the certificate.
func (f Files) pending(slot Slot) cert.PendingFiles {
	return cert.PendingFiles{Key: path.Join(f.Dir, string(slot)+".pending.key"), CSR: path.Join(f.Dir, string(slot)+".pending.csr")}
}

// SlotStatus describes a certificate.
type SlotStatus struct {
	// Found is true when certificate and key could be read.
	Found   bool              `json:"found"`
	Cert    *cert.Certificate `json:"cert,omitempty"`
	Pending *cert.Pending     `json:"pending,omitempty"`
	Problem string            `json:"problem,omitempty"`
}

// ExpiresWithin reports whether the certificate expires before now + warn.
func (s SlotStatus) ExpiresWithin(now time.Time, warn time.Duration) bool {
	return s.Found && s.Cert.NotAfter.Before(now.Add(warn))
}

// BundleStatus describes a CA bundle.
type BundleStatus struct {
	Found        bool               `json:"found"`
	Certificates []cert.Certificate `json:"certificates,omitempty"`
	Problem      string             `json:"problem,omitempty"`
}

// Status describes all certificates.
type Status struct {
	Slots     map[Slot]SlotStatus     `json:"slots"`
	Bundles   map[Bundle]BundleStatus `json:"bundles"`
	CheckedAt time.Time               `json:"checked_at"`
}

// Missing errors name what a listener or target needs before it can be used.
var (
	ErrNoServerCertificate = errors.New("a TLS listener needs the server certificate")
	ErrNoClientCertificate = errors.New("a target needs the client certificate")
	ErrNoSourcesCA         = errors.New("a TLS listener needs the CA of the senders")
	ErrNoTargetsCA         = errors.New("a target needs the CA of the targets")
)

// Needs lists the certificates a configuration refers to.
type Needs struct{ Server, Client, SourcesCA, TargetsCA bool }

// Check returns an error for every needed certificate that is missing. An
// expired certificate is not an error: syslog-ng keeps working, and the
// other side decides.
func (s Status) Check(needs Needs) error {
	var errs []error
	if needs.Server && !s.Slots[Server].Found {
		errs = append(errs, ErrNoServerCertificate)
	}
	if needs.Client && !s.Slots[Client].Found {
		errs = append(errs, ErrNoClientCertificate)
	}
	if needs.SourcesCA && !s.Bundles[Sources].Found {
		errs = append(errs, ErrNoSourcesCA)
	}
	if needs.TargetsCA && !s.Bundles[Targets].Found {
		errs = append(errs, ErrNoTargetsCA)
	}
	return errors.Join(errs...)
}

// Reasons to reject an uploaded CA bundle.
var (
	ErrBundleContent = errors.New("the file contains something else than certificates")
	ErrBundleNotCA   = errors.New("the file contains a certificate that is not a CA certificate")
	ErrBundleCount   = errors.New("the file contains no or too many PEM certificates")
)

// maxBundleCertificates limits an uploaded CA bundle.
const maxBundleCertificates = 20

// parseBundle checks an uploaded CA bundle and returns the certificates and
// the file to write. Only valid CA certificates are accepted.
func parseBundle(upload []byte, now time.Time) ([]cert.Certificate, []byte, error) {
	var certificates []cert.Certificate
	var clean []byte
	for rest := upload; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("%w: %q", ErrBundleContent, block.Type)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrBundleContent, err)
		}
		if !parsed.IsCA || !parsed.BasicConstraintsValid {
			return nil, nil, fmt.Errorf("%w: %s", ErrBundleNotCA, parsed.Subject)
		}
		encoded := pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})
		description, _, err := cert.Inspect(encoded, nil, now)
		if err != nil {
			return nil, nil, err
		}
		certificates = append(certificates, *description)
		clean = append(clean, encoded...)
	}
	if len(certificates) == 0 || len(certificates) > maxBundleCertificates {
		return nil, nil, ErrBundleCount
	}
	return certificates, clean, nil
}

// CSRRequest are the values of a new key with its CSR.
type CSRRequest struct {
	Slot         Slot         `json:"slot"`
	CommonName   string       `json:"common_name"`
	Organization string       `json:"organization"`
	DNSNames     []string     `json:"dns_names"`
	Addresses    []netip.Addr `json:"addresses"`
	KeyType      string       `json:"key_type"`
}

func (r CSRRequest) host() cert.WebCSRRequest {
	return cert.WebCSRRequest{CommonName: r.CommonName, Organization: r.Organization, DNSNames: r.DNSNames,
		Addresses: r.Addresses, KeyType: r.KeyType}
}

// Validate checks the request.
func (r CSRRequest) Validate() error {
	if _, ok := r.Slot.usage(); !ok {
		return fmt.Errorf("unknown certificate %q", r.Slot)
	}
	return r.host().Validate()
}

// installRequest is the signed certificate of a slot.
type installRequest struct {
	Slot        Slot   `json:"slot"`
	Certificate string `json:"certificate"`
}

// discardRequest removes the pending key and CSR of a slot.
type discardRequest struct {
	Slot Slot `json:"slot"`
}

// trustRequest replaces a CA bundle.
type trustRequest struct {
	Bundle       Bundle `json:"bundle"`
	Certificates string `json:"certificates"`
}
