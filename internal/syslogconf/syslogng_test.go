package syslogconf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/store"
)

// This test runs the generated configuration in a real syslog-ng. It is
// skipped where syslog-ng is not installed.

const (
	udpPort    = 15140
	tcpPort    = 15150
	tlsPort    = 16514
	targetPort = 19990
)

// testPKI writes a CA and a certificate for 127.0.0.1.
func testPKI(t *testing.T, dir string) Certificates {
	t.Helper()
	write := func(name, kind string, der []byte) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	issue := func(name string, template, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, signer = template, key
		}
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return certificate, key, write(name+".pem", "CERTIFICATE", der), write(name+".key", "PRIVATE KEY", keyDER)
	}
	ca, caKey, caFile, _ := issue("ca", &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	_, _, certFile, keyFile := issue("host", &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}, ca, caKey)
	return Certificates{ServerCert: certFile, ServerKey: keyFile, ClientCert: certFile, ClientKey: keyFile,
		SourcesCA: caFile, TargetsCA: caFile, SystemCA: caFile}
}

func tlsConfig(t *testing.T, certs Certificates) *tls.Config {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certs.ServerCert, certs.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(certs.SourcesCA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
}

// received collects what the target gets.
type received struct {
	mu   sync.Mutex
	data strings.Builder
}

func (r *received) serve(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			buffer := make([]byte, 64<<10)
			for {
				n, err := connection.Read(buffer)
				r.mu.Lock()
				r.data.Write(buffer[:n])
				r.mu.Unlock()
				if err != nil {
					return
				}
			}
		}()
	}
}

func (r *received) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.data.String()
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatalf("timeout: %s", what)
}

func TestGeneratedConfigurationInSyslogNG(t *testing.T) {
	binary, err := exec.LookPath("syslog-ng")
	if err != nil {
		t.Skip("syslog-ng is not installed")
	}
	dir := t.TempDir()
	certs := testPKI(t, dir)
	journalFile := filepath.Join(dir, "events.log")
	layout := Layout{ConfFile: filepath.Join(dir, "sysloggate.conf"), ListDir: dir}
	options := Options{Journal: journalFile, JournalOwner: "root", JournalGroup: "root", BufferDir: dir, MaxConnections: 50,
		RejectedRate: 100, UnknownRate: 3, Certificates: certs}
	listeners := []store.Listener{
		{ID: 1, Transport: store.TransportUDP, Address: "127.0.0.1", Port: udpPort, Framing: store.FramingNewline},
		{ID: 2, Transport: store.TransportTCP, Address: "127.0.0.1", Port: tcpPort, Framing: store.FramingNewline},
		{ID: 3, Transport: store.TransportTLS, Address: "127.0.0.1", Port: tlsPort, Framing: store.FramingOctet, ClientCert: true},
	}
	targets := []store.Target{{ID: 1, Host: "127.0.0.1", Port: targetPort, Transport: store.TransportTLS, OwnCA: true, ClientCert: true, BufferMB: 10},
		// The certificate of the server is not valid for this name.
		{ID: 2, Host: "localhost", Port: targetPort, Transport: store.TransportTLS, OwnCA: true, ClientCert: true}}

	target := &received{}
	server, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), tlsConfig(t, certs))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go target.serve(server)

	main := filepath.Join(dir, "syslog-ng.conf")
	if err := os.WriteFile(main, []byte("@version: 3.35\n@include \""+layout.ConfFile+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	install := func(unit store.Unit) {
		t.Helper()
		files, err := Render(store.Policy{Listeners: listeners, Targets: targets, Units: []store.Unit{unit}}, layout, options)
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(name, content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if output, err := exec.Command(binary, "--syntax-only", "-f", main).CombinedOutput(); err != nil {
			t.Fatalf("configuration rejected: %v\n%s\n%s", err, output, files[layout.ConfFile])
		}
	}
	control := filepath.Join(dir, "control")
	unit := store.Unit{Key: "g1", Mode: store.ModeRFC5424, MaxSize: 1024, RateLimit: 1000, AllListeners: true, Addresses: []string{"127.0.0.1"}}
	install(unit)
	process := exec.Command(binary, "-F", "-f", main, "--persist-file", filepath.Join(dir, "persist"), "--control", control,
		"--pidfile", filepath.Join(dir, "pid"))
	process.Stderr, process.Stdout = os.Stderr, os.Stderr
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		process.Process.Signal(os.Interrupt)
		process.Wait()
	}()

	offset := 0
	// entries returns the journal lines since the last call once there are n.
	entries := func(n int) []store.Message {
		t.Helper()
		var messages []store.Message
		eventually(t, fmt.Sprintf("%d journal lines", n), func() bool {
			content, err := os.ReadFile(journalFile)
			if err != nil {
				return false
			}
			lines := strings.Split(string(content), "\n")
			lines = lines[:len(lines)-1] // empty, or a line still being written
			if len(lines)-offset < n {
				return false
			}
			for _, line := range lines[offset:] {
				message, err := journal.Parse(line)
				if err != nil {
					t.Fatalf("%q: %v", line, err)
				}
				messages = append(messages, message)
			}
			offset = len(lines)
			return true
		})
		return messages
	}
	send := func(payload string) {
		t.Helper()
		connection, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if _, err := io.WriteString(connection, payload); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(payload string, verdict store.Verdict, reason string) store.Message {
		t.Helper()
		send(payload)
		message := entries(1)[0]
		if message.Verdict != verdict || message.Reason != reason {
			t.Errorf("%q: %s/%s, want %s/%s", payload[:min(len(payload), 60)], message.Verdict, message.Reason, verdict, reason)
		}
		return message
	}
	reload := func(unit store.Unit) {
		t.Helper()
		install(unit)
		if output, err := exec.Command("syslog-ng-ctl", "reload", "--control", control).CombinedOutput(); err != nil {
			t.Fatalf("reload: %v %s", err, output)
		}
		time.Sleep(500 * time.Millisecond)
	}
	eventually(t, "start of syslog-ng", func() bool { _, err := os.Stat(control); return err == nil })
	time.Sleep(500 * time.Millisecond)

	const valid = "<34>1 2026-12-13T10:00:00.123Z host1 app 12 ID1 [x@1 a=\"b\"] hello \x1b[31mred\x00 \xc2\x9bend"
	const legacy = "<34>Oct 11 22:14:15 mymachine su[7]: legacy text"
	const forti = `<189>date=2026-12-13 time=10:00:00 devname="fw" type=traffic`

	// Strict RFC 5424: control characters are replaced, the origin is added.
	if m := expect(valid, store.VerdictAccepted, ""); m.Facility != 4 || m.Severity != 2 || m.Host != "host1" || m.Program != "app" ||
		m.Text != "hello  [31mred   end" || m.ListenerID != 1 {
		t.Errorf("accepted message = %+v", m)
	}
	eventually(t, "message at the target", func() bool { return strings.Contains(target.text(), `hello  [31mred   end`) })
	if !strings.Contains(target.text(), `[origin ip="127.0.0.1"]`) || !strings.Contains(target.text(), `[x@1 a="b"]`) {
		t.Errorf("target got %q", target.text())
	}
	expect(legacy, store.VerdictDiscarded, journal.ReasonIsRFC3164)
	expect(forti, store.VerdictDiscarded, journal.ReasonNotRFC5424)
	expect("<34>1 broken", store.VerdictDiscarded, journal.ReasonBadHeader)
	expect("<192>1 - - - - - - x", store.VerdictDiscarded, journal.ReasonBadPriority)
	expect("no priority", store.VerdictDiscarded, journal.ReasonNoPriority)
	if m := expect("<34>1 - - - - - - "+strings.Repeat("A", 3000), store.VerdictDiscarded, journal.ReasonTooLarge); m.Size != 3018 || len(m.Text) != JournalTextBytes {
		t.Errorf("too large: size %d, text %d", m.Size, len(m.Text))
	}

	// TLS with a client certificate and octet counting.
	connection, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort), tlsConfig(t, certs))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(connection, "%d %s", len(valid), valid)
	if m := entries(1)[0]; !m.Accepted() || m.ListenerID != 3 {
		t.Errorf("over TLS = %+v", m)
	}
	connection.Close()

	// A listener the group may not use.
	unit.Mode, unit.AllListeners, unit.Listeners = store.ModeRFC3164, false, []int64{1}
	reload(unit)
	expect(legacy, store.VerdictAccepted, "")
	expect(valid, store.VerdictDiscarded, journal.ReasonIsRFC5424)
	expect("<34>Oct 11 22:14:15 su[7]: no host", store.VerdictDiscarded, journal.ReasonNotRFC3164)
	plain, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(plain, legacy+"\n")
	if m := entries(1)[0]; m.Verdict != store.VerdictListener || m.ListenerID != 2 {
		t.Errorf("other listener = %+v", m)
	}
	plain.Close()

	// Tolerant: anything with a valid priority, completed where necessary.
	unit.Mode, unit.AllListeners, unit.Listeners, unit.RateLimit = store.ModeTolerant, true, nil, 5
	reload(unit)
	if m := expect(forti, store.VerdictAccepted, ""); !strings.HasPrefix(m.Text, "date=2026-12-13") || m.Facility != 23 {
		t.Errorf("FortiGate message = %+v", m)
	}
	if m := expect("<189>45: *Mar  1 18:46:11.123: %SYS-5-CONFIG_I: Configured", store.VerdictAccepted, ""); m.Program != "%SYS-5-CONFIG_I" {
		t.Errorf("Cisco message = %+v", m)
	}
	// syslogd of OpenBSD sends no host name without its option -h.
	if m := expect("<13>Dec 13 19:38:27 sysadm: lolkj", store.VerdictAccepted, ""); m.Host != "127.0.0.1" || m.Program != "sysadm" || m.Text != "lolkj" {
		t.Errorf("message without host name = %+v", m)
	}
	expect("<999>x", store.VerdictDiscarded, journal.ReasonBadPriority)

	// Messages above the rate limit are not forwarded and not discarded.
	time.Sleep(1100 * time.Millisecond)
	for range 50 {
		send(legacy)
	}
	time.Sleep(500 * time.Millisecond)
	counts := map[store.Verdict]int{}
	for _, m := range entries(6) {
		counts[m.Verdict]++
	}
	if counts[store.VerdictAccepted] != 5 || counts[store.VerdictLimited] != 1 || len(counts) != 2 {
		t.Errorf("rate limit: %v", counts)
	}

	// The counters of syslog-ng tell which target got the messages: the
	// first one did, the second one refuses the connection.
	db, err := store.Open(t.Context(), filepath.Join(dir, "delivery.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, target := range targets {
		target.Name, target.Enabled = fmt.Sprint("target ", target.ID), true
		if _, err := db.Q().CreateTarget(t.Context(), target); err != nil {
			t.Fatal(err)
		}
	}
	forwarded := expect(legacy, store.VerdictAccepted, "")
	if _, err := db.Q().InsertMessage(t.Context(), forwarded); err != nil {
		t.Fatal(err)
	}
	if err := db.Q().SetLatestAccepted(t.Context(), forwarded.Time); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	tracker := delivery.NewTracker(db, func(context.Context) (map[int64]store.TargetStats, error) {
		output, err := exec.Command("syslog-ng-ctl", "stats", "--control", control).Output()
		return parseStats(string(output)), err
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)), time.Now)
	if err := tracker.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	overview, err := delivery.Load(t.Context(), db.Q(), time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if groups := fmt.Sprint(overview.Groups(forwarded)); groups != "[{sent [target 1]} {waiting [target 2]}]" {
		t.Errorf("delivery = %s of %+v", groups, forwarded)
	}

	// Selected targets: the first one gets warnings only, the second one
	// belongs to another group. The journal names the targets of a message.
	unit.GroupID, unit.RateLimit = 1, 100
	targets[0].MinSeverity, targets[1].Groups = "warning", []int64{2}
	reload(unit)
	for severity, want := range map[int]string{0: "1", 4: "1", 5: "", 7: ""} {
		text := fmt.Sprintf("selection %d", severity)
		m := expect(fmt.Sprintf("<%d>Oct 11 22:14:15 mymachine su[7]: %s", 32+severity, text), store.VerdictAccepted, "")
		if store.FormatIDs(m.Targets) != want || m.Targets == nil {
			t.Errorf("severity %d: targets %v, want %q", severity, m.Targets, want)
		}
		if want != "" {
			eventually(t, text, func() bool { return strings.Contains(target.text(), text) })
		}
	}
	time.Sleep(time.Second)
	if got := target.text(); strings.Contains(got, "selection 5") || strings.Contains(got, "selection 7") {
		t.Error("the target gets messages below its severity")
	}

	// Without an approval the source is unknown; the journal is limited.
	unit.Addresses = []string{"192.0.2.1"}
	reload(unit)
	for range 20 {
		send(valid)
	}
	time.Sleep(500 * time.Millisecond)
	unknown := entries(3)
	if len(unknown) != 3 || unknown[0].Verdict != store.VerdictUnknown || !strings.HasPrefix(unknown[0].Text, "<34>1 2026") {
		t.Errorf("unknown source: %d lines, %+v", len(unknown), unknown[0])
	}

	output, err := exec.Command("syslog-ng-ctl", "stats", "--control", control).Output()
	if err != nil {
		t.Fatal(err)
	}
	stats := parseStats(string(output))
	if stats[1].Written == 0 || stats[1].Dropped != 0 {
		t.Errorf("target statistics = %+v", stats[1])
	}
	if stats[2].Written != 0 || stats[2].Queued == 0 {
		t.Errorf("statistics of the target with the wrong name = %+v", stats[2])
	}
}
