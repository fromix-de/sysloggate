package report

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
	core "github.com/fromix-de/libgate/report"
	corestore "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/systemdoc"
	"github.com/fromix-de/sysloggate/internal/locales"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

var now = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

// newReport builds the report of a system with a strict group that may use
// one of two listeners, and a source whose approval has ended.
func newReport(t *testing.T) Report {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	q := db.Q()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	group, err := q.CreateGroup(ctx, "Servers", "Linux", now)
	must(err)
	must(q.SetGroupPolicy(ctx, group, store.GroupPolicy{Mode: store.ModeRFC5424, MaxSize: 8192, RateLimit: 500}))
	_, err = q.ApproveSource(ctx, store.Approval{Address: "192.0.2.5", Alias: "web01", GroupID: group, By: "admin", At: now})
	must(err)
	_, err = q.ApproveSource(ctx, store.Approval{Address: "192.0.2.6", Alias: "old01", GroupID: group, By: "admin", At: now.Add(-48 * time.Hour),
		ExpiresAt: now.Add(-time.Hour)})
	must(err)
	_, err = q.CreateListener(ctx, store.Listener{Name: "Plain", Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514,
		Framing: store.FramingNewline, Enabled: true})
	must(err)
	secure, err := q.CreateListener(ctx, store.Listener{Name: "Secure", Transport: store.TransportTLS, Address: "0.0.0.0", Port: 6514,
		Framing: store.FramingOctet, ClientCert: true, Enabled: true})
	must(err)
	must(q.SetGroupListeners(ctx, group, []int64{secure}))
	_, err = q.CreateTarget(ctx, store.Target{Name: "SIEM", Host: "siem.example.com", Port: 6514, Transport: store.TransportTLS, OwnCA: true,
		BufferMB: 64, Enabled: true})
	must(err)
	must(q.AddAudit(ctx, corestore.AuditEntry{Time: now.Add(-time.Hour), Username: "admin", Action: "target.create"}))
	must(q.AddAudit(ctx, corestore.AuditEntry{Time: now, Username: "admin", Action: "settings.update"}))
	report, err := Build(ctx, q, now)
	must(err)
	return report
}

func TestBuild(t *testing.T) {
	report := newReport(t)
	if len(report.Sources) != 1 || report.Sources[0].Alias != "web01" {
		t.Errorf("sources = %+v", report.Sources)
	}
	group := report.Groups[0]
	if group.Sources != 1 || len(group.Listeners) != 1 || group.Listeners[0].Name != "Secure" {
		t.Errorf("group = %+v", group)
	}
	if !report.LastChange.Equal(now.Add(-time.Hour)) {
		t.Errorf("last change = %s", report.LastChange)
	}
}

func TestWriteListsAllSections(t *testing.T) {
	report := newReport(t)
	report.CertificatesKnown = true
	report.Certificates = tlscert.Status{Slots: map[tlscert.Slot]tlscert.SlotStatus{
		tlscert.Server: {Found: true, Cert: &cert.Certificate{Subject: "CN=log01", NotBefore: now, NotAfter: now.AddDate(1, 0, 0), Fingerprint: "AB:CD"}},
	}}
	catalog, err := locales.Load("", "en")
	if err != nil {
		t.Fatal(err)
	}
	meta := core.Meta{Product: "syslogGate", Version: "1.0.0", Hostname: "log01", GeneratedBy: "auditor", GeneratedAt: now, Location: time.UTC}
	for language, title := range map[string]string{"en": "(6.1  Approved configuration)", "de": "(6.1  Freigegebene Konfiguration)"} {
		var out bytes.Buffer
		document := systemdoc.Document{ID: "DOK-1", Contributions: []systemdoc.Contribution{{Parts: []systemdoc.Part{
			{Chapter: systemdoc.Function, Write: func(w *systemdoc.Writer) { Write(w, report) }}}}}}
		if err := systemdoc.Render(&out, document, meta, Palette, catalog.Translator(language)); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{title, "(log01)", "(Servers)", "(web01)", "(192.0.2.5)", "(Secure)", "(SIEM)", "(CN=log01)"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: report misses %q", language, want)
			}
		}
		if strings.Contains(out.String(), "old01") {
			t.Errorf("%s: report lists an ended approval", language)
		}
	}
}
