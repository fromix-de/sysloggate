package notify

import (
	"slices"
	"strings"
	"testing"
	"time"

	coresettings "github.com/fromix-de/libgate/settings"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/anomaly"
	"github.com/fromix-de/sysloggate/internal/locales"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

func TestEventKeysMatchTheirSources(t *testing.T) {
	sources := append([]string{coresettings.EventNewHosts}, anomaly.Keys...)
	sources = append(sources, store.EventCertExpiry, store.EventSyslogConfig, store.EventCertHelper, store.EventTarget, store.EventFirewall, store.EventBackup, core.EventUpdate, core.EventSystem, core.EventLogHost, core.EventPair)
	slices.Sort(sources)
	events := slices.Sorted(slices.Values(settings.NotifyEvents))
	if !slices.Equal(sources, events) {
		t.Errorf("settings.NotifyEvents = %v, sources = %v", events, sources)
	}
}

// TestDescriptions checks the texts of an indicator and of every system
// event in the language of the e-mail.
func TestDescriptions(t *testing.T) {
	catalog, err := locales.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	translator := catalog.Translator("de")
	findings, _ := Source{}.Example(time.Now())
	if got := (Source{}).DescribeHost(translator, findings[0].Key, findings[0].Host); got != "14800 Nachrichten in 24 Std., sonst Ø 1210,0 pro Tag" {
		t.Errorf("host = %q", got)
	}
	formatTime := func(t time.Time) string { return t.Format(time.DateOnly) }
	for event, want := range map[core.SystemEvent]string{
		{Kind: store.EventSyslogConfig, Detail: "x"}:                                                                       "syslog-ng hat die Konfiguration abgelehnt oder nicht geladen (x)",
		{Kind: store.EventCertHelper, Detail: "timeout"}:                                                                   "Zertifikats-Helfer antwortet nicht (timeout)",
		{Kind: store.EventTarget, Detail: "waiting SIEM Berlin"}:                                                           "Ziel SIEM Berlin: Nachrichten warten im Puffer",
		{Kind: store.EventBackup, Detail: "disk full"}:                                                                     "Nächtliche Sicherung fehlgeschlagen (disk full)",
		{Kind: store.EventCertExpiry, Detail: CertificateDetail("server", time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))}: "Serverzertifikat läuft am 2026-12-24 ab",
	} {
		if got := (Source{}).DescribeEvent(translator, event, formatTime); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want %q", event.Kind, got, want)
		}
	}
}
