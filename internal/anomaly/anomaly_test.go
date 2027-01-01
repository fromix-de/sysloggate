package anomaly

import (
	"slices"
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

var now = time.Date(2026, 12, 13, 12, 30, 0, 0, time.UTC)

func source(id int64, address string, lastSeen time.Duration) store.Source {
	return store.Source{ID: id, Address: address, LastSeenAt: now.Add(-lastSeen), Active: true,
		ApprovedAt: now.AddDate(0, -2, 0)}
}

func hosts(t *testing.T, in Input, cfg settings.Anomalies, key string) []Host {
	t.Helper()
	for _, indicator := range Compute(in, cfg) {
		if indicator.Key == key {
			return indicator.Hosts
		}
	}
	t.Fatalf("indicator %s missing", key)
	return nil
}

// input has a source with ten days of history, active from 8 to 9, and one
// that was approved recently and has no history.
func input() Input {
	in := Input{Now: now, Location: time.UTC, Sources: []store.Source{source(1, "203.0.113.1", time.Hour), source(2, "203.0.113.2", time.Hour)},
		Listeners:      []store.Listener{{ID: 5, Transport: store.TransportTCP, Address: "192.0.2.1", Port: 601}},
		AcceptedBefore: map[string]int64{"203.0.113.1": 700}, DiscardedBefore: map[string]int64{},
		ClassesBefore: []store.SourceClass{{Address: "203.0.113.1", Facility: 3, Severity: 6}}}
	for day := 2; day <= 11; day++ {
		in.HoursBefore = append(in.HoursBefore, store.ActiveHour{Address: "203.0.113.1",
			Hour: time.Date(2026, 12, 13-day, 8, 0, 0, 0, time.UTC)})
	}
	return in
}

func row(address string, hour int, verdict store.Verdict, class store.Class, messages int64) store.SourceHour {
	return store.SourceHour{Hour: time.Date(2026, 12, 13, hour, 0, 0, 0, time.UTC), Address: address, ListenerID: 5, Verdict: verdict,
		Facility: class.Facility, Severity: class.Severity, Messages: messages}
}

var daemonInfo, authCrit = store.Class{Facility: 3, Severity: 6}, store.Class{Facility: 4, Severity: 2}

func TestRateSpikeNeedsHabits(t *testing.T) {
	in, cfg := input(), settings.DefaultAnomalies()
	in.Recent = []store.SourceHour{row("203.0.113.1", 8, store.VerdictAccepted, daemonInfo, 5000),
		row("203.0.113.2", 8, store.VerdictAccepted, daemonInfo, 90000), row("198.51.100.9", 8, store.VerdictAccepted, daemonInfo, 90000)}
	found := hosts(t, in, cfg, RateSpike)
	if len(found) != 1 || found[0].Address != "203.0.113.1" || !slices.Equal(found[0].Detail, []string{"5000", "100.0"}) {
		t.Errorf("rate spike = %+v", found)
	}
	in.Recent[0].Messages = 400
	if found := hosts(t, in, cfg, RateSpike); len(found) != 0 {
		t.Errorf("below the factor = %+v", found)
	}
	cfg.RateSpike.Enabled = false
	in.Recent[0].Messages = 5000
	if found := hosts(t, in, cfg, RateSpike); len(found) != 0 {
		t.Errorf("disabled indicator = %+v", found)
	}
}

func TestDiscardsClassesHoursAndListeners(t *testing.T) {
	in, cfg := input(), settings.DefaultAnomalies()
	unparsed := store.Class{Facility: store.Unparsed, Severity: store.Unparsed}
	in.Recent = []store.SourceHour{
		row("203.0.113.2", 8, store.VerdictDiscarded, unparsed, 25),
		row("203.0.113.1", 8, store.VerdictAccepted, authCrit, 6),
		row("203.0.113.1", 3, store.VerdictAccepted, daemonInfo, 12),
		row("203.0.113.1", 4, store.VerdictAccepted, daemonInfo, 2),
		row("203.0.113.1", 8, store.VerdictListener, unparsed, 3),
	}
	for key, want := range map[string]struct {
		address string
		detail  []string
	}{
		DiscardRise:      {"203.0.113.2", []string{"25", "0.0"}},
		UnusualClass:     {"203.0.113.1", []string{"6", "auth.crit"}},
		UnusualHour:      {"203.0.113.1", []string{"03:00–04:00"}},
		BlockedListeners: {"203.0.113.1", []string{"3", "tcp 192.0.2.1:601"}},
	} {
		if found := hosts(t, in, cfg, key); len(found) != 1 || found[0].Address != want.address || !slices.Equal(found[0].Detail, want.detail) {
			t.Errorf("%s = %+v, want %+v", key, found, want)
		}
	}
}

func TestSilentHosts(t *testing.T) {
	in := input()
	ended := source(3, "203.0.113.3", 100*time.Hour)
	ended.Active = false
	fresh := source(4, "203.0.113.4", 100*time.Hour)
	fresh.ApprovedAt = now.Add(-time.Hour)
	in.Sources = append(in.Sources, ended, fresh, source(5, "203.0.113.5", 30*time.Hour))
	found := hosts(t, in, settings.DefaultAnomalies(), SilentHosts)
	if len(found) != 1 || found[0].Address != "203.0.113.5" || found[0].Detail[0] != "30" {
		t.Errorf("silent = %+v", found)
	}
}
