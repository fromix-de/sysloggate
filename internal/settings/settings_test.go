package settings

import (
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/config"
)

func TestSettingsFileRoundTrip(t *testing.T) {
	cfg := config.Defaults()
	cfg.SettingsFile = filepath.Join(t.TempDir(), "settings.yaml")
	live, created, err := Format.Load(cfg)
	if err != nil || !created {
		t.Fatalf("Load = %v, created %v", err, created)
	}
	values := live.Values()
	if err := values.Validate(cfg, nil); err != nil {
		t.Fatal(err)
	}
	values.Anomalies.SilentHosts.Hours = 48
	values.Messages.KeepAccepted = KeepNone
	data, err := Format.Encode(values)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Format.Decode(data, FromConfig(cfg))
	if err != nil || decoded.Anomalies != values.Anomalies || decoded.Messages != values.Messages {
		t.Fatalf("decoded = %+v, %v", decoded.Anomalies, err)
	}
	if _, err := Format.Decode([]byte("syslog_ng:\n  binary: /tmp/x\n"), values); err == nil {
		t.Error("a system value was accepted in the settings file")
	}
}

func TestKeepAccepted(t *testing.T) {
	const day = 24 * time.Hour
	for keep, want := range map[KeepAccepted]time.Duration{KeepNone: 0, KeepHour: time.Hour, KeepDay: day, KeepWeek: 5 * day, KeepAsRejected: 5 * day} {
		if got := keep.Duration(5 * day); got != want || (Messages{KeepAccepted: keep}).Validate() != nil {
			t.Errorf("%s: %v, want %v", keep, got, want)
		}
	}
	if (Messages{KeepAccepted: "2h"}).Validate() == nil {
		t.Error("unknown retention accepted")
	}
}

func TestAnomalyLimits(t *testing.T) {
	for name, change := range map[string]func(*Anomalies){
		"factor":       func(a *Anomalies) { a.RateSpike.Factor = 0.5 },
		"not a number": func(a *Anomalies) { a.DiscardRise.Factor = math.NaN() },
		"days":         func(a *Anomalies) { a.UnusualHour.BaselineDays = 91 },
		"hours":        func(a *Anomalies) { a.SilentHosts.Hours = 0 },
	} {
		anomalies := DefaultAnomalies()
		change(&anomalies)
		if anomalies.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
