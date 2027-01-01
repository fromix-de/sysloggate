// Package notify supplies the events of syslogGate for the daily summary.
package notify

import (
	"context"
	"strings"
	"time"

	coreanomaly "github.com/fromix-de/libgate/anomaly"
	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/notify"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/anomaly"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Source implements the source of the core's notification service.
type Source struct {
	Store *store.Store
	Live  *settings.Live
}

// Indicators evaluates the anomaly indicators for the window that ends at
// end.
func (s Source) Indicators(ctx context.Context, end time.Time) ([]coreanomaly.Indicator, error) {
	return anomaly.Load(ctx, s.Store.Q(), s.Live.Values().Anomalies, end, s.Live.Location())
}

// DescribeHost explains why the indicator key flagged host.
func (Source) DescribeHost(t i18n.Translator, key string, host coreanomaly.Host) string {
	return anomaly.Describe(t, key, host.Detail)
}

// CertificateDetail is the detail of store.EventCertExpiry: the certificate
// and the end of its validity.
func CertificateDetail(name string, notAfter time.Time) string {
	return name + " " + notAfter.UTC().Format(time.RFC3339)
}

// DescribeEvent returns the text of a system event.
func (Source) DescribeEvent(t i18n.Translator, event core.SystemEvent, formatTime func(time.Time) string) string {
	key := "notify.text." + event.Kind
	if event.Kind == store.EventCertExpiry {
		name, date, _ := strings.Cut(event.Detail, " ")
		if notAfter, err := time.Parse(time.RFC3339, date); err == nil {
			return t.T(key, t.T("tls.slot."+name), formatTime(notAfter))
		}
	}
	if event.Kind == store.EventTarget {
		state, name := delivery.ParseDetail(event.Detail)
		return t.T(key, name, t.T("target.problem."+string(state)))
	}
	return t.T(key, event.Detail)
}

// Example returns one anomaly and one system event.
func (Source) Example(end time.Time) ([]notify.Finding, []core.SystemEvent) {
	return []notify.Finding{{Key: anomaly.RateSpike, Host: coreanomaly.Host{Address: "192.0.2.23",
			Name: "srv-backup", Detail: []string{"14800", "1210.0"}}}},
		[]core.SystemEvent{{Kind: store.EventSyslogConfig, Detail: "syslog-ng --syntax-only: Error parsing source",
			FirstAt: end.Add(-9 * time.Hour), LastAt: end.Add(-8 * time.Hour), Count: 2}}
}
