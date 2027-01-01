// Package jobs contains periodic maintenance tasks.
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/fromix-de/libgate/alarm"
	corenotify "github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/sysloggate/internal/notify"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// CheckCertificates reads the certificate status and reports a failed helper
// call and certificates that expire within warnDays.
func CheckCertificates(certs *tlscert.Service, db *store.Store, warnDays func() int, board *corenotify.Board) func(context.Context) error {
	return func(ctx context.Context) error {
		now := time.Now()
		var list []alarm.Alarm
		status, err := certs.Refresh(ctx)
		if err != nil {
			list = append(list, alarm.Alarm{Event: store.EventCertHelper, Detail: err.Error()})
		} else {
			warn := time.Duration(warnDays()) * 24 * time.Hour
			for _, slot := range tlscert.Slots {
				if state := status.Slots[slot]; state.ExpiresWithin(now, warn) {
					list = append(list, alarm.Alarm{Event: store.EventCertExpiry, Key: string(slot),
						Detail: notify.CertificateDetail(string(slot), state.Cert.NotAfter)})
				}
			}
		}
		return errors.Join(err, board.Report(ctx, db.Q().Queries, now, list))
	}
}
