// Package ingest stores the messages of the journal of syslog-ng, updates the
// sources and publishes live updates.
package ingest

import (
	"context"
	"log/slog"
	"time"

	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	core "github.com/fromix-de/libgate/ingest"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/store"
)

// View is a message enriched with information about its source. Its ID is 0
// when it is not stored.
type View struct {
	store.Message
	// SourceID is 0 for an unknown source.
	SourceID   int64
	SourceName string
}

// New returns the journal of cfg. keepAccepted reports whether accepted
// messages are stored; otherwise they are only counted and shown live.
func New(cfg config.Config, db *store.Store, broker *events.Broker[[]View], ptr *dnsptr.Worker, keepAccepted func() bool,
	logger *slog.Logger) *core.Log[store.Queries, store.Message, View] {
	return &core.Log[store.Queries, store.Message, View]{
		Path: cfg.SyslogNG.Journal, Key: "journal", Settings: cfg.Logs, Store: db, Parse: journal.Parse,
		// Unknown addresses are never added: only an approval creates a source.
		Origin: func(message store.Message) (string, time.Time, bool) { return message.Address, message.Time, false },
		Save: func(ctx context.Context, q store.Queries, messages []store.Message, sources map[string]store.ClientSeen) ([]View, error) {
			return save(ctx, q, messages, sources, keepAccepted())
		},
		Broker: broker, PTR: ptr, Logger: logger}
}

func save(ctx context.Context, q store.Queries, messages []store.Message, sources map[string]store.ClientSeen, keepAccepted bool) ([]View, error) {
	views := make([]View, len(messages))
	var accepted time.Time
	for i, message := range messages {
		if message.Accepted() {
			accepted = message.Time
		}
		if keepAccepted || !message.Accepted() {
			var err error
			if message.ID, err = q.InsertMessage(ctx, message); err != nil {
				return nil, err
			}
		}
		source := sources[message.Address]
		views[i] = View{Message: message, SourceID: source.ID, SourceName: source.DisplayName(message.Address)}
	}
	if !accepted.IsZero() {
		if err := q.SetLatestAccepted(ctx, accepted); err != nil {
			return nil, err
		}
	}
	return views, q.AddStats(ctx, messages)
}
