// Package store persists the state of syslogGate in SQLite, on top of the
// tables of the libgate store. Every statement uses bound parameters; no SQL
// text is ever assembled from input values.
package store

import (
	"context"
	"embed"
	"time"

	"github.com/fromix-de/libgate/firewall"
	core "github.com/fromix-de/libgate/store"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Errors of the core store that are part of this package's API.
var (
	ErrNotFound = core.ErrNotFound
	ErrConflict = core.ErrConflict
)

// Types of the core store that are part of this package's API.
type (
	Client          = core.Client
	Group           = core.Group
	ClientSeen      = core.ClientSeen
	AnomalyReaction = core.AnomalyReaction
	HourCount       = core.HourCount
	StatsCount      = core.StatsCount
)

// System event kinds. They are also the keys of the notification events
// (notify.event.<kind>).
const (
	EventSyslogConfig = "syslog_config" // syslog-ng rejected or did not load a configuration
	EventCertHelper   = "cert_helper"   // the certificate helper did not answer
	EventCertExpiry   = "certificate"   // a TLS certificate expires soon
	EventTarget       = "target"        // a target is not reachable or messages to it were lost
	EventFirewall     = firewall.Event  // the packet filter does not allow the current connections
	EventBackup       = core.EventBackup
	EventPair         = core.EventPair // takeover or problem of the pair
)

// Store is the core store with the queries of syslogGate.
type Store = core.Product[Queries]

// Queries adds the statements of syslogGate to those of the core. They run
// directly on the database or inside a transaction, depending on how the
// value was obtained.
type Queries struct {
	core.Queries
	q core.Querier
}

// Extend adds the statements of syslogGate to core queries, for code shared by
// all products that hands over its transaction.
func Extend(q core.Queries) Queries { return Queries{Queries: q, q: q.Conn()} }

// Open opens (and if necessary creates and migrates) the database at path.
func Open(ctx context.Context, path string, busyTimeout time.Duration) (*Store, error) {
	return core.OpenProduct(ctx, path, busyTimeout, migrationFiles, Extend)
}

// scanner is a row of a result.
type scanner = core.Row

// list runs a query and scans every row.
func list[T any](ctx context.Context, q Queries, what string, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.q.QueryContext(ctx, query, args...)
	return core.List(what, scan, rows, err)
}
