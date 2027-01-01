package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// Source is a sender that is or was approved. It is in exactly one group.
type Source struct {
	Client
	GroupID    int64
	GroupName  string
	Mode       Mode // ModeInherit uses that of the group
	Active     bool // false after a temporary approval ended
	ExpiresAt  time.Time
	ApprovedBy string
	ApprovedAt time.Time
	// NetworkID and NetworkName are set for an address without an approval of
	// its own that an approved network covers.
	NetworkID   int64
	NetworkName string
}

// LastActivity is the last message or, if it is later, the approval.
func (s Source) LastActivity() time.Time {
	if s.ApprovedAt.After(s.LastSeenAt) {
		return s.ApprovedAt
	}
	return s.LastSeenAt
}

// Permanent reports whether the approval has no end.
func (s Source) Permanent() bool { return s.ExpiresAt.IsZero() }

// ApprovedAtTime reports whether messages of the source are accepted at now.
func (s Source) ApprovedAtTime(now time.Time) bool {
	return s.Active && (s.Permanent() || s.ExpiresAt.After(now))
}

const sourceSelect = `SELECT c.id, c.address, c.alias, c.ptr, c.ptr_expires_at, c.created_at, c.last_seen_at,
	g.id, g.name, s.mode, s.active, s.expires_at, s.approved_by, s.approved_at
	FROM sources s JOIN clients c ON c.id = s.client_id
	JOIN client_groups m ON m.client_id = c.id JOIN groups g ON g.id = m.group_id`

func scanSource(row scanner) (Source, error) {
	var source Source
	var ptrExpires, created, lastSeen, expires, approved int64
	err := row.Scan(&source.ID, &source.Address, &source.Alias, &source.PTR, &ptrExpires, &created, &lastSeen,
		&source.GroupID, &source.GroupName, &source.Mode, &source.Active, &expires, &source.ApprovedBy, &approved)
	source.PTRExpiresAt, source.CreatedAt, source.LastSeenAt = core.FromUnix(ptrExpires), core.FromUnix(created), core.FromUnix(lastSeen)
	source.ExpiresAt, source.ApprovedAt = core.FromUnix(expires), core.FromUnix(approved)
	return source, err
}

// ListSources returns all sources ordered by address.
func (q Queries) ListSources(ctx context.Context) ([]Source, error) {
	return list(ctx, q, "list sources", scanSource, sourceSelect+" ORDER BY c.address")
}

// SourceByID returns one source.
func (q Queries) SourceByID(ctx context.Context, id int64) (Source, error) {
	source, err := scanSource(q.q.QueryRowContext(ctx, sourceSelect+" WHERE c.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	return source, core.Wrap("get source", err)
}

// Approval are the values of a new or renewed approval.
type Approval struct {
	Address   string
	Alias     string
	GroupID   int64
	ExpiresAt time.Time // zero: permanent
	By        string
	At        time.Time
}

// ApproveSource approves an address and puts it into a group. A source whose
// temporary approval ended is approved again with the new values; an active
// one is a conflict. An ignore entry for the address is removed.
func (q Queries) ApproveSource(ctx context.Context, approval Approval) (int64, error) {
	if _, err := q.GroupByID(ctx, approval.GroupID); err != nil {
		return 0, err
	}
	id, err := q.approvedClient(ctx, approval)
	if err != nil {
		return 0, err
	}
	if err := q.SetClientGroups(ctx, id, []int64{approval.GroupID}); err != nil {
		return 0, err
	}
	if _, err := q.q.ExecContext(ctx,
		`INSERT INTO sources (client_id, expires_at, approved_by, approved_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (client_id) DO UPDATE SET active = 1, expires_at = excluded.expires_at,
		     approved_by = excluded.approved_by, approved_at = excluded.approved_at`,
		id, core.UnixTime(approval.ExpiresAt), approval.By, core.UnixTime(approval.At)); err != nil {
		return 0, fmt.Errorf("approve source: %w", err)
	}
	if _, err := q.q.ExecContext(ctx, "DELETE FROM ignored_sources WHERE address = ?", approval.Address); err != nil {
		return 0, fmt.Errorf("remove ignore entry: %w", err)
	}
	return id, nil
}

// approvedClient creates the client of an approval or returns the existing
// one, whose approval must have ended.
func (q Queries) approvedClient(ctx context.Context, approval Approval) (int64, error) {
	client, err := q.ClientByAddress(ctx, approval.Address)
	if errors.Is(err, ErrNotFound) {
		return q.CreateClient(ctx, approval.Address, approval.Alias, approval.At)
	}
	if err != nil {
		return 0, err
	}
	source, err := q.SourceByID(ctx, client.ID)
	if err != nil {
		return 0, err
	}
	if source.ApprovedAtTime(approval.At) {
		return 0, ErrConflict
	}
	return client.ID, q.SetClientAlias(ctx, client.ID, approval.Alias)
}

// SetSourceMode changes the format accepted from one source.
func (q Queries) SetSourceMode(ctx context.Context, id int64, mode Mode) error {
	if mode != ModeInherit && !slices.Contains(Modes, mode) {
		return ErrInvalidPolicy
	}
	return core.Wrap("set source mode", core.AffectedOne(q.q.ExecContext(ctx, "UPDATE sources SET mode = ? WHERE client_id = ?", mode, id)))
}

// SetSourceExpiry gives a source a new lifetime; the zero time is permanent.
func (q Queries) SetSourceExpiry(ctx context.Context, id int64, expires time.Time) error {
	return core.Wrap("set source expiry", core.AffectedOne(q.q.ExecContext(ctx,
		"UPDATE sources SET expires_at = ?, active = 1 WHERE client_id = ?", core.UnixTime(expires), id)))
}

// CountExpiredSources returns the number of active approvals that ended.
func (q Queries) CountExpiredSources(ctx context.Context, now time.Time) (int64, error) {
	var count int64
	err := q.q.QueryRowContext(ctx, "SELECT COUNT(*) FROM sources WHERE active = 1 AND expires_at > 0 AND expires_at <= ?",
		core.UnixTime(now)).Scan(&count)
	return count, core.Wrap("count expired sources", err)
}

// EndExpiredSources ends the approvals whose time is over.
func (q Queries) EndExpiredSources(ctx context.Context, now time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "UPDATE sources SET active = 0 WHERE active = 1 AND expires_at > 0 AND expires_at <= ?", core.UnixTime(now))
	return core.Affected("end expired sources", result, err)
}

// IgnoredSource is an unknown address that stays blocked on purpose.
type IgnoredSource struct {
	ID        int64
	Address   string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

func scanIgnored(row scanner) (IgnoredSource, error) {
	var entry IgnoredSource
	var created int64
	err := row.Scan(&entry.ID, &entry.Address, &entry.Note, &entry.CreatedBy, &created)
	entry.CreatedAt = core.FromUnix(created)
	return entry, err
}

// ListIgnoredSources returns the ignored addresses.
func (q Queries) ListIgnoredSources(ctx context.Context) ([]IgnoredSource, error) {
	return list(ctx, q, "list ignored sources", scanIgnored,
		"SELECT id, address, note, created_by, created_at FROM ignored_sources ORDER BY address")
}

// IgnoreSource keeps an unknown address blocked without listing it as open.
func (q Queries) IgnoreSource(ctx context.Context, entry IgnoredSource) error {
	_, err := q.q.ExecContext(ctx,
		`INSERT INTO ignored_sources (address, note, created_by, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (address) DO UPDATE SET note = excluded.note, created_by = excluded.created_by, created_at = excluded.created_at`,
		entry.Address, entry.Note, entry.CreatedBy, core.UnixTime(entry.CreatedAt))
	return core.Wrap("ignore source", err)
}

// DeleteIgnoredSource lists the address as open again.
func (q Queries) DeleteIgnoredSource(ctx context.Context, id int64) error {
	return core.Wrap("delete ignored source", core.AffectedOne(q.q.ExecContext(ctx, "DELETE FROM ignored_sources WHERE id = ?", id)))
}
