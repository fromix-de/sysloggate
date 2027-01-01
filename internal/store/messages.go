package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// Verdict is what happened to a received message.
type Verdict string

const (
	VerdictAccepted  Verdict = "accepted"  // forwarded to the targets
	VerdictUnknown   Verdict = "unknown"   // the source is not approved
	VerdictListener  Verdict = "listener"  // the source may not use this listener
	VerdictDiscarded Verdict = "discarded" // protocol error, see Reason
	VerdictLimited   Verdict = "limited"   // above the rate limit
)

// Verdicts lists all verdicts in display order.
var Verdicts = []Verdict{VerdictAccepted, VerdictUnknown, VerdictListener, VerdictDiscarded, VerdictLimited}

// Valid reports whether v is a known verdict.
func (v Verdict) Valid() bool { return slices.Contains(Verdicts, v) }

// Unparsed is the facility and severity of a message that was not parsed.
const Unparsed = -1

// Message is one received syslog message.
type Message struct {
	ID         int64
	Time       time.Time // time of receipt
	ListenerID int64
	Address    string
	Verdict    Verdict
	Reason     string // set for discarded messages
	Facility   int
	Severity   int
	Host       string // host name in the message
	Program    string
	Size       int    // bytes received; Text can be shorter
	Text       string // message part of parsed messages, otherwise the raw message
	// Targets an accepted message was handed to; nil when not recorded.
	Targets []int64
}

// Accepted reports whether the message was forwarded.
func (m Message) Accepted() bool { return m.Verdict == VerdictAccepted }

const messageColumns = "id, ts_ms, listener_id, address, verdict, reason, facility, severity, host, program, size, text, targets"

// messageFields returns the scan targets of messageColumns.
func messageFields(m *Message, timestamp *int64) []any {
	return []any{&m.ID, timestamp, &m.ListenerID, &m.Address, &m.Verdict, &m.Reason, &m.Facility, &m.Severity,
		&m.Host, &m.Program, &m.Size, &m.Text, targetsColumn{&m.Targets}}
}

func scanMessage(row scanner) (Message, error) {
	var m Message
	var timestamp int64
	err := row.Scan(messageFields(&m, &timestamp)...)
	m.Time = time.UnixMilli(timestamp)
	return m, err
}

// InsertMessage stores one message and returns its id.
func (q Queries) InsertMessage(ctx context.Context, m Message) (int64, error) {
	id, err := core.InsertID(q.q.ExecContext(ctx,
		`INSERT INTO messages (ts_ms, listener_id, address, verdict, reason, facility, severity, host, program, size, text, targets)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.Time.UnixMilli(), m.ListenerID, m.Address, m.Verdict, m.Reason, m.Facility, m.Severity, m.Host, m.Program, m.Size, m.Text, targetsValue(m.Targets)))
	return id, core.Wrap("insert message", err)
}

// MessageByID returns one message.
func (q Queries) MessageByID(ctx context.Context, id int64) (Message, error) {
	message, err := scanMessage(q.q.QueryRowContext(ctx, "SELECT "+messageColumns+" FROM messages WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Message{}, ErrNotFound
	}
	return message, core.Wrap("read message", err)
}

// MessagesByID returns those of the messages that exist.
func (q Queries) MessagesByID(ctx context.Context, ids []int64) ([]Message, error) {
	return list(ctx, q, "read messages", scanMessage,
		"SELECT "+messageColumns+" FROM messages WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id", "["+FormatIDs(ids)+"]")
}

// MessageFilter restricts message listings. Zero values match all.
type MessageFilter struct {
	// Rejected leaves out accepted messages; Verdict selects one verdict.
	Rejected bool
	Verdict  Verdict
	Address  string
	Search   string
	BeforeID int64
	Limit    int
}

// ListMessages returns messages matching filter, newest first.
func (q Queries) ListMessages(ctx context.Context, filter MessageFilter) ([]Message, error) {
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	return list(ctx, q, "list messages", scanMessage, "SELECT "+messageColumns+` FROM messages
		WHERE (? = 0 OR verdict <> 'accepted')
		  AND (? = '' OR verdict = ?)
		  AND (? = '' OR address = ?)
		  AND (? = '' OR instr(lower(text), ?) > 0 OR instr(lower(program), ?) > 0 OR instr(lower(host), ?) > 0)
		  AND (? = 0 OR id < ?)
		ORDER BY id DESC LIMIT ?`,
		filter.Rejected, filter.Verdict, filter.Verdict, filter.Address, filter.Address, search, search, search, search,
		filter.BeforeID, filter.BeforeID, filter.Limit)
}

// DeleteMessagesBefore removes messages older than cutoff.
func (q Queries) DeleteMessagesBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "DELETE FROM messages WHERE ts_ms < ?", cutoff.UnixMilli())
	return core.Affected("delete old messages", result, err)
}

// DeleteAcceptedBefore removes accepted messages older than cutoff.
func (q Queries) DeleteAcceptedBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "DELETE FROM messages WHERE ts_ms < ? AND verdict = ?", cutoff.UnixMilli(), VerdictAccepted)
	return core.Affected("delete old accepted messages", result, err)
}

// Rejection sums up the rejected messages of one address with the same
// reason.
type Rejection struct {
	Latest Message
	Count  int64
}

// SettleError marks the messages of address discarded for reason up to at as
// settled.
func (q Queries) SettleError(ctx context.Context, address, reason string, at time.Time) error {
	if _, err := q.q.ExecContext(ctx, `INSERT INTO settled_errors (address, reason, settled_ms) VALUES (?, ?, ?)
		ON CONFLICT (address, reason) DO UPDATE SET settled_ms = excluded.settled_ms`, address, reason, at.UnixMilli()); err != nil {
		return fmt.Errorf("settle error: %w", err)
	}
	return nil
}

// Rejections groups the messages with verdict since since by address and
// reason, the newest first. Settled errors are left out.
func (q Queries) Rejections(ctx context.Context, since time.Time, verdict Verdict) ([]Rejection, error) {
	scan := func(row scanner) (Rejection, error) {
		var r Rejection
		var timestamp int64
		err := row.Scan(append(messageFields(&r.Latest, &timestamp), &r.Count)...)
		r.Latest.Time = time.UnixMilli(timestamp)
		return r, err
	}
	return list(ctx, q, "list rejections", scan, "SELECT "+messageColumns+`, n
		FROM (SELECT MAX(id) AS latest, COUNT(*) AS n FROM messages
		      WHERE verdict = ? AND ts_ms >= ? AND NOT EXISTS (SELECT 1 FROM settled_errors AS s
		          WHERE s.address = messages.address AND s.reason = messages.reason AND s.settled_ms >= messages.ts_ms)
		      GROUP BY address, reason)
		JOIN messages ON id = latest ORDER BY id DESC`, verdict, since.UnixMilli())
}
