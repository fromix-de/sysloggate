package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// TargetStats are the counters of syslog-ng for one target since its start.
type TargetStats struct {
	Written int64
	Queued  int64 // waiting in memory or in the disk buffer
	Dropped int64 // lost, because the buffer was full
}

// DeliverySample holds the counters of a target at a time.
type DeliverySample struct {
	// At is zero when there is no sample.
	At time.Time
	TargetStats
}

// TargetDelivery is what is known about the transmission to a target.
type TargetDelivery struct {
	TargetID int64
	Name     string
	// SentUntil: every message received up to then has left syslog-ng.
	SentUntil time.Time
	Last      DeliverySample
}

// DeliveryGap is a period in which messages to a target were lost, without
// its start.
type DeliveryGap struct {
	TargetID int64
	From, To time.Time
}

// optionalTime and optionalMilli convert a time that can be missing.
func optionalTime(milli int64) time.Time {
	if milli == 0 {
		return time.Time{}
	}
	return time.UnixMilli(milli)
}

func optionalMilli(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// ListTargetDeliveries returns the state of all targets, deleted ones
// included.
func (q Queries) ListTargetDeliveries(ctx context.Context) ([]TargetDelivery, error) {
	scan := func(row scanner) (TargetDelivery, error) {
		var d TargetDelivery
		var sent, sampled int64
		err := row.Scan(&d.TargetID, &d.Name, &sent, &sampled, &d.Last.Written, &d.Last.Queued, &d.Last.Dropped)
		d.SentUntil, d.Last.At = optionalTime(sent), optionalTime(sampled)
		return d, err
	}
	return list(ctx, q, "list target deliveries", scan,
		"SELECT target_id, name, sent_ms, sampled_ms, written, queued, dropped FROM target_delivery ORDER BY target_id")
}

// SaveTargetDelivery stores the state of a target, not its name.
func (q Queries) SaveTargetDelivery(ctx context.Context, d TargetDelivery) error {
	if _, err := q.q.ExecContext(ctx,
		"UPDATE target_delivery SET sent_ms = ?, sampled_ms = ?, written = ?, queued = ?, dropped = ? WHERE target_id = ?",
		optionalMilli(d.SentUntil), optionalMilli(d.Last.At), d.Last.Written, d.Last.Queued, d.Last.Dropped, d.TargetID); err != nil {
		return fmt.Errorf("save target delivery: %w", err)
	}
	return nil
}

// nameTargetDelivery records the name of a new or changed target.
func (q Queries) nameTargetDelivery(ctx context.Context, id int64, name string) error {
	if _, err := q.q.ExecContext(ctx, `INSERT INTO target_delivery (target_id, name) VALUES (?, ?)
		ON CONFLICT (target_id) DO UPDATE SET name = excluded.name`, id, name); err != nil {
		return fmt.Errorf("name target delivery: %w", err)
	}
	return nil
}

// reloadTime is how long messages can still reach the previous queue of a
// changed target.
const reloadTime = 2 * time.Second

// detachTarget is called when a target gets a new queue or none: what is
// waiting at that time can be lost.
func (q Queries) detachTarget(ctx context.Context, id int64, at time.Time) error {
	deliveries, err := q.ListTargetDeliveries(ctx)
	if err != nil {
		return err
	}
	for _, d := range deliveries {
		if d.TargetID != id || d.Last.At.IsZero() {
			continue
		}
		d.Last = DeliverySample{}
		if err := q.SaveTargetDelivery(ctx, d); err != nil {
			return err
		}
		return q.AddDeliveryGap(ctx, DeliveryGap{TargetID: id, From: d.SentUntil, To: at.Add(reloadTime)})
	}
	return nil
}

// AddDeliveryGap records a gap and joins it with those it touches.
func (q Queries) AddDeliveryGap(ctx context.Context, gap DeliveryGap) error {
	from, to := optionalMilli(gap.From), optionalMilli(gap.To)
	var first, last sql.NullInt64
	if err := q.q.QueryRowContext(ctx, "SELECT MIN(from_ms), MAX(to_ms) FROM delivery_gaps WHERE target_id = ? AND from_ms <= ? AND to_ms >= ?",
		gap.TargetID, to, from).Scan(&first, &last); err != nil {
		return fmt.Errorf("read delivery gaps: %w", err)
	}
	if first.Valid {
		if _, err := q.q.ExecContext(ctx, "DELETE FROM delivery_gaps WHERE target_id = ? AND from_ms <= ? AND to_ms >= ?", gap.TargetID, to, from); err != nil {
			return fmt.Errorf("join delivery gaps: %w", err)
		}
		from, to = min(from, first.Int64), max(to, last.Int64)
	}
	if _, err := q.q.ExecContext(ctx, "INSERT INTO delivery_gaps (target_id, from_ms, to_ms) VALUES (?, ?, ?)", gap.TargetID, from, to); err != nil {
		return fmt.Errorf("add delivery gap: %w", err)
	}
	return nil
}

// ListDeliveryGaps returns all gaps.
func (q Queries) ListDeliveryGaps(ctx context.Context) ([]DeliveryGap, error) {
	scan := func(row scanner) (DeliveryGap, error) {
		var gap DeliveryGap
		var from, to int64
		err := row.Scan(&gap.TargetID, &from, &to)
		gap.From, gap.To = optionalTime(from), optionalTime(to)
		return gap, err
	}
	return list(ctx, q, "list delivery gaps", scan, "SELECT target_id, from_ms, to_ms FROM delivery_gaps ORDER BY target_id, from_ms")
}

// DeleteDeliveryProblemsBefore removes the marks of settled errors and the
// gaps that ended before cutoff.
func (q Queries) DeleteDeliveryProblemsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	var removed int64
	for _, statement := range []string{
		"DELETE FROM settled_errors WHERE settled_ms < ?",
		"DELETE FROM delivery_gaps WHERE to_ms < ?",
	} {
		result, err := q.q.ExecContext(ctx, statement, cutoff.UnixMilli())
		count, err := core.Affected("delete old delivery problems", result, err)
		if err != nil {
			return removed, err
		}
		removed += count
	}
	return removed, nil
}

// metaLatestAccepted is the time of the last accepted message in unix
// milliseconds. The message itself need not be stored.
const metaLatestAccepted = "delivery.latest_accepted"

// SetLatestAccepted records the time of the last accepted message.
func (q Queries) SetLatestAccepted(ctx context.Context, at time.Time) error {
	return q.SetMeta(ctx, metaLatestAccepted, strconv.FormatInt(at.UnixMilli(), 10))
}

// LatestAccepted returns the time of the last accepted message, zero without
// any.
func (q Queries) LatestAccepted(ctx context.Context) (time.Time, error) {
	text, err := q.GetMeta(ctx, metaLatestAccepted)
	if errors.Is(err, ErrNotFound) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	milli, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("meta %s: %w", metaLatestAccepted, err)
	}
	return time.UnixMilli(milli), nil
}

// CountAccepted returns the number of stored messages for a target that were
// accepted after a time.
func (q Queries) CountAccepted(ctx context.Context, targetID int64, after time.Time) (int64, error) {
	var count int64
	err := q.q.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages WHERE ts_ms > ? AND verdict = ? AND ',' || targets || ',' LIKE ?",
		optionalMilli(after), VerdictAccepted, "%,"+strconv.FormatInt(targetID, 10)+",%").Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count accepted messages: %w", err)
	}
	return count, nil
}

// ParseIDs reads ids separated by commas. The result is never nil.
func ParseIDs(value string) ([]int64, error) {
	ids := []int64{}
	if value == "" {
		return ids, nil
	}
	for field := range strings.SplitSeq(value, ",") {
		id, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("ids %q: %w", value, err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// FormatIDs is the reverse of ParseIDs.
func FormatIDs(ids []int64) string {
	fields := make([]string, len(ids))
	for i, id := range ids {
		fields[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(fields, ",")
}

// targetsColumn stores the targets of a message; nil becomes NULL.
type targetsColumn struct{ ids *[]int64 }

func (c targetsColumn) Scan(value any) error {
	if value == nil {
		*c.ids = nil
		return nil
	}
	text, ok := value.(string)
	if !ok {
		return fmt.Errorf("target ids: unexpected type %T", value)
	}
	var err error
	*c.ids, err = ParseIDs(text)
	return err
}

func targetsValue(ids []int64) any {
	if ids == nil {
		return nil
	}
	return FormatIDs(ids)
}
