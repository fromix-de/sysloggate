package store

import (
	"context"
	"fmt"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// Hourly statistics. Every message is counted in stats_messages. Queries take
// a half-open interval [from, to) that is widened to whole hours.

type statsKey struct {
	hour       int64
	address    string
	listenerID int64
	verdict    Verdict
	reason     string
	facility   int
	severity   int
}

// AddStats counts messages in the hourly aggregates.
func (q Queries) AddStats(ctx context.Context, messages []Message) error {
	counts := map[statsKey]int64{}
	for _, m := range messages {
		counts[statsKey{core.HourOf(m.Time), m.Address, m.ListenerID, m.Verdict, m.Reason, m.Facility, m.Severity}]++
	}
	for key, count := range counts {
		if _, err := q.q.ExecContext(ctx,
			`INSERT INTO stats_messages (hour, address, listener_id, verdict, reason, facility, severity, messages)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (hour, address, listener_id, verdict, reason, facility, severity)
			 DO UPDATE SET messages = messages + excluded.messages`,
			key.hour, key.address, key.listenerID, key.verdict, key.reason, key.facility, key.severity, count); err != nil {
			return fmt.Errorf("add statistics: %w", err)
		}
	}
	return nil
}

// DeleteStatsBefore removes aggregates of hours that start before cutoff.
func (q Queries) DeleteStatsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "DELETE FROM stats_messages WHERE hour < ?", core.HourOf(cutoff))
	return core.Affected("delete old statistics", result, err)
}

// StatsTotals summarizes a time range.
type StatsTotals struct {
	Messages  int64
	Accepted  int64
	Unknown   int64
	Listener  int64
	Discarded int64
	Limited   int64
	Sources   int64 // addresses with accepted messages
}

// Rejected returns the messages that were not forwarded.
func (t StatsTotals) Rejected() int64 { return t.Messages - t.Accepted }

// Totals returns the summary of [from, to).
func (q Queries) Totals(ctx context.Context, from, to time.Time) (StatsTotals, error) {
	var t StatsTotals
	err := q.q.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(messages), 0),
		        COALESCE(SUM(CASE WHEN verdict = 'accepted' THEN messages ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN verdict = 'unknown' THEN messages ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN verdict = 'listener' THEN messages ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN verdict = 'discarded' THEN messages ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN verdict = 'limited' THEN messages ELSE 0 END), 0),
		        COUNT(DISTINCT CASE WHEN verdict = 'accepted' THEN address END)
		 FROM stats_messages WHERE hour >= ? AND hour < ?`, core.HourOf(from), core.HourCeil(to)).
		Scan(&t.Messages, &t.Accepted, &t.Unknown, &t.Listener, &t.Discarded, &t.Limited, &t.Sources)
	if err != nil {
		return StatsTotals{}, fmt.Errorf("statistics totals: %w", err)
	}
	return t, nil
}

// Dimension is a value the top lists rank.
type Dimension string

const (
	ByAddress  Dimension = "address"
	ByListener Dimension = "listener"
	ByReason   Dimension = "reason"
	ByFacility Dimension = "facility"
	BySeverity Dimension = "severity"
)

// The statements differ only in fixed column names; no part of them is
// derived from input.
var topQueries = map[Dimension]string{
	ByAddress:  topQuery("address", ""),
	ByListener: topQuery("CAST(listener_id AS TEXT)", ""),
	ByReason:   topQuery("reason", "AND reason <> ''"),
	ByFacility: topQuery("CAST(facility AS TEXT)", "AND facility >= 0"),
	BySeverity: topQuery("CAST(severity AS TEXT)", "AND severity >= 0"),
}

func topQuery(column, extra string) string {
	return `SELECT ` + column + ` AS k, SUM(messages) AS total,
	               SUM(CASE WHEN verdict <> 'accepted' THEN messages ELSE 0 END) AS rejected
	        FROM stats_messages WHERE hour >= ? AND hour < ? ` + extra + `
	        GROUP BY k HAVING ? = 0 OR rejected > 0
	        ORDER BY CASE WHEN ? = 0 THEN total ELSE rejected END DESC, k LIMIT ?`
}

// Top ranks the values of a dimension in [from, to) by all messages, or by
// rejected messages only.
func (q Queries) Top(ctx context.Context, dimension Dimension, from, to time.Time, rejected bool, limit int) ([]StatsCount, error) {
	rows, err := q.q.QueryContext(ctx, topQueries[dimension], core.HourOf(from), core.HourCeil(to), rejected, rejected, limit)
	return core.StatsCounts("top "+string(dimension), rows, err)
}

// Timeline returns the hours of [from, to) that have messages, oldest first.
func (q Queries) Timeline(ctx context.Context, from, to time.Time) ([]HourCount, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT hour, SUM(CASE WHEN verdict = 'accepted' THEN messages ELSE 0 END),
		        SUM(CASE WHEN verdict <> 'accepted' THEN messages ELSE 0 END)
		 FROM stats_messages WHERE hour >= ? AND hour < ? GROUP BY hour ORDER BY hour`, core.HourOf(from), core.HourCeil(to))
	return core.HourCounts("statistics timeline", rows, err)
}

// SourceHour counts the messages of one address in one hour.
type SourceHour struct {
	Hour       time.Time
	Address    string
	ListenerID int64
	Verdict    Verdict
	Facility   int
	Severity   int
	Messages   int64
}

// SourceHours returns the counts of all addresses in [from, to).
func (q Queries) SourceHours(ctx context.Context, from, to time.Time) ([]SourceHour, error) {
	scan := func(row scanner) (SourceHour, error) {
		var count SourceHour
		var hour int64
		err := row.Scan(&hour, &count.Address, &count.ListenerID, &count.Verdict, &count.Facility, &count.Severity, &count.Messages)
		count.Hour = time.Unix(hour, 0)
		return count, err
	}
	return list(ctx, q, "source hours", scan,
		`SELECT hour, address, listener_id, verdict, facility, severity, SUM(messages) FROM stats_messages
		 WHERE hour >= ? AND hour < ? GROUP BY hour, address, listener_id, verdict, facility, severity ORDER BY hour`,
		core.HourOf(from), core.HourOf(to))
}

// VerdictTotals returns the messages with verdict of every address in
// [from, to).
func (q Queries) VerdictTotals(ctx context.Context, verdict Verdict, from, to time.Time) (map[string]int64, error) {
	rows, err := q.q.QueryContext(ctx,
		"SELECT address, SUM(messages) FROM stats_messages WHERE hour >= ? AND hour < ? AND verdict = ? GROUP BY address",
		core.HourOf(from), core.HourOf(to), verdict)
	if err != nil {
		return nil, fmt.Errorf("verdict totals: %w", err)
	}
	defer rows.Close()
	totals := map[string]int64{}
	for rows.Next() {
		var address string
		var count int64
		if err := rows.Scan(&address, &count); err != nil {
			return nil, fmt.Errorf("scan verdict totals: %w", err)
		}
		totals[address] = count
	}
	return totals, rows.Err()
}

// Class is the facility and severity of a message.
type Class struct{ Facility, Severity int }

// SourceClass is a class an address has sent.
type SourceClass struct {
	Address string
	Class
}

// SourceClasses returns the classes of the parsed messages in [from, to).
func (q Queries) SourceClasses(ctx context.Context, from, to time.Time) ([]SourceClass, error) {
	scan := func(row scanner) (SourceClass, error) {
		var class SourceClass
		err := row.Scan(&class.Address, &class.Facility, &class.Severity)
		return class, err
	}
	return list(ctx, q, "source classes", scan,
		"SELECT DISTINCT address, facility, severity FROM stats_messages WHERE hour >= ? AND hour < ? AND facility >= 0",
		core.HourOf(from), core.HourOf(to))
}

// ActiveHour is an hour in which an address sent messages.
type ActiveHour struct {
	Address string
	Hour    time.Time
}

// ActiveHours returns the hours with accepted messages in [from, to).
func (q Queries) ActiveHours(ctx context.Context, from, to time.Time) ([]ActiveHour, error) {
	scan := func(row scanner) (ActiveHour, error) {
		var active ActiveHour
		var hour int64
		err := row.Scan(&active.Address, &hour)
		active.Hour = time.Unix(hour, 0)
		return active, err
	}
	return list(ctx, q, "active hours", scan,
		"SELECT DISTINCT address, hour FROM stats_messages WHERE hour >= ? AND hour < ? AND verdict = 'accepted'",
		core.HourOf(from), core.HourOf(to))
}

// SourceTraffic sums the messages of one address.
type SourceTraffic struct {
	Messages int64
	Rejected int64
}

// TrafficBySource returns the messages of every address in [from, to).
func (q Queries) TrafficBySource(ctx context.Context, from, to time.Time) (map[string]SourceTraffic, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT address, SUM(messages), SUM(CASE WHEN verdict <> 'accepted' THEN messages ELSE 0 END)
		 FROM stats_messages WHERE hour >= ? AND hour < ? GROUP BY address`, core.HourOf(from), core.HourCeil(to))
	if err != nil {
		return nil, fmt.Errorf("traffic by source: %w", err)
	}
	defer rows.Close()
	result := map[string]SourceTraffic{}
	for rows.Next() {
		var address string
		var traffic SourceTraffic
		if err := rows.Scan(&address, &traffic.Messages, &traffic.Rejected); err != nil {
			return nil, fmt.Errorf("scan traffic: %w", err)
		}
		result[address] = traffic
	}
	return result, rows.Err()
}
