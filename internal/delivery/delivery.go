// Package delivery derives from the counters of syslog-ng which messages
// have been transmitted to a target.
//
// syslog-ng counts the messages of a target but does not report on single
// ones. Its queue is first in, first out: once as many messages have been
// written as were written and waiting at an earlier time, all messages
// received until that time are gone. When messages were lost, it is unknown
// which ones; the period is recorded as a gap.
package delivery

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/fromix-de/libgate/alarm"
	"github.com/fromix-de/sysloggate/internal/store"
)

const (
	// Interval is the time between two looks at the counters.
	Interval = 10 * time.Second
	// margin is the time a received message may take to be counted.
	margin = 2 * time.Second
	// maxPending limits the samples kept while a target does not answer.
	maxPending = 1000
)

// StatsFunc returns the counters of the targets by target id.
type StatsFunc func(ctx context.Context) (map[int64]store.TargetStats, error)

// Tracker updates the state of the targets.
type Tracker struct {
	store  *store.Store
	stats  StatsFunc
	logger *slog.Logger
	now    func() time.Time
	// pending are the samples whose messages have not all been written.
	pending map[int64][]store.DeliverySample
	failing bool
	health  health
}

// NewTracker creates a Tracker.
func NewTracker(db *store.Store, stats StatsFunc, logger *slog.Logger, now func() time.Time) *Tracker {
	return &Tracker{store: db, stats: stats, logger: logger, now: now, pending: map[int64][]store.DeliverySample{}}
}

// Run reads the counters once, if a message is still on its way.
func (t *Tracker) Run(ctx context.Context) error {
	q := t.store.Q()
	targets, err := q.ListTargets(ctx)
	if err != nil {
		return err
	}
	enabled := map[int64]bool{}
	for _, target := range targets {
		enabled[target.ID] = target.Enabled
	}
	deliveries, err := q.ListTargetDeliveries(ctx)
	if err != nil {
		return err
	}
	latest, err := q.LatestAccepted(ctx)
	if err != nil {
		return err
	}
	needed := false
	for _, d := range deliveries {
		needed = needed || enabled[d.TargetID] && d.SentUntil.Before(latest)
	}
	if !needed {
		t.health.settle()
		return nil
	}
	start := t.now()
	stats, err := t.stats(ctx)
	if err != nil {
		// The pages show the state as unknown meanwhile.
		if !t.failing {
			t.logger.Warn("reading the counters of syslog-ng failed, the delivery of messages is unknown", "error", err)
		}
		t.failing = true
		return t.report(ctx, t.health.unknown(targets, start))
	}
	t.failing = false
	end := t.now()
	names := map[int64]string{}
	waiting := map[int64]time.Time{}
	lost := map[int64]bool{}
	err = t.store.InTx(ctx, func(q store.Queries) error {
		current, err := q.ListTargetDeliveries(ctx)
		if err != nil {
			return err
		}
		for _, d := range current {
			counters, found := stats[d.TargetID]
			// A target that was changed since start is left to the next run:
			// the counters may still be those of its previous queue.
			if !found || !enabled[d.TargetID] || !slices.Contains(deliveries, d) {
				continue
			}
			kept := false
			if restarted(d.Last, counters) {
				if kept, err = allKept(ctx, q, d, counters); err != nil {
					return err
				}
			}
			if gap := t.update(&d, store.DeliverySample{At: start.Add(-margin), TargetStats: counters}, end, kept); gap != nil {
				gap.TargetID = d.TargetID
				lost[d.TargetID] = true
				if err := q.AddDeliveryGap(ctx, *gap); err != nil {
					return err
				}
			}
			names[d.TargetID] = d.Name
			if pending := t.pending[d.TargetID]; len(pending) > 0 {
				waiting[d.TargetID] = pending[0].At
			}
			if err := q.SaveTargetDelivery(ctx, d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return t.report(ctx, t.health.update(names, waiting, lost, end))
}

// Problems returns the targets that do not get their messages.
func (t *Tracker) Problems() []Problem { return t.health.problems(t.now()) }

// Alarms returns the targets that do not get their messages.
func (t *Tracker) Alarms(context.Context) ([]alarm.Alarm, error) {
	var list []alarm.Alarm
	for _, p := range t.Problems() {
		detail := EventDetail(p)
		list = append(list, alarm.Alarm{Event: store.EventTarget, Key: detail, Detail: detail, Once: p.State == Uncertain})
	}
	return list, nil
}

// report stores the problems for the daily notification.
func (t *Tracker) report(ctx context.Context, problems []Problem) error {
	for _, p := range problems {
		t.logger.Warn("a target does not get its messages", "target", p.Name, "state", p.State, "since", p.Since)
		if err := t.store.Q().RecordSystemEvent(ctx, store.EventTarget, EventDetail(p), t.now()); err != nil {
			return err
		}
	}
	return nil
}

// restarted reports whether syslog-ng was started again since the last
// sample: its counters begin at zero then.
func restarted(last store.DeliverySample, now store.TargetStats) bool {
	return !last.At.IsZero() && (now.Written < last.Written || now.Dropped < last.Dropped)
}

// allKept reports whether no message was lost by a restart: every message
// accepted since the last one known as sent is written or waits again. When
// the numbers differ, for example because messages arrive at this moment or
// are not stored, a loss is assumed.
func allKept(ctx context.Context, q store.Queries, d store.TargetDelivery, now store.TargetStats) (bool, error) {
	if now.Dropped > 0 {
		return false, nil
	}
	accepted, err := q.CountAccepted(ctx, d.TargetID, d.SentUntil)
	return accepted == now.Written+now.Queued, err
}

// update applies a new sample taken before end. It returns the period in
// which messages were lost, if any. kept says that a restart lost none.
func (t *Tracker) update(d *store.TargetDelivery, sample store.DeliverySample, end time.Time, kept bool) *store.DeliveryGap {
	last := d.Last
	d.Last = sample
	pending, known := t.pending[d.TargetID]
	switch {
	case last.At.IsZero():
		pending = nil // a new queue
	case !known:
		pending = []store.DeliverySample{last} // the service was restarted
	}
	var gap *store.DeliveryGap
	switch {
	case last.At.IsZero():
	case restarted(last, sample.TargetStats):
		// The messages waiting then can be lost, unless all were kept.
		pending = nil
		if !kept {
			gap = &store.DeliveryGap{From: d.SentUntil, To: end}
		}
	case sample.Dropped > last.Dropped:
		// The buffer was full: new messages were not added to it.
		gap = &store.DeliveryGap{From: last.At, To: end}
	}
	pending = append(pending, sample)
	for len(pending) > 0 && (sample.Queued == 0 || sample.Written >= pending[0].Written+pending[0].Queued) {
		if pending[0].At.After(d.SentUntil) {
			d.SentUntil = pending[0].At
		}
		pending = pending[1:]
	}
	if len(pending) > maxPending {
		pending = thin(pending)
	}
	t.pending[d.TargetID] = pending
	return gap
}

// thin keeps every second sample.
func thin(samples []store.DeliverySample) []store.DeliverySample {
	kept := make([]store.DeliverySample, 0, len(samples)/2+1)
	for i := 0; i < len(samples); i += 2 {
		kept = append(kept, samples[i])
	}
	return kept
}
