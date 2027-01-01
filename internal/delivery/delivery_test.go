package delivery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/store"
)

// testEnv is a store with one target, and a syslog-ng whose counters the
// test sets.
type testEnv struct {
	t       *testing.T
	store   *store.Store
	tracker *Tracker
	now     time.Time
	target  store.Target
	stats   store.TargetStats
	err     error
	calls   int
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	env := &testEnv{t: t, store: db, now: time.UnixMilli(1_765_000_000_000),
		target: store.Target{Name: "SIEM", Host: "192.0.2.1", Port: 514, Transport: store.TransportTCP, Enabled: true}}
	if env.target.ID, err = db.Q().CreateTarget(context.Background(), env.target); err != nil {
		t.Fatal(err)
	}
	env.restart()
	return env
}

// restart replaces the tracker, like a restart of the service.
func (e *testEnv) restart() {
	e.tracker = NewTracker(e.store, func(context.Context) (map[int64]store.TargetStats, error) {
		e.calls++
		return map[int64]store.TargetStats{e.target.ID: e.stats}, e.err
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return e.now })
}

// receive stores a message.
func (e *testEnv) receive() store.Message {
	e.t.Helper()
	m := store.Message{Time: e.now, Verdict: store.VerdictAccepted, Targets: []int64{e.target.ID}}
	var err error
	if m.ID, err = e.store.Q().InsertMessage(context.Background(), m); err != nil {
		e.t.Fatal(err)
	}
	e.accept()
	return m
}

// accept records that a message was accepted, like the reader of the journal
// does it for stored and other messages.
func (e *testEnv) accept() {
	e.t.Helper()
	if err := e.store.Q().SetLatestAccepted(context.Background(), e.now); err != nil {
		e.t.Fatal(err)
	}
}

// step lets an interval pass and reads the counters.
func (e *testEnv) step(written, queued, dropped int64) {
	e.t.Helper()
	e.now = e.now.Add(Interval)
	e.stats = store.TargetStats{Written: written, Queued: queued, Dropped: dropped}
	if err := e.tracker.Run(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) expect(step string, m store.Message, want State) {
	e.t.Helper()
	overview, err := Load(context.Background(), e.store.Q(), e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	if groups := overview.Groups(m); len(groups) != 1 || groups[0].State != want || groups[0].Targets[0] != "SIEM" {
		e.t.Errorf("%s: %v, want %s", step, groups, want)
	}
}

func TestSent(t *testing.T) {
	env := newTestEnv(t)
	m := env.receive()
	env.expect("just received", m, Sending)
	env.step(1, 0, 0)
	env.expect("written", m, Sent)
	env.step(1, 0, 0)
	if env.calls != 1 {
		t.Errorf("counters read %d times without a new message", env.calls)
	}
}

// TestOutageWithoutStoredMessages: with the setting to store no accepted
// messages, a target that gets nothing still raises the alarm.
func TestOutageWithoutStoredMessages(t *testing.T) {
	env := newTestEnv(t)
	env.accept()
	env.step(0, 1, 0)
	env.accept()
	for range 60 {
		env.step(0, 2, 0)
	}
	if alarms, err := env.tracker.Alarms(t.Context()); err != nil || len(alarms) != 1 {
		t.Errorf("alarms = %+v, %v", alarms, err)
	}
	env.step(2, 0, 0)
	env.step(2, 0, 0)
	if alarms, err := env.tracker.Alarms(t.Context()); err != nil || len(alarms) != 0 {
		t.Errorf("after the delivery: %+v, %v", alarms, err)
	}
}

// TestBusyTarget checks a target whose queue is never empty.
func TestBusyTarget(t *testing.T) {
	env := newTestEnv(t)
	first := env.receive()
	env.step(100, 20, 0)
	second := env.receive()
	env.step(119, 40, 0)
	env.expect("one message left", first, Sending)
	env.step(120, 60, 0)
	env.expect("first sample written", first, Sent)
	env.expect("second sample waiting", second, Sending)
}

func TestOutage(t *testing.T) {
	env := newTestEnv(t)
	before := env.receive()
	env.step(1, 0, 0)
	m := env.receive()
	for range 10 {
		env.step(1, 1, 0)
	}
	env.expect("target unreachable", m, Waiting)
	env.restart()
	env.step(1, 1, 0)
	env.expect("after a restart of the service", m, Waiting)
	env.step(2, 0, 0)
	env.expect("delivered later", m, Sent)
	env.expect("sent before", before, Sent)
}

// TestFullBuffer checks that only messages from the time of the loss are
// uncertain.
func TestFullBuffer(t *testing.T) {
	env := newTestEnv(t)
	queued := env.receive()
	env.step(0, 1, 0)
	env.step(0, 1, 0)
	lost := env.receive()
	env.step(0, 1, 1)
	env.expect("lost", lost, Uncertain)
	env.step(0, 1, 1)
	env.now = env.now.Add(margin)
	later := env.receive()
	env.step(2, 0, 1)
	env.expect("queued before", queued, Sent)
	env.expect("still lost", lost, Uncertain)
	env.expect("received later", later, Sent)
}

func TestRestartOfSyslogNG(t *testing.T) {
	env := newTestEnv(t)
	sent := env.receive()
	env.step(500, 0, 0)
	m := env.receive()
	env.step(500, 1, 0)
	env.step(0, 0, 0)
	env.expect("waiting at the restart", m, Uncertain)
	env.expect("sent before", sent, Sent)
	env.now = env.now.Add(margin)
	later := env.receive()
	env.step(1, 0, 0)
	env.expect("after the restart", later, Sent)
}

// TestRestartKeepsBuffer checks that a restart is no loss when the disk
// buffer kept every message.
func TestRestartKeepsBuffer(t *testing.T) {
	env := newTestEnv(t)
	env.receive()
	env.step(500, 0, 0)
	m := env.receive()
	env.step(500, 1, 0)
	env.step(0, 1, 0)
	env.step(0, 1, 0)
	env.expect("waiting after the restart", m, Waiting)
	env.step(1, 0, 0)
	env.expect("sent after the restart", m, Sent)
}

func TestChangedTarget(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	sent := env.receive()
	env.step(5, 0, 0)
	m := env.receive()
	env.step(5, 1, 0)
	update := func(change func(*store.Target)) {
		t.Helper()
		change(&env.target)
		if err := env.store.Q().UpdateTarget(ctx, env.target, env.now); err != nil {
			t.Fatal(err)
		}
	}
	update(func(target *store.Target) { target.ClientCert = false })
	env.expect("nothing changed", m, Sending)
	update(func(target *store.Target) { target.Host = "192.0.2.2" })
	env.expect("new address", m, Uncertain)
	env.now = env.now.Add(Interval)
	later := env.receive()
	env.step(6, 0, 0)
	env.expect("waiting for the old address", m, Uncertain)
	env.expect("new queue", later, Sent)
	env.expect("sent before", sent, Sent)

	// The name stays known and the id is not used again.
	if err := env.store.Q().DeleteTarget(ctx, env.target.ID, env.now); err != nil {
		t.Fatal(err)
	}
	env.expect("sent to the deleted target", later, Sent)
	other := env.target
	other.Name = "Other"
	if id, err := env.store.Q().CreateTarget(ctx, other); err != nil || id == env.target.ID {
		t.Errorf("new target: %d, %v", id, err)
	}
}

func TestUnknown(t *testing.T) {
	env := newTestEnv(t)
	m := env.receive()
	env.err = errors.New("no answer")
	for range 7 {
		env.step(0, 0, 0)
	}
	env.expect("no counters", m, Unknown)
	env.err = nil
	env.step(1, 0, 0)
	env.expect("counters again", m, Sent)
}

func TestLongOutage(t *testing.T) {
	env := newTestEnv(t)
	for i := range int64(maxPending + 50) {
		env.receive()
		env.step(0, i+1, 0)
	}
	if count := len(env.tracker.pending[env.target.ID]); count > maxPending {
		t.Errorf("%d samples kept", count)
	}
	last := env.receive()
	env.step(maxPending+51, 0, 0)
	env.expect("after the outage", last, Sent)
}

func TestGroups(t *testing.T) {
	now := time.Now()
	old := now.Add(-time.Hour)
	overview := Overview{now: now, targets: map[int64]store.TargetDelivery{}}
	for id := range int64(3) {
		overview.targets[id] = store.TargetDelivery{Name: fmt.Sprint("t", id), Last: store.DeliverySample{At: now}}
	}
	target := overview.targets[1]
	target.SentUntil = now
	overview.targets[1] = target
	groups := overview.Groups(store.Message{Time: old, Targets: []int64{0, 1, 2}})
	if fmt.Sprint(groups) != "[{sent [t1]} {waiting [t0 t2]}]" {
		t.Errorf("groups = %v", groups)
	}
	if groups := overview.Groups(store.Message{Time: old}); groups != nil {
		t.Errorf("not recorded: %v", groups)
	}
}
