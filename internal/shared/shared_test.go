package shared

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/pairstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/policy"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// testHash is a bcrypt hash of a random value nobody knows.
const testHash = "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"

var ctx = context.Background()

type syslogNG struct{ check, reload error }

func (s *syslogNG) Check(context.Context) error  { return s.check }
func (s *syslogNG) Reload(context.Context) error { return s.reload }

type node struct {
	Product
	db *store.Store
	*pairstate.Exchange
	t        *testing.T
	syslogNG *syslogNG
	conf     string
	prepared *int
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newNode(t *testing.T, web string) node {
	t.Helper()
	root := filepath.ToSlash(t.TempDir())
	cfg := config.Defaults()
	cfg.SettingsFile, cfg.HTTP.Listen = path.Join(root, "settings.yaml"), web
	for _, dir := range []string{"conf.d", "lists", "pair"} {
		check(t, os.Mkdir(path.Join(root, dir), 0o700))
	}
	db, err := store.Open(ctx, path.Join(root, "test.db"), time.Second)
	check(t, err)
	t.Cleanup(func() { check(t, db.Close()) })
	live, _, err := settings.Format.Load(cfg)
	check(t, err)
	// Only on OpenBSD the paths of a temporary directory would be valid.
	cfg.SyslogNG.ConfDir, cfg.SyslogNG.ListDir = path.Join(root, "conf.d"), path.Join(root, "lists")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := node{t: t, db: db, syslogNG: &syslogNG{}, conf: cfg.ConfFilePath(), prepared: new(int)}
	certificates := func(context.Context) (tlscert.Status, error) { return tlscert.Status{}, nil }
	applier := policy.NewApplier(db, cfg, n.syslogNG, certificates, logger)
	n.Product = New(db, live, applier, nil, func(context.Context) error { *n.prepared++; return nil })
	n.Exchange = &pairstate.Exchange{Dir: path.Join(root, "pair"), Name: "sysloggate", Version: "1", Store: db.Store,
		Product: n.Product, Logger: logger, Now: time.Now}
	_, err = db.Q().CreateUser(ctx, "admin", testHash, core.RolesOf(core.RoleAdmin), time.Now())
	check(t, err)
	check(t, applier.Sync(ctx))
	return n
}

func (n node) change(fn func(q store.Queries) error) {
	n.t.Helper()
	check(n.t, n.Applier.Change(ctx, fn))
}

// fill creates entries of every kind.
func (n node) fill() {
	n.t.Helper()
	now := time.Now().Add(-time.Hour)
	n.change(func(q store.Queries) error {
		custom, err := q.CreateCustomProfile(ctx, store.CustomProfile{Name: "Printer", Mode: store.ModeTolerant, MaxSize: 2048, RateLimit: 10, Hint: "x"})
		check(n.t, err)
		udp, err := q.CreateListener(ctx, store.Listener{Name: "UDP", Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514,
			Framing: store.FramingNewline, Enabled: true})
		check(n.t, err)
		_, err = q.CreateListener(ctx, store.Listener{Name: "TCP", Transport: store.TransportTCP, Address: "0.0.0.0", Port: 5514,
			Framing: store.FramingNewline, Enabled: true})
		check(n.t, err)
		printers, err := q.CreateGroup(ctx, "Printers", "Test", now)
		check(n.t, err)
		servers, err := q.CreateGroup(ctx, "Servers", "", now)
		check(n.t, err)
		_, err = q.CreateTarget(ctx, store.Target{Name: "SIEM", Host: "192.0.2.50", Port: 6000, Transport: store.TransportTCP, BufferMB: 64, Enabled: true,
			MinSeverity: "warning", Groups: []int64{printers, servers}})
		check(n.t, err)
		check(n.t, q.SetGroupPolicy(ctx, printers, store.CustomProfile{ID: custom, Mode: store.ModeTolerant, MaxSize: 2048, RateLimit: 10}.Policy()))
		check(n.t, q.SetGroupListeners(ctx, printers, []int64{udp}))
		check(n.t, q.SetGroupPolicy(ctx, servers, store.GroupPolicy{Mode: store.ModeRFC5424, MaxSize: 8192, RateLimit: 500, Profile: "rsyslog"}))
		_, err = q.ApproveSource(ctx, store.Approval{Address: "203.0.113.10", Alias: "printer", GroupID: printers, By: "admin", At: now})
		check(n.t, err)
		web, err := q.ApproveSource(ctx, store.Approval{Address: "203.0.113.11", GroupID: servers, By: "admin", At: now, ExpiresAt: time.Now().Add(time.Hour)})
		check(n.t, err)
		_, err = q.CreateNetwork(ctx, core.Network{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Name: "Lab", Active: true, CreatedBy: "admin",
			CreatedAt: now, ExpiresAt: time.Now().Add(time.Hour), GroupIDs: []int64{servers}, Excluded: []netip.Addr{netip.MustParseAddr("198.51.100.9")}})
		check(n.t, err)
		return errors.Join(q.SetSourceMode(ctx, web, store.ModeTolerant),
			q.IgnoreSource(ctx, store.IgnoredSource{Address: "203.0.113.99", Note: "scanner", CreatedBy: "admin", CreatedAt: now}),
			q.PutAnomalyReaction(ctx, core.AnomalyReaction{Indicator: "rate_spike", Address: "203.0.113.10", Kind: core.ReactionExclude,
				CreatedBy: "admin", CreatedAt: now}))
	})
	values := n.Settings.Values()
	values.UI.PageSize = 77
	check(n.t, n.Settings.Save(values, nil))
}

func (n node) state() pairstate.Document {
	n.t.Helper()
	check(n.t, n.Run(ctx))
	data, err := os.ReadFile(filepath.Join(n.Dir, pairstate.StateFile))
	check(n.t, err)
	d, err := pairstate.Decode(data)
	check(n.t, err)
	return d
}

func (n node) adopt(d pairstate.Document) pairstate.Result {
	n.t.Helper()
	data, err := json.Marshal(pairstate.Request{Replaces: n.state().Checksum, State: d})
	check(n.t, err)
	check(n.t, os.WriteFile(filepath.Join(n.Dir, pairstate.RequestFile), data, 0o600))
	check(n.t, n.Run(ctx))
	data, err = os.ReadFile(filepath.Join(n.Dir, pairstate.ResultFile))
	check(n.t, err)
	var result pairstate.Result
	check(n.t, json.Unmarshal(data, &result))
	return result
}

func (n node) config() string {
	n.t.Helper()
	data, err := os.ReadFile(n.conf)
	check(n.t, err)
	return string(data)
}

func TestAdoptCompleteState(t *testing.T) {
	a, b := newNode(t, "192.0.2.1:8443"), newNode(t, "192.0.2.2:8443")
	a.fill()
	// b has other ids, a target of the same name at another address, the
	// ports of the listeners exchanged and entries a does not know.
	b.change(func(q store.Queries) error {
		old, err := q.CreateGroup(ctx, "Old", "", time.Now())
		check(t, err)
		check(t, q.SetGroupPolicy(ctx, old, store.GroupPolicy{Mode: store.ModeRFC3164, MaxSize: 1024, RateLimit: 5}))
		_, err = q.ApproveSource(ctx, store.Approval{Address: "203.0.113.10", GroupID: old, By: "admin", At: time.Now()})
		check(t, err)
		_, err = q.ApproveSource(ctx, store.Approval{Address: "203.0.113.77", GroupID: old, By: "admin", At: time.Now()})
		check(t, err)
		_, err = q.CreateTarget(ctx, store.Target{Name: "gone", Host: "192.0.2.60", Port: 6000, Transport: store.TransportTCP, Enabled: true})
		check(t, err)
		_, err = q.CreateTarget(ctx, store.Target{Name: "SIEM", Host: "192.0.2.61", Port: 6000, Transport: store.TransportTCP, Enabled: true})
		check(t, err)
		_, err = q.CreateListener(ctx, store.Listener{Name: "TCP", Transport: store.TransportTCP, Address: "0.0.0.0", Port: 6514,
			Framing: store.FramingNewline, Enabled: true})
		check(t, err)
		_, err = q.CreateListener(ctx, store.Listener{Name: "other", Transport: store.TransportTCP, Address: "0.0.0.0", Port: 5514,
			Framing: store.FramingNewline, Enabled: true})
		return err
	})

	want := a.state()
	if result := b.adopt(want); !result.Adopted || result.Error != "" {
		t.Fatalf("adoption: %+v", result)
	}
	if got := b.state(); pairstate.Compare(got.Head(), want.Head()) != pairstate.Same || string(got.Content) != string(want.Content) {
		t.Errorf("state after the adoption:\n%s\nwant\n%s", got.Content, want.Content)
	}
	if *b.prepared != 1 {
		t.Errorf("the certificates were read %d times", *b.prepared)
	}
	targets, err := b.db.Q().ListTargets(ctx)
	check(t, err)
	if len(targets) != 1 || targets[0].ID != 2 || targets[0].Host != "192.0.2.50" || targets[0].MinSeverity != "warning" || len(targets[0].Groups) != 2 {
		t.Errorf("targets = %+v", targets)
	}
	values := b.Settings.Values()
	if values.UI.PageSize != 77 || values.Web.Listen != b.Settings.Values().Web.Listen || values.Web.Listen == a.Settings.Values().Web.Listen {
		t.Errorf("settings: page size %d, web %s", values.UI.PageSize, values.Web.Listen)
	}
	if text := b.config(); !strings.Contains(text, "192.0.2.50") || strings.Contains(text, "192.0.2.6") {
		t.Errorf("syslog-ng configuration:\n%s", text)
	}

	// A withdrawn approval disappears on the partner.
	a.change(func(q store.Queries) error {
		client, err := q.ClientByAddress(ctx, "203.0.113.10")
		check(t, err)
		return q.DeleteClient(ctx, client.ID)
	})
	if result := b.adopt(a.state()); !result.Adopted || result.Error != "" {
		t.Fatalf("second adoption: %+v", result)
	}
	if _, err := b.db.Q().ClientByAddress(ctx, "203.0.113.10"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted source: %v", err)
	}
}

func TestExpiryIsNoNewState(t *testing.T) {
	a := newNode(t, "192.0.2.1:8443")
	a.fill()
	first := a.state()
	a.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if got := a.state(); got.Checksum != first.Checksum {
		t.Error("an expired approval became a new state")
	}
	_, err := a.db.Q().EndExpiredSources(ctx, a.Now())
	check(t, err)
	if got := a.state(); got.Checksum != first.Checksum {
		t.Error("an ended approval became a new state")
	}
	b := newNode(t, "192.0.2.2:8443")
	b.Now = a.Now
	if result := b.adopt(first); !result.Adopted || result.Error != "" {
		t.Errorf("adoption with an expired approval: %+v", result)
	}
}

func TestRejectedStateChangesNothing(t *testing.T) {
	a, b := newNode(t, "192.0.2.1:8443"), newNode(t, "192.0.2.2:8443")
	a.fill()
	before, config := b.state(), b.config()
	unchanged := func(step string) {
		t.Helper()
		if got := b.state(); got.Checksum != before.Checksum || b.config() != config || b.Settings.Values().UI.PageSize == 77 {
			t.Errorf("%s: state, configuration or settings changed", step)
		}
	}
	b.syslogNG.check = errors.New("syntax error")
	if result := b.adopt(a.state()); result.Adopted || result.Error == "" {
		t.Errorf("rejected by syslog-ng: %+v", result)
	}
	b.syslogNG.check = nil
	unchanged("rejected by syslog-ng")

	good := a.state().Content
	for name, damage := range map[string]func(*Content){
		"no administrator":      func(c *Content) { c.Users[0].Role = "viewer" },
		"injected severity":     func(c *Content) { c.Targets[0].MinSeverity = "err)); }; #" },
		"unknown target group":  func(c *Content) { c.Targets[0].Groups = []string{"nobody"} },
		"injected target":       func(c *Content) { c.Targets[0].Host = "192.0.2.1\"); };" },
		"address of one node":   func(c *Content) { c.Listeners[0].Address = "192.0.2.1" },
		"privileged port":       func(c *Content) { c.Listeners[0].Port = 514 },
		"unknown group":         func(c *Content) { c.Sources[0].Group = "missing" },
		"unknown listener":      func(c *Content) { c.Groups[0].Listeners = []string{"missing"} },
		"unknown profile":       func(c *Content) { c.Groups[0].CustomProfile = "missing" },
		"unknown format":        func(c *Content) { c.Groups[0].Mode = "any" },
		"address not canonical": func(c *Content) { c.Sources[0].Address = "203.0.113.010" },
		"invalid settings":      func(c *Content) { c.Settings = "unknown: 1\n" },
		"doubled entry":         func(c *Content) { c.Sources = append(c.Sources, c.Sources[0]) },
	} {
		damaged := new(Content)
		check(t, json.Unmarshal(good, damaged))
		damage(damaged)
		data, err := json.Marshal(damaged)
		check(t, err)
		adopted, err := b.Adopt(ctx, data, time.Now(), func(core.Queries) error { return nil })
		if adopted || err == nil {
			t.Errorf("%s: adopted", name)
		}
		unchanged(name)
	}

	b.syslogNG.reload = errors.New("not running")
	if result := b.adopt(a.state()); !result.Adopted || result.Error == "" {
		t.Errorf("not loaded by syslog-ng: %+v", result)
	}
}
