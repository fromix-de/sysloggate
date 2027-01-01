package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
	corejobs "github.com/fromix-de/libgate/jobs"
	"github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/policy"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

var logger = slog.New(slog.NewTextHandler(io.Discard, nil))

func newStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

type countingController struct{ reloads int }

func (*countingController) Check(context.Context) error { return nil }
func (c *countingController) Reload(context.Context) error {
	c.reloads++
	return nil
}

func TestEndApprovals(t *testing.T) {
	ctx := context.Background()
	db := newStore(t)
	root := filepath.ToSlash(t.TempDir())
	cfg := config.Defaults()
	cfg.SyslogNG.ConfDir, cfg.SyslogNG.ListDir = path.Join(root, "conf.d"), path.Join(root, "lists")
	for _, dir := range []string{cfg.SyslogNG.ConfDir, cfg.SyslogNG.ListDir} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	controller := &countingController{}
	applier := policy.NewApplier(db, cfg, controller, func(context.Context) (tlscert.Status, error) { return tlscert.Status{}, nil }, logger)
	var id int64
	if err := applier.Change(ctx, func(q store.Queries) error {
		group, err := q.CreateGroup(ctx, "Servers", "", time.Now())
		if err != nil {
			return err
		}
		if err := q.SetGroupPolicy(ctx, group, store.GroupPolicy{Mode: store.ModeRFC5424, MaxSize: 8192, RateLimit: 100}); err != nil {
			return err
		}
		id, err = q.ApproveSource(ctx, store.Approval{Address: "192.0.2.5", GroupID: group, By: "admin", At: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	task := corejobs.EndApprovals(db.Q(), applier.Change, "hosts", store.Queries.CountExpiredSources, store.Queries.EndExpiredSources, logger)
	if err := task(ctx); err != nil || controller.reloads != 1 {
		t.Fatalf("a valid approval caused a reload: %d, %v", controller.reloads, err)
	}
	if err := db.Q().SetSourceExpiry(ctx, id, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := task(ctx); err != nil {
		t.Fatal(err)
	}
	source, err := db.Q().SourceByID(ctx, id)
	if err != nil || source.Active {
		t.Errorf("source = %+v, %v", source, err)
	}
	conf, err := os.ReadFile(cfg.ConfFilePath())
	if err != nil || controller.reloads != 2 || strings.Contains(string(conf), "sources_g") {
		t.Errorf("reloads = %d, %v, configuration:\n%s", controller.reloads, err, conf)
	}
}

// TestCheckCertificates checks the system events of an expiring certificate
// and of a helper that does not answer.
func TestCheckCertificates(t *testing.T) {
	ctx := context.Background()
	db := newStore(t)
	status, err := json.Marshal(map[string]any{"status": tlscert.Status{Slots: map[tlscert.Slot]tlscert.SlotStatus{
		tlscert.Server: {Found: true, Cert: &cert.Certificate{NotAfter: time.Now().Add(5 * 24 * time.Hour)}},
		tlscert.Client: {Found: true, Cert: &cert.Certificate{NotAfter: time.Now().Add(90 * 24 * time.Hour)}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var helperErr error
	certs := tlscert.NewService(func(context.Context, []string, []byte) ([]byte, error) { return status, helperErr }, "/etc/sysloggate/config.yaml")
	task := CheckCertificates(certs, db, func() int { return 30 }, new(notify.Board))
	if err := task(ctx); err != nil {
		t.Fatal(err)
	}
	helperErr = errors.New("timeout")
	if err := task(ctx); err == nil {
		t.Error("a failed helper call is not reported")
	}
	events, err := db.Q().SystemEvents(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil || len(events) != 2 {
		t.Fatalf("events = %+v, %v", events, err)
	}
	for _, event := range events {
		if event.Kind == store.EventCertExpiry && !strings.HasPrefix(event.Detail, "server ") {
			t.Errorf("event = %+v", event)
		}
	}
}
