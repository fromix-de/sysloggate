package policy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/syslogconf"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

type switchController struct {
	failCheck, failReload bool
}

func (c *switchController) Check(context.Context) error {
	if c.failCheck {
		return errors.New("syntax error")
	}
	return nil
}

func (c *switchController) Reload(context.Context) error {
	if c.failReload {
		return errors.New("not running")
	}
	return nil
}

func newTestApplier(t *testing.T) (*Applier, *store.Store, *switchController, config.Config) {
	t.Helper()
	root := filepath.ToSlash(t.TempDir())
	cfg := config.Defaults()
	cfg.SyslogNG.ConfDir, cfg.SyslogNG.ListDir = path.Join(root, "conf.d"), path.Join(root, "lists")
	for _, dir := range []string{cfg.SyslogNG.ConfDir, cfg.SyslogNG.ListDir} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	controller := &switchController{}
	noCertificates := func(context.Context) (tlscert.Status, error) { return tlscert.Status{}, nil }
	return NewApplier(db, cfg, controller, noCertificates, slog.New(slog.NewTextHandler(io.Discard, nil))), db, controller, cfg
}

func addListener(ctx context.Context, port int, transport string) func(store.Queries) error {
	return func(q store.Queries) error {
		_, err := q.CreateListener(ctx, store.Listener{Name: transport, Transport: transport, Address: "192.0.2.1", Port: port,
			Framing: store.FramingNewline, Enabled: true})
		return err
	}
}

func TestRejectedConfigurationRollsBackFilesAndDatabase(t *testing.T) {
	ctx := context.Background()
	applier, db, controller, cfg := newTestApplier(t)
	if err := applier.Change(ctx, addListener(ctx, 5514, store.TransportUDP)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.ConfFilePath())
	if err != nil || !strings.Contains(string(before), "port(5514)") {
		t.Fatalf("configuration = %q, %v", before, err)
	}
	controller.failCheck = true
	if err := applier.Change(ctx, addListener(ctx, 6601, store.TransportTCP)); !errors.Is(err, syslogconf.ErrRejected) {
		t.Fatalf("err = %v, want ErrRejected", err)
	}
	listeners, err := db.Q().ListListeners(ctx)
	if err != nil || len(listeners) != 1 {
		t.Errorf("database change was committed: %v, %v", listeners, err)
	}
	after, err := os.ReadFile(cfg.ConfFilePath())
	if err != nil || string(after) != string(before) {
		t.Errorf("previous file not restored: %v", err)
	}
	events, err := db.Q().SystemEvents(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil || len(events) != 1 || events[0].Kind != store.EventSyslogConfig {
		t.Errorf("events = %+v, %v", events, err)
	}
}

func TestFailedReloadKeepsChangeAndReportsIt(t *testing.T) {
	ctx := context.Background()
	applier, db, controller, _ := newTestApplier(t)
	controller.failReload = true
	if err := applier.Change(ctx, addListener(ctx, 5514, store.TransportUDP)); !errors.Is(err, syslogconf.ErrNotReloaded) {
		t.Fatalf("err = %v, want ErrNotReloaded", err)
	}
	if listeners, err := db.Q().ListListeners(ctx); err != nil || len(listeners) != 1 || applier.Status().LastError == "" {
		t.Errorf("listeners = %v, %v, status %+v", listeners, err, applier.Status())
	}
}

func TestMissingCertificateIsNamed(t *testing.T) {
	ctx := context.Background()
	applier, _, _, _ := newTestApplier(t)
	if err := applier.Change(ctx, addListener(ctx, 6514, store.TransportTLS)); !errors.Is(err, tlscert.ErrNoServerCertificate) {
		t.Fatalf("err = %v, want ErrNoServerCertificate", err)
	}
}
