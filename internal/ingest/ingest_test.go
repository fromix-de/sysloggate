package ingest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/store"
)

func TestIngestStoresMessagesWithoutCreatingSources(t *testing.T) {
	t.Run("all", func(t *testing.T) { testIngest(t, true) })
	t.Run("rejected only", func(t *testing.T) { testIngest(t, false) })
}

func testIngest(t *testing.T, keepAccepted bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "events.log")
	content := "2\t1765620000.250\ts_sg_l1\t192.0.2.7\taccepted\tg1/rfc5424/8192\t4\t6\tweb-01\tsshd\t5\thello\t\n" +
		"this line is malformed\n" +
		"2\t1765620001.000\ts_sg_l1\t192.0.2.8\tunknown\t\t1\t5\t\t\t4\ttext\t\n"
	if err := os.WriteFile(journalPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, filepath.Join(dir, "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	group, err := db.Q().CreateGroup(ctx, "Linux", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	source, err := db.Q().ApproveSource(ctx, store.Approval{Address: "192.0.2.7", Alias: "web", GroupID: group, By: "admin", At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	broker := events.NewBroker[[]View](1)
	updates, unsubscribe, err := broker.Subscribe()
	if err != nil {
		t.Fatal(err)
	}
	defer unsubscribe()
	ptr := dnsptr.NewWorker(func() dnsptr.Resolver { return dnsptr.Resolver{Server: "127.0.0.1:1", Timeout: time.Millisecond} },
		db.Store, dnsptr.WorkerSettings{QueueSize: 4}, logger)
	cfg := config.Defaults()
	cfg.SyslogNG.Journal = journalPath
	cfg.Logs.PollInterval, cfg.Logs.BatchSize, cfg.Logs.BatchInterval = 10*time.Millisecond, 10, 20*time.Millisecond
	cfg.Logs.ReadExistingOnFirstRun = true
	log := New(cfg, db, broker, ptr, func() bool { return keepAccepted }, logger)
	done := make(chan error, 1)
	go func() { done <- log.Run(ctx) }()

	select {
	case views := <-updates:
		if len(views) != 2 || views[0].SourceID != source || views[0].SourceName != "web" || views[1].SourceID != 0 ||
			views[1].SourceName != "192.0.2.8" {
			t.Fatalf("views = %+v", views)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no update published")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("ingester stopped with %v", err)
	}

	q := db.Q()
	clients, err := q.ListClients(context.Background())
	if err != nil || len(clients) != 1 || clients[0].LastSeenAt.IsZero() {
		t.Fatalf("sources = %+v, %v", clients, err)
	}
	messages, err := q.ListMessages(context.Background(), store.MessageFilter{Limit: 10})
	stored := 1
	if keepAccepted {
		stored = 2
	}
	if err != nil || len(messages) != stored || messages[0].Verdict != store.VerdictUnknown {
		t.Fatalf("messages = %+v, %v", messages, err)
	}
	if accepted, err := q.LatestAccepted(context.Background()); err != nil || accepted.IsZero() {
		t.Errorf("latest accepted message: %v, %v", accepted, err)
	}
	if offset, err := q.GetMeta(context.Background(), "journal.offset"); err != nil || offset != strconv.Itoa(len(content)) {
		t.Fatalf("stored offset = %q, %v (file size %d)", offset, err, len(content))
	}
}
