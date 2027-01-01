package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/backup"
	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	"github.com/fromix-de/libgate/module"
	corenotify "github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/libgate/pairstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/libgate/webui/webuitest"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/ingest"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/locales"
	"github.com/fromix-de/sysloggate/internal/notify"
	"github.com/fromix-de/sysloggate/internal/policy"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

const testPassword = "correct horse battery"

// testVersion is the version shown in the footer.
var testVersion = "1.2.3"

// fakeController replaces syslog-ng.
type fakeController struct {
	checkErr error
	reloads  int
}

func (c *fakeController) Check(context.Context) error { return c.checkErr }
func (c *fakeController) Reload(context.Context) error {
	c.reloads++
	return nil
}

type testEnv struct {
	problems    []delivery.Problem
	targetStats map[int64]store.TargetStats
	broker      *events.Broker[[]ingest.View]
	handler     http.Handler
	store       *store.Store
	browsers    *webuitest.Browsers
	live        *settings.Live
	controller  *fakeController
	// confFile is the generated configuration.
	confFile string
	// certCalls records the helper actions; certStatus is its JSON answer.
	certCalls  []string
	certStatus string
	certs      *tlscert.Service
	notifier   *corenotify.Service
	backups    *backup.Service
	// pair is the pair the node belongs to, nil without one.
	pair *pairstate.Status
}

func must[T any](t *testing.T) func(T, error) T {
	return func(value T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWith(t, func(*config.Config) {})
}

// newTestEnvWith lets the caller change the configuration first.
func newTestEnvWith(t *testing.T, change func(*config.Config)) *testEnv {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	root := filepath.ToSlash(t.TempDir())
	cfg := config.Defaults()
	cfg.Auth.BcryptCost = 10
	cfg.Auth.FailureDelay = 0
	cfg.UI.DefaultLanguage = "en"
	cfg.UI.Timezone = "UTC"
	cfg.SettingsFile = path.Join(root, "settings.yaml")
	cfg.Path = path.Join(root, "config.yaml")
	change(&cfg)
	if err := os.WriteFile(filepath.FromSlash(cfg.Path), []byte("# test configuration\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := must[*store.Store](t)(store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second))
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	for name, role := range map[string]core.Role{"admin": core.RoleAdmin, "rules": core.RoleRules, "approval": core.RoleApproval, "audit": core.RoleAudit, "viewer": core.RoleViewer} {
		hash := must[string](t)(webui.HashPassword(testPassword, cfg.Auth.BcryptCost))
		must[int64](t)(db.Q().CreateUser(ctx, name, hash, core.RolesOf(role), time.Now()))
	}
	catalog, err := locales.Load("", "en")
	if err != nil {
		t.Fatal(err)
	}
	live, _, err := settings.Format.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The settings check for paths of the target system, so the directories of
	// the test are set afterwards.
	cfg.SyslogNG.ConfDir = path.Join(root, "conf.d")
	cfg.SyslogNG.ListDir = path.Join(root, "lists")
	for _, dir := range []string{cfg.SyslogNG.ConfDir, cfg.SyslogNG.ListDir} {
		if err := os.Mkdir(filepath.FromSlash(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	broker := events.NewBroker[[]ingest.View](4)
	env := &testEnv{store: db, broker: broker, live: live, controller: &fakeController{}, targetStats: map[int64]store.TargetStats{1: {Written: 7}},
		confFile:   filepath.FromSlash(path.Join(cfg.SyslogNG.ConfDir, cfg.SyslogNG.ConfFileName)),
		certStatus: `{"slots":{},"bundles":{},"checked_at":"2026-01-01T00:00:00Z"}`}
	paired := func() *pairstate.Status { return env.pair }
	auth := must[*webui.Authenticator](t)(webui.NewAuthenticator(db.Store, live, paired, logger))
	env.certs = tlscert.NewService(func(_ context.Context, args []string, _ []byte) ([]byte, error) {
		env.certCalls = append(env.certCalls, args[len(args)-1])
		return []byte(`{"status":` + env.certStatus + `}`), nil
	}, cfg.Path)
	applier := policy.NewApplier(db, cfg, env.controller, env.certs.Status, logger)
	product := Product()
	renderer := must[*webui.Renderer](t)(webui.NewRenderer(webui.RendererSettings{Product: product, Settings: live, Version: testVersion, Status: applier.Status},
		catalog, logger))
	var server *Server
	modules := must[*module.Set](t)(module.Load(cfg.Modules, module.Env{Product: "sysloggate", Logger: logger, Store: db.Store, Pages: renderer,
		Reauthenticate: auth.Reauthenticate, Pair: paired,
		Audit: func(r *http.Request, action, details string) error {
			return server.Audit(r.Context(), db.Store.Q(), r, action, details)
		}}))
	env.backups = &backup.Service{Info: config.Product, Store: db.Store, Settings: live, Dir: t.TempDir(), Logger: logger, Now: time.Now}
	env.notifier = &corenotify.Service{Store: db.Store, Settings: live, Source: notify.Source{Store: db, Live: live}, Service: config.Product.Service,
		Catalog: catalog, Hostname: "log01", Logger: logger, Now: time.Now}
	server = NewServer(Deps{
		Core: webui.Deps{Product: product, Config: cfg.Base, Settings: live, Store: db.Store, Catalog: catalog, Notifier: env.notifier, Backups: env.backups,
			Modules: modules, Renderer: renderer, Auth: auth, Logger: logger, Pair: paired, Hostname: "log01", Version: testVersion},
		Live: live, Certificates: env.certs, Store: db, Applier: applier, Broker: broker,
		TargetProblems: func() []delivery.Problem { return env.problems },
		TargetStats: func(context.Context) (map[int64]store.TargetStats, error) {
			return env.targetStats, nil
		},
		PTR: dnsptr.NewWorker(func() dnsptr.Resolver { return dnsptr.Resolver{Server: "127.0.0.1:53", Timeout: time.Second} }, db.Store,
			dnsptr.WorkerSettings{QueueSize: 1}, logger),
	})
	env.handler = must[http.Handler](t)(server.Handler())
	env.browsers = &webuitest.Browsers{Handler: env.handler, Password: testPassword}
	return env
}

// seed creates one group, host, listener and target and a message of every
// kind that can be decided on.
func TestExcerpt(t *testing.T) {
	for text, want := range map[string]string{
		strings.Repeat("ä", excerptRunes):                        "",
		strings.Repeat("ä", excerptRunes+1):                      strings.Repeat("ä", excerptRunes),
		strings.Repeat("a", 120) + " " + strings.Repeat("b", 90): strings.Repeat("a", 120),
	} {
		if got := excerpt(text); got != want {
			t.Errorf("excerpt(%.10s…) = %q", text, got)
		}
	}
}

// TestDelivery checks the transmission state in the logs and its update.
func TestDelivery(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	ctx, q, now := context.Background(), env.store.Q(), time.Now()
	message := store.Message{Time: now, Address: "192.0.2.5", Verdict: store.VerdictAccepted, Text: "x"}
	for _, targets := range [][]int64{{1}, {}} {
		message.Targets = targets
		must[int64](t)(q.InsertMessage(ctx, message))
	}
	const open = `id="delivery-5" data-delivery="5"`
	for _, page := range []string{"/log", "/clients/1"} {
		body := env.get(page, "viewer").Body.String()
		if !strings.Contains(body, open) || !strings.Contains(body, "being transmitted: SIEM") || !strings.Contains(body, "not forwarded") {
			t.Errorf("%s does not show the targets", page)
		}
		if strings.Contains(body, "delivery-1\"") || strings.Contains(body, "delivery-3\"") {
			t.Errorf("%s shows targets that were not recorded", page)
		}
	}
	if err := q.SaveTargetDelivery(ctx, store.TargetDelivery{TargetID: 1, SentUntil: now}); err != nil {
		t.Fatal(err)
	}
	body := env.get("/log/delivery?ids=5,6,99", "viewer").Body.String()
	if !strings.Contains(body, "transmitted: SIEM") || strings.Contains(body, "data-delivery") || !strings.Contains(body, `id="delivery-6"`) {
		t.Errorf("update = %s", body)
	}
	for _, ids := range []string{"x", strings.Repeat("1,", 200) + "1"} {
		if response := env.get("/log/delivery?ids="+ids, "viewer"); response.Code != http.StatusBadRequest {
			t.Errorf("ids %.10s: %d", ids, response.Code)
		}
	}
}

func (e *testEnv) seed(t *testing.T) {
	t.Helper()
	ctx, q, now := context.Background(), e.store.Q(), time.Now()
	group := must[int64](t)(q.CreateGroup(ctx, "Servers", "", now))
	if err := q.SetGroupPolicy(ctx, group, store.GroupPolicy{Mode: store.ModeRFC5424, MaxSize: 8192, RateLimit: 100}); err != nil {
		t.Fatal(err)
	}
	must[int64](t)(q.ApproveSource(ctx, store.Approval{Address: "192.0.2.5", Alias: "srv-web", GroupID: group, By: "admin", At: now}))
	listener := must[int64](t)(q.CreateListener(ctx, store.Listener{Name: "Network", Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514,
		Framing: store.FramingNewline, Enabled: true}))
	must[int64](t)(q.CreateTarget(ctx, store.Target{Name: "SIEM", Host: "siem.example.com", Port: 514, Transport: store.TransportTCP, Enabled: true}))
	messages := []store.Message{
		{Address: "192.0.2.5", Verdict: store.VerdictAccepted, Facility: 3, Severity: 6, Text: "started"},
		{Address: "192.0.2.9", Verdict: store.VerdictUnknown, Facility: store.Unparsed, Severity: store.Unparsed, Text: "<13>hello"},
		{Address: "192.0.2.5", Verdict: store.VerdictDiscarded, Reason: journal.ReasonIsRFC3164, Facility: store.Unparsed, Severity: store.Unparsed, Text: "<13>old <b>"},
		{Address: "192.0.2.5", Verdict: store.VerdictDiscarded, Reason: journal.ReasonTooLarge, Facility: store.Unparsed, Severity: store.Unparsed, Size: 9000, Text: "<13>1 big"},
	}
	for i := range messages {
		messages[i].Time, messages[i].ListenerID = now, listener
		must[int64](t)(q.InsertMessage(ctx, messages[i]))
	}
	if err := q.AddStats(ctx, messages); err != nil {
		t.Fatal(err)
	}
}

func (e *testEnv) get(target, user string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	e.browsers.Authorize(request, user)
	recorder := httptest.NewRecorder()
	e.handler.ServeHTTP(recorder, request)
	return recorder
}

// missingText matches a text key shown instead of its text.
var missingText = regexp.MustCompile(`>\s*[a-z_]+\.[a-z_0-9]+(?:\.[a-z_0-9]+)*\s*<|%!`)

func TestPagesRender(t *testing.T) {
	pages := []string{"/", "/stats", "/log", "/log?show=rejected&client=192.0.2.5", "/log/open", "/ignored", "/approve/1", "/approve/2",
		"/approve/3", "/approve/4", "/clients", "/clients/1", "/groups", "/groups/1", "/profiles", "/networks"}
	env := newTestEnv(t)
	check := func(page, user string) {
		response := env.get(page, user)
		body := response.Body.String()
		if response.Code != http.StatusOK || !strings.Contains(body, "</html>") {
			t.Errorf("%s as %s: %d %s", page, user, response.Code, body)
			return
		}
		// A message class and file names look like text keys.
		body = strings.NewReplacer(">daemon.info<", "><", ">sysloggate.db<", "><", ">config.yaml<", "><", ">settings.yaml<", "><").Replace(body)
		if found := missingText.FindString(body); found != "" {
			t.Errorf("%s as %s: missing text %q", page, user, found)
		}
	}
	for _, page := range []string{"/", "/stats", "/log", "/log/open", "/clients", "/groups", "/?view=overview", "/setup",
		"/settings?tab=listeners", "/settings?tab=targets", "/settings?tab=certificates"} {
		check(page, "admin")
	}
	env.seed(t)
	for _, page := range pages {
		check(page, "admin")
		check(page, "viewer")
	}
	for _, page := range []string{"/settings", "/settings?tab=messages", "/settings?tab=anomalies", "/settings?tab=notifications", "/settings?tab=backup", "/audit",
		"/?view=overview", "/setup", "/settings?tab=listeners", "/settings?tab=targets", "/settings?tab=certificates"} {
		check(page, "admin")
	}
	if body := env.get("/log", "admin").Body.String(); strings.Contains(body, "old <b>") {
		t.Error("message text is not escaped")
	}
}

// TestDocumentation checks that the system documentation describes the
// function of syslogGate.
func TestDocumentation(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	response := env.post(t, "/documentation", "admin", url.Values{"days": {"90"}})
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.HasPrefix(body, "%PDF-") {
		t.Fatalf("documentation: %d", response.Code)
	}
	for _, want := range []string{"RFC 5424", "OPS.1.1.5.A3", "DER.1.A6"} {
		if !strings.Contains(body, want) {
			t.Errorf("documentation misses %q", want)
		}
	}
	if response := env.post(t, "/documentation", "viewer", url.Values{"days": {"90"}}); response.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", response.Code)
	}
}

// TestProblemsAreShown checks that the overview names a target without
// messages, for viewers as well.
func TestProblemsAreShown(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	env.problems = []delivery.Problem{{Name: "SIEM Berlin", State: delivery.Waiting, Since: time.Now().Add(-time.Hour)}}
	for _, user := range []string{"admin", "viewer"} {
		if body := env.get("/?view=overview", user).Body.String(); !strings.Contains(body, "SIEM Berlin") {
			t.Errorf("%s: the overview does not name the problem", user)
		}
	}
}
