package web

import (
	"bufio"
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/ingest"
	"github.com/fromix-de/sysloggate/internal/redact"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// TestReveal checks that every page blackens sensitive data until an
// administrator asks for it.
func TestReveal(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	ctx, q := context.Background(), env.store.Q()
	const secret = "geheim-4711"
	message := store.Message{Time: time.Now(), Address: "192.0.2.5", Verdict: store.VerdictAccepted, Text: "login password=" + secret}
	must[int64](t)(q.InsertMessage(ctx, message))
	message.Address, message.Verdict = "192.0.2.77", store.VerdictUnknown
	must[int64](t)(q.InsertMessage(ctx, message))
	pages := []string{"/log", "/clients/1", "/log/open", "/approve/6"}
	check := func(step, user string, visible bool) {
		t.Helper()
		for _, page := range pages {
			body := env.get(page, user).Body.String()
			if strings.Contains(body, secret) != visible || strings.Contains(body, redact.Mask) == visible {
				t.Errorf("%s: %s as %s: want visible %v", step, page, user, visible)
			}
		}
		if found := strings.Contains(env.get("/log?q="+secret, user).Body.String(), "login password"); found != visible {
			t.Errorf("%s: search as %s found the message: %v", step, user, found)
		}
		if line := env.liveRow(t, user, message); strings.Contains(line, secret) != visible {
			t.Errorf("%s: live row as %s: %s", step, user, line)
		}
	}
	check("at first", "admin", false)
	check("at first", "viewer", false)
	if !strings.Contains(env.get("/log?q=login", "viewer").Body.String(), "login password") {
		t.Error("search for visible text found nothing")
	}

	show := url.Values{"show": {"1"}, "return_to": {"/log?q=x"}}
	if response := env.post(t, "/log/reveal", "viewer", show); response.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", response.Code)
	}
	if response := env.post(t, "/log/reveal", "admin", show); response.Header().Get("Location") != "/log?q=x" {
		t.Errorf("redirect to %q", response.Header().Get("Location"))
	}
	check("after the switch", "admin", true)
	check("after the switch", "viewer", false)
	if audit, err := q.ListAudit(ctx, core.AuditFilter{}, 0, 1); err != nil || len(audit) != 1 || audit[0].Action != "log.reveal" || audit[0].Details != "/log" {
		t.Errorf("audit = %+v, %v", audit, err)
	}
	env.post(t, "/log/reveal", "admin", url.Values{"return_to": {"/log"}})
	check("switched back", "admin", false)
}

// TestSearchPages: hits in blackened parts neither leave gaps nor lead to
// another page, and the link to the older messages keeps the filter.
func TestSearchPages(t *testing.T) {
	env := newTestEnv(t)
	values := env.live.Values()
	values.UI.PageSize = 10
	if err := env.live.Save(values, nil); err != nil {
		t.Fatal(err)
	}
	insert := func(count int, text string) {
		for range count {
			must[int64](t)(env.store.Q().InsertMessage(t.Context(), store.Message{Time: time.Now(), Address: "192.0.2.5", Verdict: store.VerdictAccepted, Text: text}))
		}
	}
	insert(12, "visible needle & more")
	insert(30, "login password=needle")
	insert(30, "login password=other")
	older := regexp.MustCompile(`<a href="(/log\?[^"]*before=[^"]*)"`)
	if page := env.get("/log?q=other", "viewer").Body.String(); older.MatchString(page) || strings.Contains(page, "login password") {
		t.Error("the search tells what is blackened")
	}
	page := env.get("/log?q=needle&client=192.0.2.5", "viewer").Body.String()
	link := older.FindStringSubmatch(page)
	if strings.Count(page, "visible needle") < 10 || link == nil {
		t.Fatalf("first page, link %q", link)
	}
	next := html.UnescapeString(link[1])
	if target := must[*url.URL](t)(url.Parse(next)).Query(); target.Get("q") != "needle" || target.Get("client") != "192.0.2.5" {
		t.Errorf("link without the filter: %s", next)
	}
	if page = env.get(next, "viewer").Body.String(); !strings.Contains(page, "visible needle") || older.MatchString(page) {
		t.Error("second page")
	}
}

func TestRevealEnds(t *testing.T) {
	now := time.Now()
	v := reveals{until: map[string]time.Time{}}
	v.set("admin", now.Add(revealTime))
	if !v.active("admin", now) || v.active("admin", now.Add(revealTime)) || v.active("other", now) {
		t.Error("wrong period")
	}
}

// liveRow publishes a message and returns its row of the live log.
func (e *testEnv) liveRow(t *testing.T, user string, message store.Message) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server := httptest.NewServer(e.handler)
	defer server.Close()
	request := must[*http.Request](t)(http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/events", nil))
	e.browsers.Authorize(request, user)
	response := must[*http.Response](t)(server.Client().Do(request))
	defer cancel()
	defer response.Body.Close()
	e.broker.Publish([]ingest.View{{Message: message}})
	var row strings.Builder
	lines := bufio.NewScanner(response.Body)
	for lines.Scan() {
		row.WriteString(lines.Text())
		if strings.Contains(lines.Text(), "</tr>") {
			return row.String()
		}
	}
	t.Fatalf("no live row: %v", lines.Err())
	return ""
}

func TestMessageSettings(t *testing.T) {
	env := newTestEnv(t)
	if !strings.Contains(env.get("/settings?tab=messages", "admin").Body.String(), "No target is active") {
		t.Error("no warning without a target")
	}
	env.post(t, "/settings/messages", "admin", url.Values{"keep_accepted": {"1h"}})
	if keep := env.live.Values().Messages.KeepAccepted; keep != settings.KeepHour {
		t.Errorf("keep = %s", keep)
	}
	env.post(t, "/settings/messages", "admin", url.Values{"keep_accepted": {"2h"}})
	if keep := env.live.Values().Messages.KeepAccepted; keep != settings.KeepHour {
		t.Errorf("invalid value stored: %s", keep)
	}
	if !strings.Contains(env.get("/log", "viewer").Body.String(), "kept for 1 hour") {
		t.Error("the log does not tell the retention")
	}
}
