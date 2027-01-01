package web

import (
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/fromix-de/libgate/webui/webuitest"
	"github.com/fromix-de/sysloggate/internal/store"
)

// TestSettingsFormsTakeEffect saves each settings form in the draft,
// activates it and reads the page again.
func TestSettingsFormsTakeEffect(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	site := webuitest.Site{Password: testPassword,
		Get:  func(path string) *httptest.ResponseRecorder { return env.get(path, "admin") },
		Post: func(path string, form url.Values) *httptest.ResponseRecorder { return env.post(t, path, "admin", form) }}
	site.Applied(t, []webuitest.Change{
		{Page: "/settings?tab=display", Action: "/settings/display", Set: map[string]string{"product_footer": "Fußzeile", "page_size": "55"}},
		{Page: "/settings?tab=messages", Action: "/settings/messages", Set: map[string]string{"keep_accepted": "24h"}},
		{Page: "/settings?tab=anomalies", Action: "/settings/anomalies", Set: map[string]string{"silent_hosts_hours": "9", "certificate_warn_days": "21"}},
		{Page: "/settings?tab=notifications", Action: "/settings/notifications", Set: map[string]string{"enabled": "1", "recipients": "admin@example.org", "sender": "gate@example.org", "time": "05:15"}},
		{Page: listenersPage, Action: listenersPath, Match: map[string]string{"id": "1"}, Set: map[string]string{"name": "Office", "port": "6000"}},
		{Page: targetsPage, Action: targetsPath, Match: map[string]string{"id": "1"}, Set: map[string]string{"port": "1514", "buffer_mb": "64"}},
		{Page: "/settings?tab=backup", Action: "/settings/backup/schedule", Set: map[string]string{"enabled": "1", "keep": "9"}},
	})
}

// TestEndpointsInDraft checks that a change of the lists waits in the draft
// and that a form syslog-ng could not use is refused before.
func TestEndpointsInDraft(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	site := webuitest.Site{Password: testPassword,
		Get:  func(path string) *httptest.ResponseRecorder { return env.get(path, "admin") },
		Post: func(path string, form url.Values) *httptest.ResponseRecorder { return env.post(t, path, "admin", form) }}
	add := webuitest.Change{Page: listenersPage, Action: listenersPath, Match: map[string]string{"id": "", "kind": ""}}
	form := site.Form(t, add)
	form.Set("name", "TLS")
	env.submit(t, listenersPath, "err=no_server_certificate", form)
	taken := must[[]store.Listener](t)(env.store.Q().ListListeners(t.Context()))[0]
	for _, set := range []map[string]string{{"name": taken.Name, "transport": "tcp", "port": "6001"},
		{"name": "Other", "transport": taken.Transport, "address": taken.Address, "port": strconv.Itoa(taken.Port)}} {
		form = site.Form(t, add)
		for name, value := range set {
			form.Set(name, value)
		}
		env.submit(t, listenersPath, "err=exists", form)
	}
	add.Set = map[string]string{"name": "TCP", "transport": "tcp", "port": "6000"}
	site.Draft(t, add)
	site.Draft(t, webuitest.Change{Page: targetsPage, Action: targetsPath, Match: map[string]string{"kind": "remove", "old_id": "1"}})
	q := env.store.Q()
	if listeners, targets := must[[]store.Listener](t)(q.ListListeners(t.Context())), must[[]store.Target](t)(q.ListTargets(t.Context())); len(listeners) != 1 || len(targets) != 1 {
		t.Fatalf("before the activation: %d listeners, %d targets", len(listeners), len(targets))
	}
	site.Activate(t)
	if listeners, targets := must[[]store.Listener](t)(q.ListListeners(t.Context())), must[[]store.Target](t)(q.ListTargets(t.Context())); len(listeners) != 2 || len(targets) != 0 {
		t.Fatalf("after the activation: %d listeners, %d targets", len(listeners), len(targets))
	}
}
