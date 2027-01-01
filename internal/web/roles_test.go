package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/webui/webuitest"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/store"
)

// TestRolesReachTheirForms: approving is open to more roles than editing the
// filters, listeners and targets.
func TestRolesReachTheirForms(t *testing.T) {
	env := newTestEnv(t)
	const approve, rules = "admin rules approval", "admin rules"
	env.browsers.CheckAccess(t, []string{"admin", "rules", "approval", "audit", "viewer"}, map[string]string{
		"GET /log": "admin rules approval audit viewer", "GET /settings?tab=targets": "admin rules audit",
		"POST /approve/99": approve, "POST /ignored/99/delete": approve, "POST /clients": approve, "POST /clients/99": approve,
		"POST /clients/99/delete": approve, "POST /clients/99/group": approve, "POST /clients/99/expiry": approve,
		"POST /clients/99/mode": rules, "POST /groups": rules, "POST /groups/99/policy": rules, "POST /groups/99/delete": rules,
		"POST /groups/99/profile": rules, "POST /groups/99/listeners": rules, "POST /profiles": rules,
		"POST /settings/listeners": rules, "POST /settings/targets": rules, "POST /log/reveal": rules,
	})
	webuitest.OnlyOpenForms(t, "server.go")
}

// TestApprovalDoesNotChangeFilters: approving a source neither creates a
// group nor loosens a filter.
func TestApprovalDoesNotChangeFilters(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	groups := func() int {
		list := must[[]store.Group](t)(env.store.Q().ListGroups(t.Context()))
		return len(list)
	}
	before := groups()
	if page := env.get("/clients", "approval").Body.String(); strings.Contains(page, `value="profile:`) {
		t.Error("the page offers profiles")
	}
	response := env.post(t, "/clients", "approval", url.Values{"address": {"192.0.2.77"}, "group": {"profile:cisco"}, "ttl": {"0"}})
	if location := response.Header().Get("Location"); response.Code != http.StatusSeeOther || !strings.Contains(location, "err=") || groups() != before {
		t.Errorf("%d %q, %d groups", response.Code, location, groups())
	}
	id := must[int64](t)(env.store.Q().InsertMessage(t.Context(), store.Message{Time: time.Now(), Address: "192.0.2.5", Verdict: store.VerdictDiscarded,
		Reason: journal.ReasonTooLarge, Size: 20000, Text: "x"}))
	for _, decision := range []string{decideSize, decideTolerantHost, decideTolerantGroup} {
		path, form := fmt.Sprintf("/approve/%d", id), url.Values{"decision": {decision}, "max_size": {"40000"}}
		response := env.post(t, path, "approval", form)
		if location := response.Header().Get("Location"); !strings.Contains(location, "err=") {
			t.Errorf("%s: %q", decision, location)
		}
	}
	env.submit(t, fmt.Sprintf("/approve/%d", id), "ok=filter_adjusted", url.Values{"decision": {decideSize}, "max_size": {"40000"}})
}

// TestTargetSelection: the form restricts a target to groups and severities;
// an empty selection is refused, because it would mean all groups.
func TestTargetSelection(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	form := url.Values{"id": {"1"}, "name": {"SIEM"}, "host": {"192.0.2.9"}, "port": {"6000"}, "transport": {"tcp"}, "buffer_mb": {"0"}, "enabled": {"1"},
		"min_severity": {"warning"}, "group_scope": {"selected"}}
	env.submit(t, "/settings/targets", "err=no_target_group", form)
	form["group"] = []string{"1"}
	env.submit(t, "/settings/targets", "ok=saved", form)
	target := must[store.Target](t)(env.store.Q().TargetByID(t.Context(), 1))
	if target.MinSeverity != "warning" || len(target.Groups) != 1 || target.Groups[0] != 1 {
		t.Fatalf("%+v", target)
	}
	page := env.get("/settings?tab=targets", "admin").Body.String()
	if !strings.Contains(page, `name="group" value="1"`) || !strings.Contains(page, "warning and above") || missingText.MatchString(page) {
		t.Error("the page does not show the selection")
	}
	if page := env.get("/groups/1", "admin").Body.String(); !strings.Contains(page, "warning and above") || missingText.MatchString(page) {
		t.Error("the group does not show its target")
	}
	form.Set("min_severity", "loud")
	env.submit(t, "/settings/targets", "err=invalid_endpoint", form)
}
