package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	core "github.com/fromix-de/libgate/store"
)

// TestSetupReplacesOverview checks that administrators see the checklist
// until the required steps are done, that viewers see the overview with its
// states without messages, and that the firewall step is confirmed, recorded
// and revoked.
func TestSetupReplacesOverview(t *testing.T) {
	env := newTestEnv(t)
	expect := func(page, user string, want ...string) string {
		t.Helper()
		body := env.get(page, user).Body.String()
		for _, text := range want {
			if !strings.Contains(body, text) {
				t.Errorf("%s as %s misses %q", page, user, text)
			}
		}
		return body
	}
	expect("/", "admin", "Commissioning", "No target enabled yet", `data-poll="/setup/progress"`, "/?view=overview",
		`<a href="/setup"><span>Commissioning</span><span class="nav-badge soon">`)
	expect("/?view=overview", "admin", "Messages today", "No messages yet", "No target is enabled", `href="/setup"`)
	if body := expect("/", "viewer", "No message received yet", "No target is enabled"); strings.Contains(body, `href="/setup"`) || strings.Contains(body, listenersPage) {
		t.Error("a viewer sees links of the administrators")
	}
	if response := env.get("/setup", "viewer"); response.Code != http.StatusForbidden {
		t.Errorf("viewer opens the checklist: %d", response.Code)
	}
	if progress := env.get("/setup/progress", "admin").Body.String(); progress != "0" {
		t.Errorf("progress = %q, want 0", progress)
	}

	env.seed(t)
	if progress := env.get("/setup/progress", "admin").Body.String(); progress != "1" {
		t.Errorf("progress = %q, want 1", progress)
	}
	expect("/", "admin", "Confirm implementation")
	env.submit(t, "/setup/firewall", "ok=saved", url.Values{"confirm": {"1"}})
	audit, err := env.store.Q().ListAudit(t.Context(), core.AuditFilter{}, 0, 1)
	if err != nil || len(audit) != 1 || audit[0].Action != "setup.confirm" {
		t.Errorf("confirmation not audited: %+v, %v", audit, err)
	}
	expect("/setup", "admin", "Confirmed by admin")
	if body := expect("/", "admin", "Open decisions", "192.0.2.9"); strings.Contains(body, "Confirm implementation") {
		t.Error("checklist shown although the required steps are done")
	}
	env.submit(t, "/setup/firewall", "ok=saved", url.Values{"confirm": {"0"}})
	expect("/", "admin", "Confirm implementation")
}
