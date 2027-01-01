package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

func (e *testEnv) post(t *testing.T, target, username string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	values := url.Values{webui.CSRFField: {e.browsers.Token(username)}}
	maps.Copy(values, form)
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.browsers.Authorize(request, username)
	recorder := httptest.NewRecorder()
	e.handler.ServeHTTP(recorder, request)
	return recorder
}

// submit posts a form as admin and expects the message want in the redirect,
// for example "ok=saved".
func (e *testEnv) submit(t *testing.T, target, want string, form url.Values) {
	t.Helper()
	response := e.post(t, target, "admin", form)
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	key, value, _ := strings.Cut(want, "=")
	if response.Code != http.StatusSeeOther || location.Query().Get(key) != value {
		t.Fatalf("POST %s %v: %d %q, want %s", target, form, response.Code, location, want)
	}
}

// config returns the generated syslog-ng configuration.
func (e *testEnv) config(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(e.confFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (e *testEnv) source(t *testing.T, address string) (store.Source, bool) {
	t.Helper()
	source, ok, err := sourceByAddress(context.Background(), e.store.Q(), address, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return source, ok
}

func TestApproveUnknownSource(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	form := url.Values{"decision": {"approve"}, "group": {"profile:openbsd"}, "alias": {"fw01"}, "ttl": {"86400"}}
	if response := env.post(t, "/approve/2", "viewer", form); response.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", response.Code)
	}
	if response := env.post(t, "/approve/2", "admin", url.Values{webui.CSRFField: {"wrong"}, "decision": {"approve"}}); response.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF token: %d", response.Code)
	}
	env.submit(t, "/approve/2", "ok=approved", form)
	source, ok := env.source(t, "192.0.2.9")
	if !ok || source.Alias != "fw01" || source.GroupName != "OpenBSD syslogd" || source.Permanent() {
		t.Fatalf("source = %+v", source)
	}
	if env.controller.reloads != 1 || !strings.Contains(env.config(t), "rfc3164") {
		t.Errorf("reloads = %d, configuration:\n%s", env.controller.reloads, env.config(t))
	}
	// The same decision a second time: the source is approved already.
	env.submit(t, "/approve/2", "err=no_longer_open", form)
}

func TestIgnoreUnknownSource(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	env.submit(t, "/approve/2", "ok=ignored", url.Values{"decision": {"ignore"}, "note": {"scanner"}})
	if body := env.get("/log/open", "admin").Body.String(); strings.Contains(body, "192.0.2.9") {
		t.Error("ignored source is still open")
	}
	if body := env.get("/ignored", "admin").Body.String(); !strings.Contains(body, "192.0.2.9") || !strings.Contains(body, "scanner") {
		t.Error("ignored source is not listed")
	}
	reloads := env.controller.reloads
	env.submit(t, "/ignored/1/delete", "ok=unignored", nil)
	if body := env.get("/log/open", "admin").Body.String(); !strings.Contains(body, "192.0.2.9") {
		t.Error("source is not open again")
	}
	if env.controller.reloads != reloads {
		t.Error("without networks the ignored addresses do not change the configuration")
	}
}

// TestNetworkApproval checks that an approved network settles its open
// senders and that a decision about one address goes before it.
func TestNetworkApproval(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	form := url.Values{"network": {"192.0.2.0/24"}, "name": {"Lab"}, "group": {"1"}, "ttl": {"0"}}
	env.submit(t, "/networks", "ok=saved", form)
	if config := env.config(t); !strings.Contains(config, `netmask("192.0.2.0/24")`) || !strings.Contains(config, "not filter(f_sg_decided)") {
		t.Errorf("configuration:\n%s", config)
	}
	open := env.get("/log/open", "admin").Body.String()
	if strings.Contains(open, "192.0.2.9") {
		t.Error("a sender of the network is still open")
	}
	if source, ok := env.source(t, "192.0.2.9"); !ok || source.NetworkID != 1 || source.GroupName != "Servers" {
		t.Errorf("source = %+v", source)
	}
	if page := env.get("/networks/1", "viewer").Body.String(); !strings.Contains(page, "192.0.2.9") || missingText.MatchString(page) {
		t.Errorf("page of the network:\n%s", page)
	}
	if page := env.get("/approve/2", "admin").Body.String(); missingText.MatchString(page) {
		t.Error("missing text on the page of a covered sender")
	}
	env.submit(t, "/groups/1/delete", "err=group_in_use", nil)
	// The approved host keeps its own approval: ended, it stays blocked.
	ctx := context.Background()
	if err := env.store.Q().SetSourceExpiry(ctx, 1, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if source, _ := env.source(t, "192.0.2.5"); source.NetworkID != 0 || source.ApprovedAtTime(time.Now()) {
		t.Errorf("the network overrides the ended approval: %+v", source)
	}
	env.submit(t, "/networks/1/delete", "ok=deleted", nil)
	if strings.Contains(env.config(t), "netmask") {
		t.Error("the withdrawn network is still accepted")
	}
}

// TestSettleError checks that a settled protocol error is closed without a
// change of the filter and is open again when it recurs.
func TestSettleError(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	ctx, q := context.Background(), env.store.Q()
	insert := func(reason string) int64 {
		return must[int64](t)(q.InsertMessage(ctx, store.Message{Time: time.Now().Add(time.Millisecond), Address: "192.0.2.5", Verdict: store.VerdictDiscarded,
			Reason: reason, Facility: store.Unparsed, Severity: store.Unparsed, Text: "<999>x"}))
	}
	isOpen := func(id int64) bool {
		return strings.Contains(env.get("/log/open", "admin").Body.String(), fmt.Sprintf("/approve/%d?", id))
	}
	env.submit(t, "/approve/2", "err=no_longer_open", url.Values{"decision": {"settle"}})
	env.submit(t, "/approve/3", "ok=settled", url.Values{"decision": {"settle"}})
	if isOpen(3) || !isOpen(4) {
		t.Error("not exactly the settled error was closed")
	}
	if source, _ := env.source(t, "192.0.2.5"); source.Mode != store.ModeInherit {
		t.Errorf("mode = %q", source.Mode)
	}
	if again := insert(journal.ReasonIsRFC3164); !isOpen(again) {
		t.Error("a new error is not open")
	}
	// No filter setting accepts this message; it can only be settled.
	invalid := insert(journal.ReasonBadPriority)
	time.Sleep(5 * time.Millisecond)
	env.submit(t, fmt.Sprintf("/approve/%d", invalid), "ok=settled", url.Values{"decision": {"settle"}})
	if isOpen(invalid) {
		t.Error("the settled error is still open")
	}
}

func TestAdjustFilter(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	env.submit(t, "/approve/4", "err=no_longer_open", url.Values{"decision": {"tolerant_host"}})
	env.submit(t, "/approve/4", "err=invalid_policy", url.Values{"decision": {"size"}, "max_size": {"1000000"}})
	env.submit(t, "/approve/4", "ok=filter_adjusted", url.Values{"decision": {"size"}, "max_size": {"9000"}})
	env.submit(t, "/approve/3", "ok=filter_adjusted", url.Values{"decision": {"tolerant_host"}})
	if source, _ := env.source(t, "192.0.2.5"); source.Mode != store.ModeTolerant {
		t.Errorf("mode = %q", source.Mode)
	}
	policies, err := env.store.Q().GroupPolicies(context.Background())
	if err != nil || policies[1].MaxSize != 9000 || policies[1].Mode != store.ModeRFC5424 {
		t.Errorf("policy = %+v, %v", policies[1], err)
	}
	if body := env.get("/log/open", "admin").Body.String(); strings.Contains(body, "/approve/3?") || strings.Contains(body, "/approve/4?") {
		t.Error("settled protocol errors are still open")
	}
}

func TestRejectedConfigurationIsWithdrawn(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	env.submit(t, "/clients/1/mode", "ok=saved", url.Values{"mode": {"tolerant"}})
	before := env.config(t)
	env.controller.checkErr = errors.New("syntax error")
	env.submit(t, "/clients/1/mode", "err=syslog_rejected", url.Values{"mode": {"rfc3164"}})
	if source, _ := env.source(t, "192.0.2.5"); source.Mode != store.ModeTolerant {
		t.Errorf("mode = %q, want the previous one", source.Mode)
	}
	if env.config(t) != before {
		t.Error("the previous configuration was not restored")
	}
}

func TestSourceForms(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	env.submit(t, "/clients", "ok=approved", url.Values{"address": {"2001:DB8::1"}, "group": {"1"}, "ttl": {"0"}})
	source, ok := env.source(t, "2001:db8::1")
	if !ok || !source.Permanent() {
		t.Fatalf("source = %+v", source)
	}
	env.submit(t, "/clients", "err=invalid_ip", url.Values{"address": {"192.0.2.300"}, "group": {"1"}, "ttl": {"0"}})
	env.submit(t, "/clients/1", "ok=saved", url.Values{"alias": {"web"}})
	env.submit(t, "/clients/1/group", "ok=saved", url.Values{"group": {"profile:cisco"}})
	env.submit(t, "/clients/1/expiry", "ok=extended", url.Values{"ttl": {"3600"}})
	if source, _ = env.source(t, "192.0.2.5"); source.Alias != "web" || source.GroupName != "Cisco IOS" || source.Permanent() {
		t.Errorf("source = %+v", source)
	}
	env.submit(t, "/clients/1/mode", "err=invalid_policy", url.Values{"mode": {"anything"}})
	env.submit(t, "/clients/1/delete", "ok=deleted", nil)
	if _, ok := env.source(t, "192.0.2.5"); ok {
		t.Error("source still exists")
	}
}

func TestGroupForms(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	env.submit(t, "/groups", "ok=saved", url.Values{"name": {"Firewalls"}, "profile": {"fortigate"}})
	env.submit(t, "/groups", "err=exists", url.Values{"name": {"Firewalls"}, "profile": {"fortigate"}})
	env.submit(t, "/groups/2/policy", "ok=saved", url.Values{"mode": {"rfc5424"}, "max_size": {"4096"}, "rate_limit": {"50"}})
	env.submit(t, "/groups/2/policy", "err=invalid_policy", url.Values{"mode": {"rfc5424"}, "max_size": {"10"}, "rate_limit": {"50"}})
	env.submit(t, "/groups/1/profile", "ok=saved", url.Values{"profile": {"nxlog"}})
	env.submit(t, "/groups/1/listeners", "ok=saved", url.Values{"scope": {"selected"}, "listener": {"1"}})
	env.submit(t, listenersPath, "err=listener_in_use", removal("1"))
	env.submit(t, "/groups/1/listeners", "ok=saved", url.Values{"scope": {"all"}})
	env.submit(t, "/groups/1", "ok=saved", url.Values{"name": {"Windows"}, "description": {"event logs"}})
	env.submit(t, "/groups/1/delete", "err=group_in_use", nil)
	env.submit(t, "/groups/2/delete", "ok=deleted", nil)
	for _, page := range []string{"/groups", "/groups/1"} {
		if body := env.get(page, "admin").Body.String(); !strings.Contains(body, "Windows") || !strings.Contains(body, "NXLog") {
			t.Errorf("%s does not show the changes", page)
		}
	}
}

// TestProfileForms checks custom profiles and that groups keep their filter
// when the profile changes.
func TestProfileForms(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	form := url.Values{"name": {"Printers"}, "mode": {"tolerant"}, "max_size": {"4096"}, "rate_limit": {"20"}, "hint": {"Use <port> 514"}}
	env.submit(t, "/profiles", "ok=saved", form)
	env.submit(t, "/profiles", "err=exists", form)
	for name, value := range map[string]string{"name": "cisco ios", "mode": "other", "max_size": "1", "rate_limit": "x", "hint": "a\nb"} {
		invalid := maps.Clone(form)
		invalid["name"] = []string{"Other"}
		invalid[name] = []string{value}
		if location := env.post(t, "/profiles", "admin", invalid).Header().Get("Location"); !strings.Contains(location, "err=") {
			t.Errorf("%s = %q was accepted", name, value)
		}
	}
	if response := env.post(t, "/profiles", "viewer", form); response.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", response.Code)
	}
	if body := env.get("/profiles?copy=custom-1", "admin").Body.String(); !strings.Contains(body, `value="Printers (copy)"`) || !strings.Contains(body, "Use &lt;port&gt; 514") {
		t.Error("the form does not contain the copied profile")
	}

	env.submit(t, "/groups", "ok=saved", url.Values{"name": {"Floor 1"}, "profile": {"custom-1"}})
	env.submit(t, "/clients/1/group", "ok=saved", url.Values{"group": {"profile:custom-1"}})
	want := store.GroupPolicy{Mode: store.ModeTolerant, MaxSize: 4096, RateLimit: 20, Profile: "custom-1"}
	check := func(step string) {
		t.Helper()
		policies, err := env.store.Q().GroupPolicies(context.Background())
		if err != nil || policies[2] != want || policies[3] != want {
			t.Errorf("%s: policies = %+v, %v", step, policies, err)
		}
	}
	check("applied")
	form["name"] = []string{"Print servers"}
	env.submit(t, "/profiles/1", "ok=saved", form)
	check("renamed")
	if body := env.get("/groups/2", "admin").Body.String(); !strings.Contains(body, "Print servers") || !strings.Contains(body, "Use &lt;port&gt; 514") {
		t.Error("the group does not show its profile")
	}
	form["max_size"] = []string{"8192"}
	env.submit(t, "/profiles/1", "ok=saved", form)
	want.Profile = ""
	check("changed")
	env.submit(t, "/groups/2/profile", "ok=saved", url.Values{"profile": {"custom-1"}})
	env.submit(t, "/groups/2/policy", "ok=saved", url.Values{"mode": {"tolerant"}, "max_size": {"8192"}, "rate_limit": {"20"}})
	env.submit(t, "/profiles/1/delete", "ok=deleted", nil)
	env.submit(t, "/groups/2/profile", "err=invalid_input", url.Values{"profile": {"custom-1"}})
	policies, err := env.store.Q().GroupPolicies(context.Background())
	if err != nil || policies[2] != (store.GroupPolicy{Mode: store.ModeTolerant, MaxSize: 8192, RateLimit: 20}) {
		t.Errorf("after deletion: %+v, %v", policies[2], err)
	}
	if response := env.post(t, "/profiles/1/delete", "admin", nil); response.Code != http.StatusNotFound {
		t.Errorf("deleting a missing profile: %d", response.Code)
	}
}

func TestEndpointForms(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	tlsListener := url.Values{"name": {"TLS"}, "transport": {"tls"}, "address": {"0.0.0.0"}, "port": {"6514"}, "framing": {"octet"}, "enabled": {"1"}}
	env.submit(t, listenersPath, "err=no_server_certificate", tlsListener)
	tlsListener["transport"] = []string{"tcp"}
	env.submit(t, listenersPath, "ok=saved", tlsListener)
	if !strings.Contains(env.config(t), "port(6514)") {
		t.Error("the listener is missing in the configuration")
	}
	tlsListener["id"], tlsListener["port"] = []string{"2"}, []string{"70000"}
	env.submit(t, listenersPath, "err=invalid_endpoint", tlsListener)
	tlsListener["port"] = []string{"514"}
	env.submit(t, listenersPath, "err=privileged_port", tlsListener)
	env.submit(t, listenersPath, "ok=saved", removal("2"))

	target := url.Values{"name": {"Archive"}, "host": {"LOG.example.com"}, "port": {"6514"}, "transport": {"tls"}, "ca": {"system"}, "buffer_mb": {"64"}, "enabled": {"1"}}
	env.submit(t, targetsPath, "ok=saved", target)
	if !strings.Contains(env.config(t), `"log.example.com"`) {
		t.Error("the target is missing in the configuration")
	}
	target["id"], target["ca"] = []string{"2"}, []string{"own"}
	env.submit(t, targetsPath, "err=no_targets_ca", target)
	target["client_cert"], target["ca"] = []string{"1"}, []string{"system"}
	env.submit(t, targetsPath, "err=no_client_certificate", target)
	env.submit(t, targetsPath, "ok=saved", removal("2"))
	if response := env.post(t, targetsPath, "admin", removal("2")); response.Code != http.StatusNotFound {
		t.Errorf("deleting a missing target: %d", response.Code)
	}
}

// removal is the form that removes the entry id of a list.
func removal(id string) url.Values {
	return url.Values{"old_id": {id}, webui.RemoveEntry.Name: {webui.RemoveEntry.Value}}
}

// TestEndpointsAreAdminOnly checks that viewers neither see nor change
// listeners, targets and certificates.
func TestEndpointsAreAdminOnly(t *testing.T) {
	env := newTestEnv(t)
	env.seed(t)
	for _, page := range []string{listenersPage, targetsPage, certificatesPage} {
		if response := env.get(page, "viewer"); response.Code != http.StatusForbidden {
			t.Errorf("%s as viewer: %d", page, response.Code)
		}
	}
	for _, path := range []string{listenersPath, targetsPath} {
		if response := env.post(t, path, "viewer", removal("1")); response.Code != http.StatusForbidden {
			t.Errorf("POST %s as viewer: %d", path, response.Code)
		}
	}
}

func TestCertificateForms(t *testing.T) {
	env := newTestEnv(t)
	csr := url.Values{"common_name": {"log01.example.com"}, "names": {"log01.example.com 192.0.2.1"}, "key_type": {"ecdsa-p256"}}
	env.submit(t, certificatesPath+"/server/csr", "ok=certificate_csr", csr)
	env.submit(t, certificatesPath+"/server/csr", "err=invalid_input", url.Values{"common_name": {"x"}, "names": {"x.example.com"}, "key_type": {"md5"}})
	env.submit(t, certificatesPath+"/client/discard", "ok=certificate_discard", nil)
	env.submit(t, certificatesPath+"/refresh", "ok=certificate_refresh", nil)
	for _, want := range []string{"csr", "discard", "status"} {
		if !slices.Contains(env.certCalls, want) {
			t.Errorf("helper action %s was not called: %v", want, env.certCalls)
		}
	}
	for _, target := range []string{certificatesPath + "/server/trust", certificatesPath + "/sources/csr", certificatesPath + "/other/install"} {
		if response := env.post(t, target, "admin", csr); response.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, response.Code)
		}
	}
}

// TestCertificatesPage checks the states of the certificates and the
// listeners and targets that use them.
func TestCertificatesPage(t *testing.T) {
	env := newTestEnv(t)
	ctx, q, now := context.Background(), env.store.Q(), time.Now()
	must[int64](t)(q.CreateListener(ctx, store.Listener{Name: "Secure input", Transport: store.TransportTLS, Address: "0.0.0.0", Port: 6514,
		Framing: store.FramingOctet, ClientCert: true, Enabled: true}))
	must[int64](t)(q.CreateTarget(ctx, store.Target{Name: "Archive", Host: "log.example.com", Port: 6514, Transport: store.TransportTLS, OwnCA: true, Enabled: true}))
	valid := cert.Certificate{Subject: "CN=log01.example.com", NotBefore: now, NotAfter: now.AddDate(1, 0, 0)}
	status := must[[]byte](t)(json.Marshal(tlscert.Status{CheckedAt: now,
		Slots:   map[tlscert.Slot]tlscert.SlotStatus{tlscert.Server: {Found: true, Cert: &valid}},
		Bundles: map[tlscert.Bundle]tlscert.BundleStatus{tlscert.Sources: {Found: true, Certificates: []cert.Certificate{{Subject: "CN=Example CA"}}}}}))
	env.certStatus = string(status)
	body := env.get(certificatesPage, "admin").Body.String()
	for text, count := range map[string]int{"Secure input": 2, "Archive": 1, "CN=log01.example.com": 1, "CN=Example CA": 1,
		`"chip ok">installed`: 4, `"chip warn">missing`: 2, `"chip plain">not installed`: 2} {
		if got := strings.Count(body, text); got != count {
			t.Errorf("%q is shown %d times, want %d", text, got, count)
		}
	}
}

func TestAnomalySettings(t *testing.T) {
	env := newTestEnv(t)
	form := url.Values{"rate_spike": {"1"}, "rate_spike_min": {"500"}, "rate_spike_days": {"14"}, "rate_spike_factor": {"3"},
		"discard_rise_min": {"20"}, "discard_rise_days": {"7"}, "discard_rise_factor": {"5"}, "unusual_class_min": {"5"}, "unusual_class_days": {"30"},
		"unusual_hour_min": {"10"}, "unusual_hour_days": {"30"}, "blocked_listeners_min": {"1"}, "silent_hosts_hours": {"48"}, "certificate_warn_days": {"21"}}
	env.submit(t, "/settings/anomalies", "ok=saved", form)
	got := env.live.Values().Anomalies
	if !got.RateSpike.Enabled || got.RateSpike.Factor != 3 || got.DiscardRise.Enabled || got.SilentHosts.Hours != 48 || got.Certificate.WarnDays != 21 {
		t.Errorf("settings = %+v", got)
	}
	form["rate_spike_factor"] = []string{"0"}
	if response := env.post(t, "/settings/anomalies", "admin", form); response.Code != http.StatusBadRequest {
		t.Errorf("invalid factor: %d", response.Code)
	}
}
