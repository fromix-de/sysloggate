package store

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"
)

var now = time.Date(2026, 12, 13, 12, 30, 0, 0, time.UTC)

func openTest(t *testing.T) (context.Context, *Store) {
	t.Helper()
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return ctx, db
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

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func createGroup(t *testing.T, ctx context.Context, q Queries, name string, policy GroupPolicy) int64 {
	t.Helper()
	id := must[int64](t)(q.CreateGroup(ctx, name, "", now))
	check(t, q.SetGroupPolicy(ctx, id, policy))
	return id
}

func TestLoadPolicyBuildsUnits(t *testing.T) {
	ctx, db := openTest(t)
	q := db.Q()
	linux := createGroup(t, ctx, q, "Linux", GroupPolicy{Mode: ModeRFC5424, MaxSize: 8192, RateLimit: 100})
	fw := createGroup(t, ctx, q, "Firewalls", GroupPolicy{Mode: ModeTolerant, MaxSize: 16384, RateLimit: 500})
	listener := must[int64](t)(q.CreateListener(ctx, Listener{Name: "udp", Transport: TransportUDP, Address: "192.0.2.1", Port: 5514, Framing: FramingNewline, Enabled: true}))
	must[int64](t)(q.CreateListener(ctx, Listener{Name: "off", Transport: TransportTCP, Address: "192.0.2.1", Port: 5514, Framing: FramingNewline}))
	must[int64](t)(q.CreateTarget(ctx, Target{Name: "siem", Host: "siem.example.com", Port: 6514, Transport: TransportTLS, Enabled: true}))
	check(t, q.SetGroupListeners(ctx, fw, []int64{listener}))

	approve := func(address string, group int64, expires time.Time) int64 {
		return must[int64](t)(q.ApproveSource(ctx, Approval{Address: address, GroupID: group, ExpiresAt: expires, By: "admin", At: now}))
	}
	approve("203.0.113.1", linux, time.Time{})
	own := approve("203.0.113.2", linux, time.Time{})
	check(t, q.SetSourceMode(ctx, own, ModeRFC3164))
	approve("203.0.113.3", fw, now.Add(time.Hour))
	approve("203.0.113.4", fw, now.Add(-time.Minute))

	policy := must[Policy](t)(q.LoadPolicy(ctx, now))
	if len(policy.Listeners) != 1 || len(policy.Targets) != 1 || len(policy.Units) != 3 {
		t.Fatalf("policy = %+v", policy)
	}
	for index, want := range []Unit{
		{Key: "g1", Mode: ModeRFC5424, MaxSize: 8192, RateLimit: 100, AllListeners: true, Addresses: []string{"203.0.113.1"}},
		{Key: "g2", Mode: ModeTolerant, MaxSize: 16384, RateLimit: 500, Listeners: []int64{listener}, Addresses: []string{"203.0.113.3"}},
		{Key: "h2", Mode: ModeRFC3164, MaxSize: 8192, RateLimit: 100, AllListeners: true, Addresses: []string{"203.0.113.2"}},
	} {
		got := policy.Units[index]
		if got.Key != want.Key || got.Mode != want.Mode || got.MaxSize != want.MaxSize || got.AllListeners != want.AllListeners ||
			!slices.Equal(got.Addresses, want.Addresses) || !slices.Equal(got.Listeners, want.Listeners) {
			t.Errorf("unit %d = %+v, want %+v", index, got, want)
		}
	}
	if !errors.Is(q.DeleteListener(ctx, listener), ErrListenerInUse) {
		t.Error("the only listener of a group was deleted")
	}
	if !errors.Is(q.DeleteEmptyGroup(ctx, fw), ErrGroupInUse) {
		t.Error("a group with sources was deleted")
	}
}

func TestNetworksInPolicy(t *testing.T) {
	ctx, db := openTest(t)
	q := db.Q()
	linux := createGroup(t, ctx, q, "Linux", GroupPolicy{Mode: ModeRFC5424, MaxSize: 8192, RateLimit: 100})
	fw := createGroup(t, ctx, q, "Firewalls", GroupPolicy{Mode: ModeTolerant, MaxSize: 16384, RateLimit: 500})
	network := func(prefix string, group int64, expires time.Time, excluded ...netip.Addr) int64 {
		return must[int64](t)(q.CreateNetwork(ctx, core.Network{Prefix: netip.MustParsePrefix(prefix), Active: true, ExpiresAt: expires,
			CreatedBy: "admin", CreatedAt: now, GroupIDs: []int64{group}, Excluded: excluded}))
	}
	wide := network("10.0.0.0/16", linux, time.Time{}, netip.MustParseAddr("10.0.9.9"))
	narrow := network("10.0.1.0/24", fw, now.Add(time.Hour))
	network("10.0.2.0/24", fw, now.Add(-time.Hour))
	approve := func(address string, expires time.Time) {
		must[int64](t)(q.ApproveSource(ctx, Approval{Address: address, GroupID: linux, ExpiresAt: expires, By: "admin", At: now}))
	}
	approve("10.0.1.5", time.Time{})
	approve("10.0.1.6", now.Add(-time.Minute))
	check(t, q.IgnoreSource(ctx, IgnoredSource{Address: "10.0.1.7", CreatedBy: "admin", CreatedAt: now}))

	approvals := must[Approvals](t)(q.Approvals(ctx, now))
	for address, want := range map[string]struct {
		network, group int64
		ok             bool
	}{
		"10.0.0.1": {wide, linux, true}, "10.0.1.1": {narrow, fw, true}, "10.0.2.1": {wide, linux, true}, "10.0.1.5": {0, linux, true},
		"10.0.1.6": {0, linux, false}, "10.0.1.7": {}, "10.0.9.9": {}, "10.1.0.1": {}, "2001:db8::1": {},
	} {
		source, ok := approvals.Find(address)
		if ok != want.ok || source.NetworkID != want.network || source.GroupID != want.group {
			t.Errorf("Find(%s) = network %d, group %d, %t; want %+v", address, source.NetworkID, source.GroupID, ok, want)
		}
	}
	policy := must[Policy](t)(q.LoadPolicy(ctx, now))
	if !slices.Equal(policy.Decided, []string{"10.0.1.5", "10.0.1.6", "10.0.1.7", "10.0.9.9"}) {
		t.Errorf("decided = %v", policy.Decided)
	}
	if len(policy.Units) != 2 || len(policy.Units[0].Networks) != 1 || !slices.Equal(policy.Units[0].Networks[0].Narrower, []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}) ||
		len(policy.Units[1].Networks) != 1 || len(policy.Units[1].Addresses) != 0 {
		t.Errorf("units = %+v", policy.Units)
	}
	if !errors.Is(q.DeleteEmptyGroup(ctx, fw), ErrGroupInUse) {
		t.Error("a group with networks was deleted")
	}
}

func TestApprovalEndsAndIsRenewed(t *testing.T) {
	ctx, db := openTest(t)
	q := db.Q()
	group := createGroup(t, ctx, q, "Linux", GroupPolicy{Mode: ModeRFC5424, MaxSize: 8192, RateLimit: 100})
	check(t, q.IgnoreSource(ctx, IgnoredSource{Address: "203.0.113.1", CreatedBy: "admin", CreatedAt: now}))
	approval := Approval{Address: "203.0.113.1", Alias: "web", GroupID: group, ExpiresAt: now.Add(time.Hour), By: "admin", At: now}
	id := must[int64](t)(q.ApproveSource(ctx, approval))
	if ignored := must[[]IgnoredSource](t)(q.ListIgnoredSources(ctx)); len(ignored) != 0 {
		t.Errorf("approved source is still ignored: %+v", ignored)
	}
	if _, err := q.ApproveSource(ctx, approval); !errors.Is(err, ErrConflict) {
		t.Errorf("second approval = %v", err)
	}
	later := now.Add(2 * time.Hour)
	if count := must[int64](t)(q.CountExpiredSources(ctx, later)); count != 1 {
		t.Errorf("expired = %d", count)
	}
	must[int64](t)(q.EndExpiredSources(ctx, later))
	if source := must[Source](t)(q.SourceByID(ctx, id)); source.Active || source.GroupName != "Linux" {
		t.Errorf("source after expiry = %+v", source)
	}
	approval.At, approval.ExpiresAt, approval.Alias = later, time.Time{}, "web-01"
	if renewed := must[int64](t)(q.ApproveSource(ctx, approval)); renewed != id {
		t.Errorf("renewed approval created source %d", renewed)
	}
	if source := must[Source](t)(q.SourceByID(ctx, id)); !source.Active || !source.Permanent() || source.Alias != "web-01" {
		t.Errorf("renewed source = %+v", source)
	}
}

func TestEndpointValidation(t *testing.T) {
	ctx, db := openTest(t)
	q := db.Q()
	valid := Listener{Name: "tls", Transport: TransportTLS, Address: "192.0.2.1", Port: 6514, Framing: FramingOctet, Enabled: true}
	for name, change := range map[string]func(*Listener){
		"address":            func(l *Listener) { l.Address = "localhost" },
		"not canonical":      func(l *Listener) { l.Address = "2001:DB8::1" },
		"port":               func(l *Listener) { l.Port = 0 },
		"transport":          func(l *Listener) { l.Transport = "sctp" },
		"udp with octets":    func(l *Listener) { l.Transport = TransportUDP },
		"client certificate": func(l *Listener) { l.Transport, l.ClientCert = TransportTCP, true },
	} {
		listener := valid
		change(&listener)
		if _, err := q.CreateListener(ctx, listener); !errors.Is(err, ErrInvalidEndpoint) {
			t.Errorf("%s: %v", name, err)
		}
	}
	privileged := valid
	privileged.Port = 1023
	if _, err := q.CreateListener(ctx, privileged); !errors.Is(err, ErrPrivilegedPort) {
		t.Errorf("privileged port: %v", err)
	}
	must[int64](t)(q.CreateListener(ctx, valid))
	// TCP and TLS share the ports, UDP does not.
	valid.Name, valid.Transport = "tcp", TransportTCP
	if _, err := q.CreateListener(ctx, valid); !errors.Is(err, ErrConflict) {
		t.Errorf("same port: %v", err)
	}
	valid.Transport, valid.Framing = TransportUDP, FramingNewline
	must[int64](t)(q.CreateListener(ctx, valid))

	target := Target{Name: "siem", Host: "siem.example.com", Port: 6514, Transport: TransportTLS}
	for name, change := range map[string]func(*Target){
		"host":   func(t *Target) { t.Host = `a" b` },
		"own CA": func(t *Target) { t.Transport, t.OwnCA = TransportTCP, true },
		"buffer": func(t *Target) { t.BufferMB = -1 },
	} {
		changed := target
		change(&changed)
		if _, err := q.CreateTarget(ctx, changed); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestMessagesAndStatistics(t *testing.T) {
	ctx, db := openTest(t)
	q := db.Q()
	messages := []Message{
		{Time: now, ListenerID: 1, Address: "203.0.113.1", Verdict: VerdictAccepted, Facility: 4, Severity: 6, Program: "sshd", Text: "Accepted publickey"},
		{Time: now, ListenerID: 1, Address: "203.0.113.1", Verdict: VerdictDiscarded, Reason: "bad_header", Facility: Unparsed, Severity: Unparsed, Text: "<3>1 a"},
		{Time: now, ListenerID: 1, Address: "203.0.113.1", Verdict: VerdictDiscarded, Reason: "bad_header", Facility: Unparsed, Severity: Unparsed, Text: "<3>1 b"},
		{Time: now.Add(-2 * time.Hour), ListenerID: 2, Address: "203.0.113.9", Verdict: VerdictUnknown, Facility: Unparsed, Severity: Unparsed, Text: "x"},
	}
	for _, m := range messages {
		must[int64](t)(q.InsertMessage(ctx, m))
	}
	check(t, q.AddStats(ctx, messages))

	if found := must[[]Message](t)(q.ListMessages(ctx, MessageFilter{Search: "SSHD", Limit: 10})); len(found) != 1 || !found[0].Time.Equal(now) {
		t.Errorf("search = %+v", found)
	}
	if found := must[[]Message](t)(q.ListMessages(ctx, MessageFilter{Rejected: true, Limit: 10})); len(found) != 3 {
		t.Errorf("rejected = %+v", found)
	}
	rejections := must[[]Rejection](t)(q.Rejections(ctx, now.Add(-time.Hour), VerdictDiscarded))
	if len(rejections) != 1 || rejections[0].Count != 2 || rejections[0].Latest.Text != "<3>1 b" {
		t.Errorf("rejections = %+v", rejections)
	}
	from, to := now.Add(-24*time.Hour), now.Add(time.Hour)
	totals := must[StatsTotals](t)(q.Totals(ctx, from, to))
	if totals != (StatsTotals{Messages: 4, Accepted: 1, Unknown: 1, Discarded: 2, Sources: 1}) || totals.Rejected() != 3 {
		t.Errorf("totals = %+v", totals)
	}
	top := must[[]StatsCount](t)(q.Top(ctx, ByAddress, from, to, true, 10))
	if len(top) != 2 || top[0].Key != "203.0.113.1" || top[0].Denied != 2 {
		t.Errorf("top = %+v", top)
	}
	for dimension, want := range map[Dimension]int{ByListener: 2, ByReason: 1, ByFacility: 1, BySeverity: 1} {
		if rows := must[[]StatsCount](t)(q.Top(ctx, dimension, from, to, false, 10)); len(rows) != want {
			t.Errorf("top %s = %+v", dimension, rows)
		}
	}
	if hours := must[[]HourCount](t)(q.Timeline(ctx, from, to)); len(hours) != 2 || hours[1].Allowed != 1 || hours[1].Denied != 2 {
		t.Errorf("timeline = %+v", hours)
	}
	if hours := must[[]SourceHour](t)(q.SourceHours(ctx, from, to)); len(hours) != 3 || hours[0].Address != "203.0.113.9" {
		t.Errorf("source hours = %+v", hours)
	}
	if discarded := must[map[string]int64](t)(q.VerdictTotals(ctx, VerdictDiscarded, from, to)); len(discarded) != 1 || discarded["203.0.113.1"] != 2 {
		t.Errorf("discarded = %+v", discarded)
	}
	if classes := must[[]SourceClass](t)(q.SourceClasses(ctx, from, to)); len(classes) != 1 || classes[0].String() != "auth.info" {
		t.Errorf("classes = %+v", classes)
	}
	if hours := must[[]ActiveHour](t)(q.ActiveHours(ctx, from, to)); len(hours) != 1 || hours[0].Address != "203.0.113.1" {
		t.Errorf("active hours = %+v", hours)
	}
	if traffic := must[map[string]SourceTraffic](t)(q.TrafficBySource(ctx, from, to)); traffic["203.0.113.1"] != (SourceTraffic{Messages: 3, Rejected: 2}) {
		t.Errorf("traffic = %+v", traffic)
	}
	if removed := must[int64](t)(q.DeleteAcceptedBefore(ctx, now.Add(time.Hour))); removed != 1 {
		t.Errorf("accepted messages removed = %d", removed)
	}
	if err := q.AddDeliveryGap(ctx, DeliveryGap{TargetID: 1, From: now.Add(-2 * time.Hour), To: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if removed := must[int64](t)(q.DeleteDeliveryProblemsBefore(ctx, now)); removed != 1 {
		t.Errorf("delivery problems removed = %d", removed)
	}
	if removed := must[int64](t)(q.DeleteMessagesBefore(ctx, now.Add(-time.Hour))); removed != 1 {
		t.Errorf("messages removed = %d", removed)
	}
	if removed := must[int64](t)(q.DeleteStatsBefore(ctx, now)); removed != 1 {
		t.Errorf("statistics removed = %d", removed)
	}
}

func TestTargetSelection(t *testing.T) {
	ctx, db := openTest(t)
	q := db.Q()
	group := func(name string) int64 { return must[int64](t)(q.CreateGroup(ctx, name, "", time.Now())) }
	servers, printers := group("Servers"), group("Printers")
	target := Target{Name: "SIEM", Host: "192.0.2.1", Port: 514, Transport: TransportTCP, Enabled: true, MinSeverity: "err", Groups: []int64{servers, printers}}
	id, err := q.CreateTarget(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := q.TargetByID(ctx, id); err != nil || got.MinSeverity != "err" || !slices.Equal(got.Groups, target.Groups) || got.SeverityLimit() != 3 {
		t.Fatalf("%+v, %v", got, err)
	}
	// Without the last selected group the target would get all messages.
	if err := q.DeleteEmptyGroup(ctx, printers); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteEmptyGroup(ctx, servers); !errors.Is(err, ErrGroupOfTarget) {
		t.Fatalf("group of the target: %v", err)
	}
	if got, err := q.TargetByID(ctx, id); err != nil || !slices.Equal(got.Groups, []int64{servers}) || got.Serves(printers) || !got.Serves(servers) {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, severity := range []string{"debug", "warn", "ERR", "3"} {
		target.MinSeverity = severity
		if target.Validate() == nil {
			t.Errorf("severity %q accepted", severity)
		}
	}
}
