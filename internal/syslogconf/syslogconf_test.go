package syslogconf

import (
	"errors"
	"net/netip"
	"path"
	"strings"
	"testing"

	"github.com/fromix-de/sysloggate/internal/store"
)

var testLayout = Layout{ConfFile: "/etc/syslog-ng/conf.d/sysloggate.conf", ListDir: "/etc/syslog-ng/sysloggate"}

func TestRenderIsDeterministicAndSeparatesUnits(t *testing.T) {
	policy := store.Policy{
		Listeners: []store.Listener{
			{ID: 1, Transport: store.TransportUDP, Address: "192.0.2.1", Port: 5514, Framing: store.FramingNewline},
			{ID: 2, Transport: store.TransportTLS, Address: "2001:db8::1", Port: 6514, Framing: store.FramingOctet},
		},
		Targets: []store.Target{{ID: 4, Host: "siem.example.com", Port: 6514, Transport: store.TransportTLS}},
		Units:   []store.Unit{{Key: "g1", Mode: store.ModeRFC5424, MaxSize: 8192, RateLimit: 50, Listeners: []int64{2}, Addresses: []string{"203.0.113.1"}}},
	}
	files, err := Render(policy, testLayout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Render(policy, testLayout, Options{})
	if err != nil || string(again[testLayout.ConfFile]) != string(files[testLayout.ConfFile]) {
		t.Errorf("second rendering differs: %v", err)
	}
	if list := string(files["/etc/syslog-ng/sysloggate/sources_g1.list"]); list != "203.0.113.1\n" || len(files) != 2 {
		t.Errorf("files = %v", files)
	}
	conf := string(files[testLayout.ConfFile])
	for _, want := range []string{"ip-protocol(6)", "peer-verify(required-trusted)", "no-tlsv11", `set("g1/rfc5424/8192"`} {
		if !strings.Contains(conf, want) {
			t.Errorf("configuration misses %s", want)
		}
	}
	accepted, _, _ := strings.Cut(conf[strings.Index(conf, "# Unit g1"):], "# Rejected")
	if strings.Contains(accepted, "s_sg_l1") {
		t.Errorf("the unit accepts messages on a listener it may not use:\n%s", accepted)
	}
}

func TestRenderRefusesUnsafeValues(t *testing.T) {
	for _, host := range []string{`a"; }; destination x { program("sh"); }; #`, "a`b`", "a\nb", `a\b`} {
		policy := store.Policy{Targets: []store.Target{{ID: 1, Host: host, Port: 514, Transport: store.TransportUDP}}}
		if _, err := Render(policy, testLayout, Options{}); !errors.Is(err, ErrUnsafeValue) {
			t.Errorf("%q: %v", host, err)
		}
	}
	policy := store.Policy{Units: []store.Unit{{Key: "g1", Mode: store.ModeTolerant, Addresses: []string{"203.0.113.0/24"}}}}
	if _, err := Render(policy, testLayout, Options{}); !errors.Is(err, ErrUnsafeValue) {
		t.Errorf("address: %v", err)
	}
}

func TestRenderNetworks(t *testing.T) {
	policy := store.Policy{
		Decided: []string{"192.0.2.5"},
		Units: []store.Unit{
			{Key: "g1", Mode: store.ModeRFC5424, MaxSize: 8192, RateLimit: 50, AllListeners: true, Addresses: []string{"192.0.2.5"},
				Networks: []store.UnitNetwork{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Narrower: []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}}}},
			{Key: "g2", Mode: store.ModeTolerant, MaxSize: 8192, RateLimit: 50, AllListeners: true,
				Networks: []store.UnitNetwork{{Prefix: netip.MustParsePrefix("192.0.2.128/25")}}},
			{Key: "g3", Mode: store.ModeTolerant, MaxSize: 8192, RateLimit: 50, AllListeners: true,
				Networks: []store.UnitNetwork{{Prefix: netip.MustParsePrefix("2001:db8::/64"), Narrower: []netip.Prefix{netip.MustParsePrefix("2001:db8::/72")}}}},
		},
	}
	files, err := Render(policy, testLayout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[testLayout.ConfFile])
	for _, want := range []string{
		`filter f_sg_decided { in-list("/etc/syslog-ng/sysloggate/sources_decided.list" value("SOURCEIP")); };`,
		`or (netmask("192.0.2.0/24") and not netmask("192.0.2.128/25") and not filter(f_sg_decided)); };`,
		`{ (netmask("192.0.2.128/25") and not filter(f_sg_decided)); };`,
		`{ (netmask6("2001:db8::/64") and not netmask6("2001:db8::/72") and not filter(f_sg_decided)); };`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("configuration misses %s:\n%s", want, conf)
		}
	}
	if list := string(files["/etc/syslog-ng/sysloggate/sources_decided.list"]); list != "192.0.2.5\n" || len(files) != 3 {
		t.Errorf("files = %v", files)
	}
	for file := range files {
		if name := path.Base(file); strings.HasSuffix(name, ".list") && !listFilePattern.MatchString(name) {
			t.Errorf("%s is not recognised as an own file", name)
		}
	}
}

func TestParseStats(t *testing.T) {
	stats := parseStats(`SourceName;SourceId;SourceInstance;State;Type;Number
dst.syslog;d_sg_t3#0;tls,192.0.2.9:6514;a;queued;10
dst.syslog;d_sg_t3#0;tls,192.0.2.9:6514;a;written;70
dst.syslog;d_sg_t3#0;tls,192.0.2.9:6514;a;dropped;2
dst.syslog;d_other#0;tls,192.0.2.9:6514;a;dropped;9
destination;d_sg_t3;;a;processed;82
`)
	if len(stats) != 1 || stats[3] != (store.TargetStats{Written: 70, Queued: 10, Dropped: 2}) {
		t.Errorf("stats = %+v", stats)
	}
}

// TestRenderSelectsTargets: each message goes to the targets of its group
// and severity, and the journal names exactly those.
func TestRenderSelectsTargets(t *testing.T) {
	policy := store.Policy{
		Listeners: []store.Listener{{ID: 1, Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514, Framing: store.FramingNewline}},
		Targets: []store.Target{
			{ID: 1, Host: "192.0.2.1", Port: 514, Transport: store.TransportTCP},
			{ID: 2, Host: "192.0.2.2", Port: 514, Transport: store.TransportTCP, MinSeverity: "warning"},
			{ID: 3, Host: "192.0.2.3", Port: 514, Transport: store.TransportTCP, MinSeverity: "emerg", Groups: []int64{1}},
			{ID: 4, Host: "192.0.2.4", Port: 514, Transport: store.TransportTCP, Groups: []int64{9}}},
		Units: []store.Unit{
			{Key: "g1", GroupID: 1, Mode: store.ModeTolerant, MaxSize: 1024, RateLimit: 5, AllListeners: true, Addresses: []string{"203.0.113.1"}},
			{Key: "h7", GroupID: 2, Mode: store.ModeTolerant, MaxSize: 1024, RateLimit: 5, AllListeners: true, Addresses: []string{"203.0.113.7"}}}}
	files, err := Render(policy, testLayout, Options{})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files[testLayout.ConfFile])
	path := func(unit string) string {
		_, rest, _ := strings.Cut(conf, "# Unit "+unit)
		found, _, _ := strings.Cut(rest, "flags(final)")
		return strings.Join(strings.Fields(found), " ")
	}
	const journal = `destination(d_sg_journal); `
	for unit, want := range map[string]string{
		"g1": `if (level(emerg)) { rewrite { set("1,2,3" value(".sg.targets")); }; ` + journal + `destination(d_sg_t1); destination(d_sg_t2); destination(d_sg_t3); ` +
			`} elif (level(emerg..warning)) { rewrite { set("1,2" value(".sg.targets")); }; ` + journal + `destination(d_sg_t1); destination(d_sg_t2); ` +
			`} else { rewrite { set("1" value(".sg.targets")); }; ` + journal + `destination(d_sg_t1); }; } elif`,
		"h7": `if (level(emerg..warning)) { rewrite { set("1,2" value(".sg.targets")); }; ` + journal + `destination(d_sg_t1); destination(d_sg_t2); ` +
			`} else { rewrite { set("1" value(".sg.targets")); }; ` + journal + `destination(d_sg_t1); }; } elif`,
	} {
		if got := path(unit); !strings.Contains(got, want) {
			t.Errorf("%s:\n%s\nwant\n%s", unit, got, want)
		}
	}
	if strings.Count(conf, "destination(d_sg_t4);") != 1 || !strings.Contains(conf, "\nlog { destination(d_sg_t4); };") {
		t.Error("the buffer of a target without messages is not sent")
	}
}
