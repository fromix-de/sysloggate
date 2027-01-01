//go:build demo

package web

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/gatectl"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui/webuitest/demo"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/profiles"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// The demo for the screenshots of the manual, see the package demo:
//
//	DEMO_LANG=de go test -tags demo -run TestDemo -timeout 0 ./internal/web
//
// DEMO_USER=viewer shows the pages of a viewer.

const demoAddr = "127.0.0.1:19012"

var demoAppliance = demo.Appliance{Product: "sysloggate", Host: "log01", Partner: "log02", Port: "514",
	Outbound:  []gatectl.OutboundService{{Name: "proxy", Target: gatectl.Target{Hosts: []string{"203.0.113.60", "203.0.113.61"}, Ports: "601, 6514"}}},
	Services:  []string{"sysloggate", "sysloggate_ng"},
	Listeners: []gatectl.Socket{{Protocol: "udp", Address: "*:5514", User: "_syslogng", Program: "syslog-ng", Rdomain: 1}, {Protocol: "tcp", Address: "*:6514", User: "_syslogng", Program: "syslog-ng", Rdomain: 1}},
	Package: gatectl.UpdateItem{Kind: gatectl.UpdatePackages, Name: "curl", Summary: "transfer files with FTP, HTTP, HTTPS, etc.", Date: "2026-12-22",
		From: "8.22.0", To: "8.24.0", Service: "sysloggate_ng"}}

func TestMain(m *testing.M) { demoAppliance.Main(m) }

var demoText = demo.Text

func TestDemo(t *testing.T) {
	testVersion = "1.0.0"
	env := newTestEnvWith(t, func(c *config.Config) {
		c.UI.DefaultLanguage = demoText("de", "en")
		c.UI.Timezone = "Europe/Berlin"
		c.Modules = demoAppliance.Modules(t)
	})
	ctx, now := context.Background(), time.Now()
	if !demo.Fresh() {
		env.certStatus = demoCertificates(t, now)
		if _, err := env.certs.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if err := env.store.InTx(ctx, func(q store.Queries) error {
			return (&demoSeed{q: q, now: now, rnd: rand.New(rand.NewSource(7))}).run(ctx)
		}); err != nil {
			t.Fatal(err)
		}
		env.pair = demoAppliance.Pair(now)
		env.problems = []delivery.Problem{{Name: demoArchive(), State: delivery.Waiting, Since: now.Add(-40 * time.Minute)}}
		env.targetStats = map[int64]store.TargetStats{1: {Written: 48211}, 2: {Written: 47630, Queued: 581}}
		for id, stats := range env.targetStats {
			// The counters stay current while the pictures are taken.
			state := store.TargetDelivery{TargetID: id, SentUntil: now, Last: store.DeliverySample{At: now.Add(time.Hour), TargetStats: stats}}
			if stats.Queued > 0 {
				state.SentUntil = env.problems[0].Since
			}
			if err := env.store.Q().SaveTargetDelivery(ctx, state); err != nil {
				t.Fatal(err)
			}
		}
		values := env.live.Values()
		values.Notify.Enabled, values.Notify.Recipients = true, []string{"it-betrieb@example.org", "soc@example.org"}
		values.Documentation.Operator, values.Documentation.Location = demoText("Beispielbehörde", "Example authority"), demoText("Rechenzentrum 1", "Data centre 1")
		if err := env.live.Save(values, []string{"de", "en"}); err != nil {
			t.Fatal(err)
		}
		if err := env.backups.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if err := env.store.Q().SetMeta(ctx, "update.online", "1"); err != nil {
			t.Fatal(err)
		}
	}
	demo.Serve(t, env.browsers, demoAddr, cmp.Or(os.Getenv("DEMO_USER"), "admin"))
}

func demoArchive() string { return demoText("Archiv", "Archive") }

// demoCertificates is the answer of the helper: everything is installed.
func demoCertificates(t *testing.T, now time.Time) string {
	certificate := func(subject string, months int) *cert.Certificate {
		return &cert.Certificate{Subject: "CN=" + subject, Issuer: "CN=Example Issuing CA 1,O=Example", KeyType: "ECDSA P-256", NotBefore: now.AddDate(0, -2, 0),
			NotAfter: now.AddDate(0, months, 0), Fingerprint: "7a4e0c5b91d2f6a83c17e9405bd8f2617c03a9e54fd1b6820ce75a93f8146bd2"}
	}
	root := *certificate("Example Root CA,O=Example", 96)
	root.Issuer = root.Subject
	status, err := json.Marshal(tlscert.Status{CheckedAt: now,
		Slots: map[tlscert.Slot]tlscert.SlotStatus{tlscert.Server: {Found: true, Cert: certificate("log.example.org", 10)},
			tlscert.Client: {Found: true, Cert: certificate("log.example.org", 10)}},
		Bundles: map[tlscert.Bundle]tlscert.BundleStatus{tlscert.Sources: {Found: true, Certificates: []cert.Certificate{root}},
			tlscert.Targets: {Found: true, Certificates: []cert.Certificate{root}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(status)
}

type demoSeed struct {
	q   store.Queries
	now time.Time
	rnd *rand.Rand
	// udp and tls are the listeners, targets those of accepted messages.
	udp, tls int64
	targets  []int64
	log      []store.Message
}

// demoLine is a usual message of a kind of host.
type demoLine struct {
	program            string
	facility, severity int
	text               string
}

type demoHost struct {
	address, name string
	group         int
}

// message adds one accepted message.
func (d *demoSeed) message(at time.Time, h demoHost, line demoLine) {
	listener := d.udp
	if h.group < 2 {
		listener = d.tls
	}
	targets := d.targets
	if line.severity > 4 {
		targets = targets[1:] // the SIEM gets warnings and worse only
	}
	d.log = append(d.log, store.Message{Time: at, ListenerID: listener, Address: h.address, Verdict: store.VerdictAccepted, Facility: line.facility, Severity: line.severity,
		Host: h.name, Program: line.program, Size: 60 + len(line.text), Text: line.text, Targets: targets})
}

// refused adds one message that was not forwarded.
func (d *demoSeed) refused(at time.Time, address string, verdict store.Verdict, reason, text string) {
	d.log = append(d.log, store.Message{Time: at, ListenerID: d.udp, Address: address, Verdict: verdict, Reason: reason,
		Facility: store.Unparsed, Severity: store.Unparsed, Size: len(text), Text: text})
}

func (d *demoSeed) run(ctx context.Context) error {
	q, now := d.q, d.now
	var err error
	if d.udp, err = q.CreateListener(ctx, store.Listener{Name: demoText("Netzwerkgeräte", "Network devices"), Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514,
		Framing: store.FramingNewline, Enabled: true}); err != nil {
		return err
	}
	if d.tls, err = q.CreateListener(ctx, store.Listener{Name: demoText("Server", "Servers"), Transport: store.TransportTLS, Address: "0.0.0.0", Port: 6514,
		Framing: store.FramingNewline, ClientCert: true, Enabled: true}); err != nil {
		return err
	}
	groups := []struct {
		name, description, profile string
		id                         int64
		lines                      []demoLine
	}{
		{demoText("Linux-Server", "Linux servers"), demoText("Debian und Red Hat im Servernetz", "Debian and Red Hat in the server network"), "rsyslog", 0, []demoLine{
			{"sshd", 10, 6, "Accepted publickey for deploy from 192.0.2.40 port 52144 ssh2"}, {"systemd", 3, 6, "Started apt-daily.service - Daily apt download activities."},
			{"nginx", 23, 6, `192.0.2.80 "GET /health HTTP/1.1" 200 15`}, {"sudo", 10, 5, "deploy : TTY=pts/0 ; PWD=/srv ; COMMAND=/usr/bin/systemctl restart app"},
			{"kernel", 0, 4, "EXT4-fs (sdb1): warning: maximal mount count reached, running e2fsck is recommended"}}},
		{demoText("Windows-Server", "Windows servers"), demoText("Ereignisse über NXLog", "Events through NXLog"), "nxlog", 0, []demoLine{
			{"Security-Auditing", 10, 6, "4624: An account was successfully logged on. Logon Type: 3"}, {"Service_Control_Manager", 3, 6, "7036: The Windows Update service entered the running state."},
			{"Security-Auditing", 10, 4, "4625: An account failed to log on. Logon Type: 3"}}},
		{"Firewalls", demoText("FortiGate an Zentrale und Außenstellen", "FortiGate at the head office and the branches"), "fortigate", 0, []demoLine{
			{"", 23, 5, `type="traffic" subtype="forward" action="accept" srcip=198.18.5.20 dstip=203.0.113.80 dstport=443 service="HTTPS"`},
			{"", 23, 4, `type="traffic" subtype="forward" action="deny" srcip=198.18.5.31 dstip=203.0.113.99 dstport=23 service="TELNET"`}}},
		{demoText("Netzwerktechnik", "Network devices"), demoText("Switches im Rechenzentrum", "Switches in the data centre"), "cisco", 0, []demoLine{
			{"%LINK-3-UPDOWN", 23, 3, "Interface GigabitEthernet1/0/14, changed state to up"}, {"%SYS-5-CONFIG_I", 23, 5, "Configured from console by admin on vty0 (192.0.2.40)"}}},
	}
	for i := range groups {
		g := &groups[i]
		if g.id, err = q.CreateGroup(ctx, g.name, g.description, now); err != nil {
			return err
		}
		profile, _ := profiles.BuiltIn.Find(g.profile)
		if err = q.SetGroupPolicy(ctx, g.id, profile.Policy()); err != nil {
			return err
		}
		listener := d.udp
		if i < 2 {
			listener = d.tls
		}
		if err = q.SetGroupListeners(ctx, g.id, []int64{listener}); err != nil {
			return err
		}
	}
	for _, target := range []store.Target{
		{Name: "SIEM", Host: "siem.example.org", Port: 6514, Transport: store.TransportTLS, OwnCA: true, ClientCert: true, BufferMB: 1024, MinSeverity: "warning", Enabled: true},
		{Name: demoArchive(), Host: "203.0.113.61", Port: 601, Transport: store.TransportTCP, BufferMB: 4096, Enabled: true}} {
		id, err := q.CreateTarget(ctx, target)
		if err != nil {
			return err
		}
		d.targets = append(d.targets, id)
	}
	hosts := []demoHost{
		{"198.51.100.21", "web01", 0}, {"198.51.100.22", "web02", 0}, {"198.51.100.23", "mail01", 0}, {"198.51.100.61", "db01", 0}, {"198.51.100.62", "db02", 0},
		{"198.51.100.41", "file01", 1}, {"198.51.100.42", "dc01", 1}, {"198.51.100.43", "app01", 1},
		{"198.51.100.81", "fw-hq01", 2}, {"198.51.100.82", "fw-branch01", 2},
		{"198.51.100.91", "sw-rz01", 3}, {"198.51.100.92", "sw-rz02", 3},
	}
	ids := map[string]int64{}
	for _, h := range hosts {
		approval := store.Approval{Address: h.address, Alias: h.name, GroupID: groups[h.group].id, By: "admin", At: now.AddDate(0, 0, -40)}
		if h.name == "sw-rz02" {
			approval.ExpiresAt = now.Add(9 * time.Hour)
		}
		if ids[h.name], err = q.ApproveSource(ctx, approval); err != nil {
			return err
		}
		if err = q.SetClientPTR(ctx, ids[h.name], h.name+".example.org", now.AddDate(1, 0, 0)); err != nil {
			return err
		}
		lines := groups[h.group].lines
		for day := 31; day >= 0; day-- {
			if h.name == "db02" && day < 3 {
				break // silent since then
			}
			date := now.AddDate(0, 0, -day)
			for hour := range 24 {
				if h.name == "file01" && (hour < 6 || hour > 20) {
					continue // used in the daytime
				}
				count := 2 + d.rnd.Intn(4)
				if hour >= 7 && hour < 18 {
					count += 4 + d.rnd.Intn(7)
				}
				start := time.Date(date.Year(), date.Month(), date.Day(), hour, 0, 0, 0, now.Location())
				for range count {
					if at := start.Add(time.Duration(d.rnd.Intn(3600)) * time.Second); at.Before(now) {
						d.message(at, h, lines[d.rnd.Intn(len(lines))])
					}
				}
			}
		}
	}
	d.events(hosts)
	if err = d.write(ctx); err != nil {
		return err
	}
	if err = q.SetSourceMode(ctx, ids["mail01"], store.ModeTolerant); err != nil {
		return err
	}
	if err = q.IgnoreSource(ctx, store.IgnoredSource{Address: "198.51.100.200", Note: demoText("Drucker, Protokolle nicht benötigt", "Printer, logs not needed"), CreatedBy: "admin", CreatedAt: now.AddDate(0, 0, -12)}); err != nil {
		return err
	}
	if _, err = q.CreateCustomProfile(ctx, store.CustomProfile{Name: demoText("Fachverfahren", "Business application"), Mode: store.ModeRFC5424, MaxSize: 32 << 10, RateLimit: 1000,
		Hint: demoText("Ausgabe in der Anwendung auf Syslog mit TLS stellen, Port 6514.", "Set the output of the application to syslog with TLS, port 6514.")}); err != nil {
		return err
	}
	if err = q.ConfirmSetupStep(ctx, stepFirewall, "admin", now.AddDate(0, 0, -39)); err != nil {
		return err
	}
	for i, entry := range []struct{ user, action, details string }{
		{"admin", "group.create", groups[0].name}, {"admin", "target.create", "SIEM"}, {"admin", "setup.confirm", "step=firewall"},
		{"admin", "settings.save", "tab=notifications"}, {"m.muster", "source.approve", "198.51.100.43 app01"}, {"m.muster", "source.ignore", "198.51.100.200"},
		{"system", "notify.send", "it-betrieb@example.org"}, {"admin", "profile.create", demoText("Fachverfahren", "Business application")},
		{"m.muster", "source.expiry", "198.51.100.92 sw-rz02"}, {"system", "notify.send", "it-betrieb@example.org"}, {"admin", "source.mode", "198.51.100.23 mail01 tolerant"},
	} {
		remote := "192.0.2.40"
		if entry.user == "system" {
			remote = ""
		}
		if err = q.AddAudit(ctx, core.AuditEntry{Time: now.Add(-time.Duration(11-i) * 7 * time.Hour), Username: entry.user, RemoteAddr: remote, Action: entry.action, Details: entry.details}); err != nil {
			return err
		}
	}
	_, err = q.CreateUser(ctx, "m.muster", "-", core.RolesOf(core.RoleApproval, core.RoleAudit), now)
	return err
}

// events adds what the overview reports: one host for each indicator, and
// the open decisions.
func (d *demoSeed) events(hosts []demoHost) {
	named := func(name string) demoHost {
		return hosts[slices.IndexFunc(hosts, func(h demoHost) bool { return h.name == name })]
	}
	ago := func(before time.Duration) time.Time { return d.now.Add(-before) }
	for i := range 1400 { // a loop in a program
		d.message(ago(95*time.Minute+time.Duration(i)*6*time.Second), named("web02"), demoLine{"app", 23, 6, fmt.Sprintf("retry %d: connection to cache refused", i%50)})
	}
	for i := range 26 { // a new agent with the old format
		d.refused(ago(time.Duration(6+i*4)*time.Minute), "198.51.100.43", store.VerdictDiscarded, journal.ReasonIsRFC3164,
			"<14>"+ago(time.Duration(6+i*4)*time.Minute).Format("Jan _2 15:04:05")+" app01 agent: heartbeat ok")
	}
	for i := range 9 {
		d.message(ago(time.Duration(20+i)*time.Minute), named("db01"), demoLine{"postgres", 16, 2, "PANIC: could not write to file \"pg_wal/xlogtemp\": No space left on device"})
	}
	night := time.Date(d.now.Year(), d.now.Month(), d.now.Day(), 3, 0, 0, 0, d.now.Location())
	for i := range 18 {
		d.message(night.Add(time.Duration(i)*2*time.Minute), named("file01"), demoLine{"Security-Auditing", 10, 6, "4663: An attempt was made to access an object. Object Name: D:\\Data"})
	}
	for i := range 4 {
		d.refused(ago(time.Duration(50+i)*time.Minute), "198.51.100.42", store.VerdictListener, "", "<86>1 dc01 Security-Auditing 4624")
	}
	d.refused(ago(25*time.Minute), "198.51.100.82", store.VerdictDiscarded, journal.ReasonTooLarge, `<189>date="policy dump"`)
	for i, unknown := range []struct{ address, text string }{
		{"198.51.100.151", "<30>1 backup01 borg - - - Archive nightly created"}, {"198.51.100.152", "<134>printer: toner low"},
		{"198.51.100.153", "<46>1 mon01 checkmk - - - Service check finished"}, {"198.51.100.200", "<134>printer: paper jam"}} {
		for n := range 4 + i {
			d.refused(ago(time.Duration(4+i*7+n*6)*time.Minute), unknown.address, store.VerdictUnknown, "", unknown.text)
		}
	}
}

// write stores the messages in the order of the time, with the statistics.
func (d *demoSeed) write(ctx context.Context) error {
	slices.SortStableFunc(d.log, func(a, b store.Message) int { return a.Time.Compare(b.Time) })
	for _, message := range d.log {
		if message.Time.After(d.now.AddDate(0, 0, -2)) { // the age of stored messages
			if _, err := d.q.InsertMessage(ctx, message); err != nil {
				return err
			}
		}
	}
	seen := map[string]time.Time{}
	for _, message := range d.log {
		if message.Verdict != store.VerdictUnknown {
			seen[message.Address] = message.Time
		}
	}
	for address, at := range seen {
		if _, err := d.q.TouchClient(ctx, address, at, false); err != nil {
			return err
		}
	}
	return d.q.AddStats(ctx, d.log)
}
