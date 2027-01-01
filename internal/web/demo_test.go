//go:build demo

package web

import (
	"cmp"
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/store"
)

// The demo is a web interface with invented data for looking at the pages. It
// is built only with the tag "demo" and listens on 127.0.0.1. All addresses
// are from the ranges for documentation (RFC 5737).
//
//	DEMO_LANG=de go test -tags demo -run TestDemo -timeout 0 ./internal/web
//
// DEMO_FRESH=1 shows the state after the installation, DEMO_USER=viewer the
// pages of a viewer.

const demoAddr = "127.0.0.1:19012"

func TestDemo(t *testing.T) {
	env := newTestEnvWith(t, func(c *config.Config) {
		c.UI.DefaultLanguage = cmp.Or(os.Getenv("DEMO_LANG"), "de")
		c.UI.Timezone = "Europe/Berlin"
	})
	if os.Getenv("DEMO_FRESH") == "" {
		if err := env.store.InTx(context.Background(), func(q store.Queries) error {
			return seedDemo(context.Background(), q, time.Now())
		}); err != nil {
			t.Fatal(err)
		}
	}
	env.problems = []delivery.Problem{{Name: "SIEM Berlin", State: delivery.Waiting, Since: time.Now().Add(-40 * time.Minute)}}
	user := cmp.Or(os.Getenv("DEMO_USER"), "admin")
	t.Log("demo on http://" + demoAddr)
	t.Fatal(http.ListenAndServe(demoAddr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.browsers.Authorize(r, user)
		env.handler.ServeHTTP(w, r)
	})))
}

func seedDemo(ctx context.Context, q store.Queries, now time.Time) error {
	rnd := rand.New(rand.NewSource(7))
	listener, err := q.CreateListener(ctx, store.Listener{Name: "Servernetz", Transport: store.TransportUDP, Address: "0.0.0.0", Port: 5514,
		Framing: store.FramingNewline, Enabled: true})
	if err != nil {
		return err
	}
	target, err := q.CreateTarget(ctx, store.Target{Name: "SIEM", Host: "siem.example.org", Port: 514, Transport: store.TransportTCP, Enabled: true})
	if err != nil {
		return err
	}
	var messages []store.Message
	for i, group := range []struct {
		name    string
		mode    store.Mode
		sources []string
	}{
		{"Linux-Server", store.ModeRFC5424, []string{"web01", "web02", "db01"}},
		{"Netzwerktechnik", store.ModeRFC3164, []string{"fw-branch01", "switch01"}},
	} {
		id, err := q.CreateGroup(ctx, group.name, "", now)
		if err != nil {
			return err
		}
		if err = q.SetGroupPolicy(ctx, id, store.GroupPolicy{Mode: group.mode, MaxSize: 8192, RateLimit: 100}); err != nil {
			return err
		}
		for n, name := range group.sources {
			address := fmt.Sprintf("192.0.2.%d", 10*(i+1)+n)
			approval := store.Approval{Address: address, Alias: name, GroupID: id, By: "admin", At: now.AddDate(0, 0, -20)}
			if name == "switch01" {
				approval.ExpiresAt = now.Add(9 * time.Hour)
			}
			if _, err = q.ApproveSource(ctx, approval); err != nil {
				return err
			}
			for at := now.AddDate(0, 0, -9); at.Before(now); at = at.Add(time.Duration(10+rnd.Intn(50)) * time.Minute) {
				message := store.Message{Time: at, Address: address, Verdict: store.VerdictAccepted, Facility: 3, Severity: 3 + rnd.Intn(4),
					Host: name, Program: "sshd", Size: 120, Text: "Accepted publickey for operator", Targets: []int64{target}}
				if rnd.Intn(25) == 0 {
					message.Verdict, message.Reason, message.Text, message.Targets = store.VerdictDiscarded, journal.ReasonIsRFC3164, "<13>Dec 30 10:00:00 "+name+" test", nil
					message.Facility, message.Severity = store.Unparsed, store.Unparsed
				}
				messages = append(messages, message)
			}
		}
	}
	for i := range 40 {
		messages = append(messages, store.Message{Time: now.Add(-time.Duration(i*9) * time.Minute), Address: fmt.Sprintf("198.51.100.%d", 7+i%3),
			Verdict: store.VerdictUnknown, Facility: store.Unparsed, Severity: store.Unparsed, Size: 40, Text: "<13>printer: toner low"})
	}
	messages = append(messages, store.Message{Time: now.Add(-5 * time.Minute), Address: "192.0.2.10", Verdict: store.VerdictDiscarded,
		Reason: journal.ReasonTooLarge, Facility: store.Unparsed, Severity: store.Unparsed, Size: 20000, Text: "<13>1 dump"})
	slices.SortStableFunc(messages, func(a, b store.Message) int { return a.Time.Compare(b.Time) })
	for _, message := range messages {
		message.ListenerID = listener
		if _, err := q.InsertMessage(ctx, message); err != nil {
			return err
		}
	}
	if err := q.AddStats(ctx, messages); err != nil {
		return err
	}
	if err := q.ConfirmSetupStep(ctx, stepFirewall, "admin", now.AddDate(0, 0, -19)); err != nil {
		return err
	}
	return q.AddAudit(ctx, core.AuditEntry{Time: now.AddDate(0, 0, -19), Username: "admin", RemoteAddr: "192.0.2.40", Action: "setup.confirm", Details: "step=firewall"})
}
