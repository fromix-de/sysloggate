package web

import (
	"net/http"
	"strings"

	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/systemdoc"
	"github.com/fromix-de/sysloggate/internal/report"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/syslogconf"
)

// documentation describes the function of syslogGate for the system
// documentation: reception and forwarding, the approved state and the
// assignment to IT-Grundschutz.
func (s *Server) documentation(r *http.Request, t i18n.Translator) (systemdoc.Contribution, error) {
	var c systemdoc.Contribution
	ctx := r.Context()
	data, err := report.Build(ctx, s.store.Q(), s.Now())
	if err != nil {
		return c, err
	}
	if c.Baseline, err = report.Baseline(); err != nil {
		return c, err
	}
	if data.Certificates, err = s.certs.Status(ctx); err == nil {
		data.CertificatesKnown = true
	} else {
		c.Gaps = append(c.Gaps, t.T("report.certificates")+": "+err.Error())
	}
	policy, err := s.store.Q().LoadPolicy(ctx, s.Now())
	if err != nil {
		return c, err
	}
	none := func(text string) string {
		if text == "" {
			return t.T("report.none")
		}
		return text
	}
	outgoing := t.T("report.none")
	if len(policy.Targets) > 0 {
		target := syslogconf.Outgoing(policy)
		outgoing = target.Ports
		if len(target.Hosts) > 0 {
			outgoing += " (" + strings.Join(target.Hosts, ", ") + ")"
		}
	}
	listening := syslogconf.Listening(policy)
	if text := s.applier.Firewall.Problem(); text != "" {
		c.Gaps = append(c.Gaps, t.T("transport.firewall_error", text))
	}
	values, base := s.live.Values(), s.live.Base()
	var indicators []string
	for _, i := range indicatorStates(values.Anomalies) {
		if i.on {
			indicators = append(indicators, t.T("anomaly."+i.key+".title"))
		}
	}
	c.Parts = []systemdoc.Part{{Chapter: systemdoc.Function, Write: func(w *systemdoc.Writer) {
		w.Topic(t.T("report.function"), "")
		w.Text(t.T("report.function_text"))
		w.Details([][2]string{
			{t.T("report.incoming_tcp"), none(listening.TCP)},
			{t.T("report.incoming_udp"), none(listening.UDP)},
			{t.T("report.outgoing_ports"), outgoing},
		})
		w.Topic(t.T("report.privacy"), "")
		w.Text(t.T("report.privacy_text"))
		w.Details([][2]string{
			{t.T("settings.keep_accepted"), t.T("keep." + string(values.Messages.KeepAccepted))},
			{t.T("report.journal"), t.T("report.journal_text", base.SyslogNG.Journal)},
			{t.T("report.indicators"), none(strings.Join(indicators, ", "))},
		})
		report.Write(w, data)
	}}}
	return c, nil
}

// indicatorState tells whether an indicator is switched on.
type indicatorState struct {
	key string
	on  bool
}

func indicatorStates(a settings.Anomalies) []indicatorState {
	return []indicatorState{{"rate_spike", a.RateSpike.Enabled}, {"discard_rise", a.DiscardRise.Enabled}, {"unusual_class", a.UnusualClass.Enabled},
		{"unusual_hour", a.UnusualHour.Enabled}, {"blocked_listeners", a.BlockedListeners.Enabled}, {"silent_hosts", a.SilentHosts.Enabled}}
}
