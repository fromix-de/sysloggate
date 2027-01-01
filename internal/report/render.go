package report

import (
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/pdf"
	core "github.com/fromix-de/libgate/report"
	"github.com/fromix-de/libgate/systemdoc"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// Palette holds the colours of all PDF reports, those of the light theme of
// the web interface (internal/web/static/theme.css).
var Palette = core.Palette{
	Text:         pdf.Hex("#2B3538"),
	Muted:        pdf.Hex("#545962"),
	Line:         pdf.Hex("#DFE4E5"),
	LineStrong:   pdf.Hex("#BFC8CA"),
	TableHead:    pdf.Hex("#F1F5F5"),
	Accent:       pdf.Hex("#0F6E74"),
	AccentStrong: pdf.Hex("#0B474C"),
	AccentSoft:   pdf.Hex("#E6F4F4"),
}

// Write adds the approved state to the chapter on the function of the
// product.
func Write(w *systemdoc.Writer, report Report) {
	r := renderer{Writer: w, report: report}
	w.Approved(report.LastChange, systemdoc.Figure{Name: "sources", Value: len(report.Sources)}, systemdoc.Figure{Name: "groups", Value: len(report.Groups)},
		systemdoc.Figure{Name: "listeners", Value: len(report.Listeners)}, systemdoc.Figure{Name: "targets", Value: len(report.Targets)})
	r.groups()
	r.sources()
	names := map[int64]string{}
	for _, group := range report.Groups {
		names[group.ID] = group.Name
	}
	w.Networks(report.Networks, names)
	r.listeners()
	r.targets()
	r.certificates()
}

type renderer struct {
	*systemdoc.Writer
	report Report
}

func (r renderer) groups() {
	r.Topic(r.T.T("report.groups"), r.T.T("report.groups_intro"))
	if len(r.report.Groups) == 0 {
		r.Text(r.T.T("report.groups_none"))
	}
	for _, group := range r.report.Groups {
		r.Item(group.Name, "")
		var pairs [][2]string
		if group.Description != "" {
			pairs = append(pairs, [2]string{r.T.T("field.description"), group.Description})
		}
		listeners := r.T.T("report.all_listeners")
		if len(group.Listeners) > 0 {
			names := make([]string, len(group.Listeners))
			for i, listener := range group.Listeners {
				names[i] = listener.Name + " (" + listener.Endpoint() + ")"
			}
			listeners = strings.Join(names, "\n")
		}
		pairs = append(pairs,
			[2]string{r.T.T("policy.mode"), r.T.T("mode."+string(group.Policy.Mode)) + "\n" + r.T.T("mode."+string(group.Policy.Mode)+".help")},
			[2]string{r.T.T("policy.max_size"), r.T.T("policy.bytes", group.Policy.MaxSize)},
			[2]string{r.T.T("policy.rate_limit"), r.T.T("policy.per_second", group.Policy.RateLimit)},
			[2]string{r.T.T("policy.listeners"), listeners})
		if group.Profile != "" {
			pairs = append(pairs, [2]string{r.T.T("policy.profile"), group.Profile})
		}
		pairs = append(pairs, [2]string{r.T.T("report.figure.sources"), strconv.Itoa(group.Sources)})
		r.Details(pairs)
		r.Space(8)
	}
}

func (r renderer) sources() {
	r.Topic(r.T.T("report.sources"), r.T.T("report.sources_intro"))
	if len(r.report.Sources) == 0 {
		r.Text(r.T.T("report.sources_none"))
		return
	}
	table := r.Columns(systemdoc.Share{Name: "host", Width: 0.22}, systemdoc.Share{Name: "address", Width: 0.2}, systemdoc.Share{Name: "group", Width: 0.16},
		systemdoc.Share{Name: "mode", Width: 0.14}, systemdoc.Share{Name: "valid", Width: 0.14}, systemdoc.Share{Name: "approved", Width: 0.14})
	for _, source := range r.report.Sources {
		mode := r.Muted(r.T.T("mode.inherit"))
		if source.Mode != store.ModeInherit {
			mode = pdf.Cell{Text: r.T.T("mode." + string(source.Mode))}
		}
		name := source.DisplayName()
		if name == source.Address {
			name = "–"
		}
		table.Rows = append(table.Rows, []pdf.Cell{{Text: name}, systemdoc.Mono(source.Address), {Text: source.GroupName}, mode, r.Valid(source.ExpiresAt),
			r.Muted(r.DateTime(source.ApprovedAt) + " " + source.ApprovedBy)})
	}
	r.Table(table)
}

func (r renderer) state(enabled bool) pdf.Cell {
	if enabled {
		return pdf.Cell{Text: r.T.T("state.enabled")}
	}
	return r.Muted(r.T.T("state.disabled"))
}

func (r renderer) listeners() {
	r.Topic(r.T.T("report.listeners"), r.T.T("report.listeners_intro"))
	if len(r.report.Listeners) == 0 {
		r.Text(r.T.T("listener.none"))
		return
	}
	table := r.Columns(systemdoc.Share{Name: "name", Width: 0.18}, systemdoc.Share{Name: "endpoint", Width: 0.24}, systemdoc.Share{Name: "framing", Width: 0.24},
		systemdoc.Share{Name: "client_cert", Width: 0.21}, systemdoc.Share{Name: "state", Width: 0.13})
	for _, listener := range r.report.Listeners {
		clientCert := r.Muted("–")
		if listener.Transport == store.TransportTLS {
			clientCert = r.Muted(r.T.T("listener.client_cert_optional"))
		}
		if listener.ClientCert {
			clientCert = pdf.Cell{Text: r.T.T("listener.client_cert_required")}
		}
		table.Rows = append(table.Rows, []pdf.Cell{{Text: listener.Name}, systemdoc.Mono(listener.Endpoint()), {Text: r.T.T("framing." + listener.Framing)},
			clientCert, r.state(listener.Enabled)})
	}
	r.Table(table)
}

func (r renderer) targets() {
	r.Topic(r.T.T("report.targets"), r.T.T("report.targets_intro"))
	if len(r.report.Targets) == 0 {
		r.Text(r.T.T("target.none"))
		return
	}
	table := r.Columns(systemdoc.Share{Name: "name", Width: 0.15}, systemdoc.Share{Name: "endpoint", Width: 0.24}, systemdoc.Share{Name: "protection", Width: 0.2},
		systemdoc.Share{Name: "selection", Width: 0.19}, systemdoc.Share{Name: "buffer", Width: 0.1}, systemdoc.Share{Name: "state", Width: 0.12})
	for _, target := range r.report.Targets {
		buffer := r.Muted(r.T.T("target.buffer_memory"))
		if target.BufferMB > 0 {
			buffer = pdf.Cell{Text: strconv.Itoa(target.BufferMB) + " MiB"}
		}
		table.Rows = append(table.Rows, []pdf.Cell{{Text: target.Name}, systemdoc.Mono(target.Endpoint()), {Text: r.protection(target)}, {Text: r.selection(target)}, buffer,
			r.state(target.Enabled)})
	}
	r.Table(table)
}

// selection describes the messages a target gets.
func (r renderer) selection(target store.Target) string {
	text := r.T.T("target.all_groups")
	if len(target.Groups) > 0 {
		var names []string
		for _, group := range r.report.Groups {
			if slices.Contains(target.Groups, group.ID) {
				names = append(names, group.Name)
			}
		}
		text = strings.Join(names, ", ")
	}
	if target.MinSeverity != "" {
		text += ", " + r.T.T("target.severity_from", target.MinSeverity)
	}
	return text
}

// protection describes how the connection to a target is secured.
func (r renderer) protection(target store.Target) string {
	if target.Transport != store.TransportTLS {
		return r.T.T("target.unencrypted")
	}
	text := r.T.T("target.ca_system")
	if target.OwnCA {
		text = r.T.T("target.ca_own")
	}
	if target.ClientCert {
		text += ", " + r.T.T("target.client_cert_short")
	}
	return text
}

func (r renderer) certificates() {
	r.Topic(r.T.T("report.certificates"), r.T.T("report.certificates_intro"))
	if !r.report.CertificatesKnown {
		r.Text(r.T.T("report.certificates_unknown"))
		return
	}
	table := r.Columns(systemdoc.Share{Name: "use", Width: 0.24}, systemdoc.Share{Name: "subject", Width: 0.28},
		systemdoc.Share{Name: "valid", Width: 0.16}, systemdoc.Share{Name: "fingerprint", Width: 0.32})
	for _, slot := range tlscert.Slots {
		if status := r.report.Certificates.Slots[slot]; status.Found {
			table.Rows = append(table.Rows, []pdf.Cell{{Text: r.T.T("tls.slot." + string(slot))}, {Text: status.Cert.Subject},
				{Text: r.DateTime(status.Cert.NotAfter)}, systemdoc.Mono(status.Cert.Fingerprint)})
		}
	}
	for _, bundle := range tlscert.Bundles {
		for _, certificate := range r.report.Certificates.Bundles[bundle].Certificates {
			table.Rows = append(table.Rows, []pdf.Cell{{Text: r.T.T("tls.bundle." + string(bundle))}, {Text: certificate.Subject},
				{Text: r.DateTime(certificate.NotAfter)}, systemdoc.Mono(certificate.Fingerprint)})
		}
	}
	if len(table.Rows) == 0 {
		r.Text(r.T.T("report.certificates_none"))
		return
	}
	r.Table(table)
}
