package web

import (
	"net/url"
	"slices"
	"strconv"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Listeners and targets are shown by the shared table of libgate; their
// changes go to the draft of the settings.

// text translates a key for the user of a request.
type text func(key string, args ...any) string

// entryKey names the entry id of a list in the draft.
func entryKey(kind string, id int64) string { return kind + " " + strconv.FormatInt(id, 10) }

// entryForms returns the forms that change and remove the entry id of a
// list. kind names the list in the draft, title the entry in the review.
func entryForms(t text, kind string, id int64, title string) (edit, remove *webui.EditForm) {
	number := strconv.FormatInt(id, 10)
	key := entryKey(kind, id)
	return &webui.EditForm{Key: key, Title: title, Hidden: []webui.EditValue{{Name: "id", Value: number}}},
		&webui.EditForm{Key: key, Title: title + ": " + t("table.remove"), Hidden: []webui.EditValue{{Name: "old_id", Value: number}, webui.RemoveEntry}}
}

func flag(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

// choice is a selection between yes ("1") and no ("0").
func choice(name, label string, on bool, yes, no string) webui.EditField {
	return webui.EditField{Name: name, Label: label, Value: flag(on), Options: []webui.EditOption{{Value: "1", Label: yes}, {Value: "0", Label: no}}}
}

func options(t text, prefix string, values []string) []webui.EditOption {
	var list []webui.EditOption
	for _, value := range values {
		list = append(list, webui.EditOption{Value: value, Label: t(prefix + value)})
	}
	return list
}

// nameCell holds the name and whether the entry is in use.
func nameCell(t text, value string, enabled bool) webui.EditCell {
	return webui.EditCell{Fields: []webui.EditField{{Name: "name", Label: t("field.name"), Value: value, Required: true, MaxLength: 64},
		choice("enabled", t("source.state"), enabled, t("state.enabled"), t("state.disabled"))},
		Show: func(v url.Values) string {
			if v.Get("enabled") == "1" {
				return v.Get("name")
			}
			return v.Get("name") + " (" + t("state.disabled") + ")"
		}}
}

func portField(t text, port int) webui.EditField {
	return webui.EditField{Name: "port", Label: t("endpoint.port"), Value: strconv.Itoa(port), Required: true, MaxLength: 5, Pattern: "[1-9][0-9]*"}
}

func transportField(t text, value string) webui.EditField {
	return webui.EditField{Name: "transport", Label: t("endpoint.transport"), Value: value, Options: options(t, "transport.", store.Transports)}
}

// formPort is the port of a row for display; the form checks it.
func formPort(values url.Values) int {
	port, _ := strconv.Atoi(values.Get("port"))
	return port
}

const onlyTLS = "transport=" + store.TransportTLS

func listenerCells(t text, l store.Listener) []webui.EditCell {
	endpoint := webui.EditCell{Mono: true, Fields: []webui.EditField{transportField(t, l.Transport),
		{Name: "address", Label: t("client.address"), Value: l.Address, Required: true, MaxLength: 45}, portField(t, l.Port)},
		Show: func(v url.Values) string {
			return store.Listener{Transport: v.Get("transport"), Address: v.Get("address"), Port: formPort(v)}.Endpoint()
		}}
	clientCert := choice("client_cert", t("listener.client_cert"), l.ClientCert, t("listener.client_cert_required"), t("listener.client_cert_optional"))
	clientCert.When = onlyTLS
	framing := webui.EditField{Name: "framing", Label: t("listener.framing"), Value: l.Framing, Options: options(t, "framing.", store.Framings),
		When: "transport!=" + store.TransportUDP}
	return []webui.EditCell{nameCell(t, l.Name, l.Enabled), endpoint,
		{Fields: []webui.EditField{framing, clientCert}, Show: func(v url.Values) string {
			switch v.Get("transport") {
			case store.TransportUDP:
				return "–"
			case store.TransportTLS:
				required := t("listener.client_cert_optional")
				if v.Get("client_cert") == "1" {
					required = t("listener.client_cert_required")
				}
				return t("framing."+v.Get("framing")) + ", " + t("listener.client_cert") + " " + required
			}
			return t("framing." + v.Get("framing"))
		}}}
}

func listenerTable(t text, listeners []store.Listener) webui.EditTable {
	table := webui.EditTable{ID: "listeners", Action: listenersPath, Labeled: true, Columns: []webui.EditColumn{{Label: t("field.name"), Width: 20},
		{Label: t("endpoint.title"), Width: 30}, {Label: t("endpoint.transfer"), Width: 30}}}
	for _, l := range listeners {
		row := webui.EditRow{Cells: listenerCells(t, l), Muted: !l.Enabled}
		row.Edit, row.Remove = entryForms(t, "listener", l.ID, t("listener.title")+" "+l.Name)
		table.Rows = append(table.Rows, row)
	}
	table.New = &webui.EditRow{Verb: t("listener.add"), Edit: &webui.EditForm{Title: t("listener.add")}, Notes: []string{t("listener.form_hint")},
		Cells: listenerCells(t, store.Listener{Transport: store.TransportTLS, Address: "0.0.0.0", Port: 6514, Framing: store.FramingOctet, Enabled: true})}
	return table
}

// selectionCell chooses the messages a target gets.
func selectionCell(t text, target store.Target, groups []store.Group) webui.EditCell {
	severity := webui.EditField{Name: "min_severity", Label: t("target.min_severity"), Value: target.MinSeverity,
		Options: []webui.EditOption{{Label: t("target.all_severities")}}}
	for _, name := range slices.Backward(store.TargetSeverities) {
		severity.Options = append(severity.Options, webui.EditOption{Value: name, Label: t("target.severity_from", name)})
	}
	scope := webui.EditField{Name: "group_scope", Label: t("nav.groups"), Value: "all",
		Options: []webui.EditOption{{Value: "all", Label: t("target.all_groups")}, {Value: "selected", Label: t("group.listeners_selected")}}}
	chosen := webui.EditField{Name: "group", Label: t("target.groups"), Multiple: true, When: "group_scope=selected"}
	for _, group := range groups {
		chosen.Options = append(chosen.Options, webui.EditOption{Value: strconv.FormatInt(group.ID, 10), Label: group.Name})
	}
	if len(target.Groups) > 0 {
		scope.Value = "selected"
		for _, id := range target.Groups {
			chosen.Values = append(chosen.Values, strconv.FormatInt(id, 10))
		}
	}
	return webui.EditCell{Fields: []webui.EditField{severity, scope, chosen}, Show: func(v url.Values) string {
		shown := t("target.all_groups")
		if v.Get("group_scope") == "selected" {
			shown = chosen.Labels(v["group"])
		}
		if name := v.Get("min_severity"); name != "" {
			shown += ", " + t("target.severity_from", name)
		}
		return shown
	}}
}

func targetCells(t text, target store.Target, groups []store.Group) []webui.EditCell {
	ca := webui.EditField{Name: "ca", Label: t("target.ca"), Value: "system", When: onlyTLS,
		Options: []webui.EditOption{{Value: "system", Label: t("target.ca_system")}, {Value: "own", Label: t("target.ca_own")}}}
	if target.OwnCA {
		ca.Value = "own"
	}
	clientCert := choice("client_cert", t("target.client_cert"), target.ClientCert, t("target.client_cert_short"), t("target.client_cert_none"))
	clientCert.When = onlyTLS
	buffer := webui.EditField{Name: "buffer_mb", Label: t("target.buffer_field"), Value: strconv.Itoa(target.BufferMB), Required: true,
		MaxLength: 6, Pattern: "[0-9]+"}
	return []webui.EditCell{nameCell(t, target.Name, target.Enabled),
		{Mono: true, Fields: []webui.EditField{transportField(t, target.Transport),
			{Name: "host", Label: t("target.host"), Value: target.Host, Required: true, MaxLength: 253}, portField(t, target.Port)},
			Show: func(v url.Values) string {
				return store.Target{Transport: v.Get("transport"), Host: v.Get("host"), Port: formPort(v)}.Endpoint()
			}},
		{Fields: []webui.EditField{ca, clientCert, buffer}, Show: func(v url.Values) string {
			shown := t("target.unencrypted")
			if v.Get("transport") == store.TransportTLS {
				shown = t("target.ca_" + v.Get("ca"))
				if v.Get("client_cert") == "1" {
					shown += ", " + t("target.client_cert_short")
				}
			}
			size := v.Get("buffer_mb") + " MiB"
			if v.Get("buffer_mb") == "0" {
				size = t("target.buffer_memory")
			}
			return shown + ", " + t("target.buffer") + ": " + size
		}},
		selectionCell(t, target, groups)}
}

func targetTable(t text, targets []store.Target, groups []store.Group) webui.EditTable {
	table := webui.EditTable{ID: "targets", Action: targetsPath, Labeled: true, Columns: []webui.EditColumn{{Label: t("field.name"), Width: 15},
		{Label: t("endpoint.title"), Width: 25}, {Label: t("endpoint.transfer"), Width: 20}, {Label: t("target.selection"), Width: 20}}}
	for _, target := range targets {
		row := webui.EditRow{Cells: targetCells(t, target, groups), Muted: !target.Enabled}
		row.Edit, row.Remove = entryForms(t, "target", target.ID, t("target.title")+" "+target.Name)
		table.Rows = append(table.Rows, row)
	}
	table.New = &webui.EditRow{Verb: t("target.add"), Edit: &webui.EditForm{Title: t("target.add")}, Notes: []string{t("target.form_hint")},
		Cells: targetCells(t, store.Target{Transport: store.TransportTLS, Port: 6514, BufferMB: defaultBufferMB, Enabled: true}, groups)}
	return table
}
