package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// Listeners and targets are tabs of the settings. Each list has one path for
// adding, changing and removing an entry; the forms go to the draft.
const (
	listenersPath = "/settings/listeners"
	listenersPage = "/settings?tab=listeners"
	targetsPath   = "/settings/targets"
	targetsPage   = "/settings?tab=targets"
)

// listenersTab is the data of the settings tab "listeners".
type listenersTab struct {
	Table webui.EditTable
}

func (s *Server) loadListenersTab(r *http.Request) (any, error) {
	listeners, err := s.store.Q().ListListeners(r.Context())
	if err != nil {
		return nil, err
	}
	return listenersTab{Table: listenerTable(s.Renderer.Translator(r).T, listeners)}, nil
}

// entryID returns the number of the entry a form changes or removes, 0 for a
// new one.
func entryID(r *http.Request) (int64, error) {
	value := webui.EntryValue(r, "id")
	if value == "" && !webui.Removes(r) {
		return 0, nil
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 {
		return 0, webui.ErrInvalidInput
	}
	return id, nil
}

// listenerForm reads the form of a listener. What does not apply to the
// transport is set to its only value.
func listenerForm(r *http.Request) (store.Listener, error) {
	name, err := validate.Name(r.PostFormValue("name"))
	if err != nil {
		return store.Listener{}, err
	}
	port, err := webui.FormInt(r, "port")
	if err != nil {
		return store.Listener{}, err
	}
	listener := store.Listener{Name: name, Transport: r.PostFormValue("transport"), Address: normalAddress(r.PostFormValue("address")),
		Port: port, Framing: r.PostFormValue("framing"), ClientCert: webui.FormBool(r, "client_cert"), Enabled: webui.FormBool(r, "enabled")}
	if listener.Transport == store.TransportUDP {
		listener.Framing = store.FramingNewline
	}
	if listener.Transport != store.TransportTLS {
		listener.ClientCert = false
	}
	return listener, listener.Validate()
}

// normalAddress returns an IP address in its usual form; anything else is
// returned unchanged and rejected later.
func normalAddress(value string) string {
	value = strings.TrimSpace(value)
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.String()
	}
	return value
}

func describeListener(l store.Listener) string {
	return fmt.Sprintf("%q %s framing=%s client_cert=%t enabled=%t", l.Name, l.Endpoint(), l.Framing, l.ClientCert, l.Enabled)
}

// checkNeeds names a missing certificate before a form gets into the draft.
// Without an answer of the helper the activation decides.
func (s *Server) checkNeeds(ctx context.Context, needs tlscert.Needs) error {
	if needs == (tlscert.Needs{}) {
		return nil
	}
	status, err := s.certs.Status(ctx)
	if err != nil {
		s.Logger.Warn("reading the certificate status failed", "error", err)
		return nil
	}
	return status.Check(needs)
}

// checkTaken refuses a form whose name or place another entry already uses,
// before the form gets into the draft. Entries the draft changes or removes
// are left out: whether their new values collide is decided by the activation.
func checkTaken[T any](ctx context.Context, q store.Queries, path string, id int64, entries []T, key func(T) (int64, string), collides func(T) bool) error {
	draft, err := q.Draft(ctx)
	if err != nil {
		return err
	}
	drafted := map[string]bool{}
	for _, e := range draft {
		if e.Path == path {
			drafted[e.Key] = true
		}
	}
	for _, entry := range entries {
		if other, name := key(entry); other != id && !drafted[name] && collides(entry) {
			return store.ErrConflict
		}
	}
	return nil
}

// onGateOS reports whether the product runs with the system pages of gateOS.
func (s *Server) onGateOS() bool {
	return slices.Contains(s.Modules.Names(), "system")
}

func (s *Server) checkListener(ctx context.Context, listener store.Listener) error {
	q := s.store.Q()
	listeners, err := q.ListListeners(ctx)
	if err != nil {
		return err
	}
	return checkTaken(ctx, q, listenersPath, listener.ID, listeners,
		func(l store.Listener) (int64, string) { return l.ID, entryKey("listener", l.ID) },
		func(l store.Listener) bool { return l.Name == listener.Name || l.SamePlace(listener) })
}

func (s *Server) checkTarget(ctx context.Context, target store.Target) error {
	q := s.store.Q()
	targets, err := q.ListTargets(ctx)
	if err != nil {
		return err
	}
	return checkTaken(ctx, q, targetsPath, target.ID, targets,
		func(t store.Target) (int64, string) { return t.ID, entryKey("target", t.ID) },
		func(t store.Target) bool { return t.Name == target.Name })
}

// handleListener adds, changes or removes a listener.
func (s *Server) handleListener(w http.ResponseWriter, r *http.Request) {
	id, err := entryID(r)
	if err != nil {
		s.Fail(w, r, listenersPage, err)
		return
	}
	var listener store.Listener
	remove := webui.Removes(r)
	if !remove {
		if listener, err = listenerForm(r); err != nil {
			s.Fail(w, r, listenersPage, err)
			return
		}
		listener.ID = id
	}
	if webui.Checking(r) {
		needs := tlscert.Needs{Server: listener.Enabled && listener.Transport == store.TransportTLS, SourcesCA: listener.Enabled && listener.ClientCert}
		err := s.checkNeeds(r.Context(), needs)
		if err == nil && !remove {
			err = s.checkListener(r.Context(), listener)
		}
		if err := webui.Checked(r, err); err != nil {
			s.Fail(w, r, listenersPage, err)
		}
		return
	}
	switch {
	case remove:
		err = s.change(r, "listener.delete", func(ctx context.Context, q store.Queries) (string, error) {
			listener, err := q.ListenerByID(ctx, id)
			if err != nil {
				return "", err
			}
			return describeListener(listener), q.DeleteListener(ctx, id)
		})
	case id == 0:
		err = s.change(r, "listener.create", func(ctx context.Context, q store.Queries) (string, error) {
			_, err := q.CreateListener(ctx, listener)
			return describeListener(listener), err
		})
	default:
		err = s.change(r, "listener.update", func(ctx context.Context, q store.Queries) (string, error) {
			return describeListener(listener), q.UpdateListener(ctx, listener)
		})
	}
	s.Answer(w, r, listenersPage, err, "saved")
}

// targetRow is a target with its counters.
type targetRow struct {
	store.Target
	Stats    store.TargetStats
	HasStats bool
}

// targetsTab is the data of the settings tab "targets".
type targetsTab struct {
	Table webui.EditTable
	Rows  []targetRow
	// StatsError is set when syslog-ng did not report its counters.
	StatsError string
}

// defaultBufferMB is the suggested disk buffer of a new target.
const defaultBufferMB = 1024

func (s *Server) loadTargetsTab(r *http.Request) (any, error) {
	ctx := r.Context()
	targets, err := s.store.Q().ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := s.store.Q().ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	data := targetsTab{Table: targetTable(s.Renderer.Translator(r).T, targets, groups)}
	var stats map[int64]store.TargetStats
	if len(targets) > 0 {
		if stats, err = s.targetStats(ctx); err != nil {
			s.Logger.Warn("reading the counters of syslog-ng failed", "error", err)
			data.StatsError = err.Error()
		}
	}
	for _, target := range targets {
		row := targetRow{Target: target}
		row.Stats, row.HasStats = stats[target.ID]
		data.Rows = append(data.Rows, row)
	}
	return data, nil
}

// errNoTargetGroup: only selected groups, but none is selected.
var errNoTargetGroup = errors.New("no group selected for the target")

// targetForm reads the form of a target. The TLS options only apply to TLS.
func targetForm(r *http.Request) (store.Target, error) {
	name, err := validate.Name(r.PostFormValue("name"))
	if err != nil {
		return store.Target{}, err
	}
	target := store.Target{Name: name, Host: strings.ToLower(normalAddress(r.PostFormValue("host"))), Transport: r.PostFormValue("transport"),
		OwnCA: r.PostFormValue("ca") == "own", ClientCert: webui.FormBool(r, "client_cert"), Enabled: webui.FormBool(r, "enabled"),
		MinSeverity: r.PostFormValue("min_severity")}
	// Without this refusal an empty selection would mean all groups.
	if r.PostFormValue("group_scope") == "selected" {
		if target.Groups, err = webui.FormIDs(r, "group"); err != nil || len(target.Groups) == 0 {
			return store.Target{}, errNoTargetGroup
		}
	}
	if target.Port, err = webui.FormInt(r, "port"); err != nil {
		return store.Target{}, err
	}
	if target.BufferMB, err = webui.FormInt(r, "buffer_mb"); err != nil {
		return store.Target{}, err
	}
	if target.Transport != store.TransportTLS {
		target.OwnCA, target.ClientCert = false, false
	}
	return target, target.Validate()
}

// describeTarget is the entry of the audit log.
func describeTarget(ctx context.Context, q store.Queries, t store.Target) (string, error) {
	names := []string{"all"}
	if len(t.Groups) > 0 {
		names = nil
	}
	for _, id := range t.Groups {
		group, err := q.GroupByID(ctx, id)
		if err != nil {
			return "", err
		}
		names = append(names, strconv.Quote(group.Name))
	}
	return fmt.Sprintf("%q %s own_ca=%t client_cert=%t buffer_mb=%d enabled=%t severity=%s groups=%s", t.Name, t.Endpoint(), t.OwnCA, t.ClientCert,
		t.BufferMB, t.Enabled, cmp.Or(t.MinSeverity, "all"), strings.Join(names, ",")), nil
}

// handleTarget adds, changes or removes a target.
func (s *Server) handleTarget(w http.ResponseWriter, r *http.Request) {
	id, err := entryID(r)
	if err != nil {
		s.Fail(w, r, targetsPage, err)
		return
	}
	var target store.Target
	remove := webui.Removes(r)
	if !remove {
		if target, err = targetForm(r); err != nil {
			s.Fail(w, r, targetsPage, err)
			return
		}
		target.ID = id
	}
	if webui.Checking(r) {
		needs := tlscert.Needs{Client: target.Enabled && target.ClientCert, TargetsCA: target.Enabled && target.OwnCA}
		err := s.checkNeeds(r.Context(), needs)
		if err == nil && !remove {
			err = s.checkTarget(r.Context(), target)
		}
		if err := webui.Checked(r, err); err != nil {
			s.Fail(w, r, targetsPage, err)
		}
		return
	}
	switch {
	case remove:
		err = s.change(r, "target.delete", func(ctx context.Context, q store.Queries) (string, error) {
			target, err := q.TargetByID(ctx, id)
			if err != nil {
				return "", err
			}
			text, err := describeTarget(ctx, q, target)
			return text, errors.Join(err, q.DeleteTarget(ctx, id, s.Now()))
		})
	case id == 0:
		err = s.change(r, "target.create", func(ctx context.Context, q store.Queries) (string, error) {
			text, err := describeTarget(ctx, q, target)
			if err == nil {
				_, err = q.CreateTarget(ctx, target)
			}
			return text, err
		})
	default:
		err = s.change(r, "target.update", func(ctx context.Context, q store.Queries) (string, error) {
			text, err := describeTarget(ctx, q, target)
			if err == nil {
				err = q.UpdateTarget(ctx, target, s.Now())
			}
			return text, err
		})
	}
	s.Answer(w, r, targetsPage, err, "saved")
}
