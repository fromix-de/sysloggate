package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
)

// trafficWindow is the period of the traffic columns of the host table and
// the host page.
const trafficWindow = 24 * time.Hour

// States of a source in the host table.
const (
	stateTemporary = "temporary"
	stateEnded     = "ended"
	stateSilent    = "silent"
)

var sourceStates = []string{stateTemporary, stateEnded, stateSilent}

type sourceFilter struct {
	Search string
	Group  string // "" or a group id
	Mode   store.Mode
	State  string // "" or one of sourceStates
}

// link returns the addresses of the pages of the table.
func (f sourceFilter) link() func(page int) string {
	values := url.Values{}
	for name, value := range map[string]string{"q": f.Search, "group": f.Group, "mode": string(f.Mode), "state": f.State} {
		if value != "" {
			values.Set(name, value)
		}
	}
	return func(page int) string { return webui.ListURL("/clients", values, page) }
}

func parseSourceFilter(query url.Values) sourceFilter {
	filter := sourceFilter{Search: webui.SearchText(query)}
	if id, err := strconv.ParseInt(query.Get("group"), 10, 64); err == nil && id > 0 {
		filter.Group = query.Get("group")
	}
	if mode := store.Mode(query.Get("mode")); slices.Contains(store.Modes, mode) {
		filter.Mode = mode
	}
	if state := query.Get("state"); slices.Contains(sourceStates, state) {
		filter.State = state
	}
	return filter
}

// sourceRow is one line of the host table.
type sourceRow struct {
	store.Source
	EffectiveMode store.Mode
	Traffic       store.SourceTraffic
	Ended         bool
	Silent        bool
}

func (f sourceFilter) matches(row sourceRow) bool {
	text := strings.ToLower(row.Address + " " + row.Alias + " " + row.PTR)
	if !strings.Contains(text, strings.ToLower(f.Search)) {
		return false
	}
	if f.Group != "" && f.Group != strconv.FormatInt(row.GroupID, 10) || f.Mode != "" && f.Mode != row.EffectiveMode {
		return false
	}
	switch f.State {
	case stateTemporary:
		return !row.Ended && !row.Permanent()
	case stateEnded:
		return row.Ended
	case stateSilent:
		return row.Silent
	}
	return true
}

type sourcesPage struct {
	Filter   sourceFilter
	Filtered bool
	States   []string
	Choices  groupChoices
	TTLs     []webui.TTLChoice
	Rows     []sourceRow
	Total    int
	Ended    int
	Silent   int
	Pager    webui.Pager
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadSources(r)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "clients", "nav.clients", data)
}

func (s *Server) loadSources(r *http.Request) (sourcesPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	now := s.Now()
	data := sourcesPage{Filter: parseSourceFilter(r.URL.Query()), States: sourceStates, TTLs: s.TTLChoices()}
	data.Filtered = data.Filter != sourceFilter{}
	var err error
	if data.Choices, err = loadGroupChoices(ctx, q, webui.CurrentUser(r), 0); err != nil {
		return data, err
	}
	sources, err := q.ListSources(ctx)
	if err != nil {
		return data, err
	}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return data, err
	}
	traffic, err := q.TrafficBySource(ctx, now.Add(-trafficWindow), now.Add(time.Hour))
	if err != nil {
		return data, err
	}
	data.Total = len(sources)
	var rows []sourceRow
	for _, source := range sources {
		row := sourceRow{Source: source, EffectiveMode: effectiveMode(source, policies[source.GroupID]),
			Traffic: traffic[source.Address], Ended: !source.ApprovedAtTime(now)}
		row.Silent = !row.Ended && s.silent(source, now)
		if row.Ended {
			data.Ended++
		}
		if row.Silent {
			data.Silent++
		}
		if data.Filter.matches(row) {
			rows = append(rows, row)
		}
	}
	data.Rows, data.Pager = webui.Paginate(r, rows, s.conf().UI.PageSize, data.Filter.link())
	return data, nil
}

// silent reports whether an approved source sent nothing for longer than the
// threshold of the indicator.
func (s *Server) silent(source store.Source, now time.Time) bool {
	threshold := s.live.Values().Anomalies.SilentHosts
	return threshold.Enabled && source.LastActivity().Before(now.Add(-time.Duration(threshold.Hours)*time.Hour))
}

func (s *Server) handleCreateSource(w http.ResponseWriter, r *http.Request) {
	addr, err := validate.HostIP(r.PostFormValue("address"))
	if err == nil {
		err = s.approveSource(r, addr.String())
	}
	s.Answer(w, r, "/clients", err, "approved")
}

type sourcePage struct {
	Source  store.Source
	Ended   bool
	Policy  store.GroupPolicy
	Mode    store.Mode // the format in effect
	Choices groupChoices
	Traffic store.SourceTraffic
	// Listeners are the only ones the group may use; empty allows all.
	Listeners []store.Listener
	Recent    []logRow
	Reveal    revealState
	TTLs      []webui.TTLChoice
	// Reactions are the active reactions to anomaly findings of the host.
	Reactions []store.AnomalyReaction
}

// recentMessages is the number of messages on the host page.
const recentMessages = 15

func (s *Server) handleSource(w http.ResponseWriter, r *http.Request, id int64) {
	data, err := s.loadSource(r, id)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "client", "client.title", data)
}

func (s *Server) loadSource(r *http.Request, id int64) (sourcePage, error) {
	ctx, q := r.Context(), s.store.Q()
	now := s.Now()
	data := sourcePage{TTLs: s.TTLChoices(), Reveal: s.revealState(r)}
	var err error
	if data.Source, err = q.SourceByID(ctx, id); err != nil {
		return data, err
	}
	data.Ended = !data.Source.ApprovedAtTime(now)
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return data, err
	}
	data.Policy = policies[data.Source.GroupID]
	data.Mode = effectiveMode(data.Source, data.Policy)
	if data.Choices, err = loadGroupChoices(ctx, q, webui.CurrentUser(r), data.Source.GroupID); err != nil {
		return data, err
	}
	if data.Listeners, err = allowedListeners(ctx, q, data.Source.GroupID); err != nil {
		return data, err
	}
	traffic, err := q.TrafficBySource(ctx, now.Add(-trafficWindow), now.Add(time.Hour))
	if err != nil {
		return data, err
	}
	data.Traffic = traffic[data.Source.Address]
	messages, err := q.ListMessages(ctx, store.MessageFilter{Address: data.Source.Address, Limit: recentMessages})
	if err != nil {
		return data, err
	}
	if data.Recent, err = s.logRows(r, messages, []store.Source{data.Source}, webui.ClientPath(id)); err != nil {
		return data, err
	}
	data.Reactions, err = q.AnomalyReactionsTo(ctx, data.Source.Address, now)
	return data, err
}

// allowedListeners returns the listeners a group is restricted to.
func allowedListeners(ctx context.Context, q store.Queries, groupID int64) ([]store.Listener, error) {
	allowed, err := q.GroupListeners(ctx)
	if err != nil || len(allowed[groupID]) == 0 {
		return nil, err
	}
	listeners, err := q.ListListeners(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(listeners, func(l store.Listener) bool { return !slices.Contains(allowed[groupID], l.ID) }), nil
}

// withSource passes the source of the path and the page to return to.
func (s *Server) withSource(handle func(w http.ResponseWriter, r *http.Request, source store.Source, back string)) http.HandlerFunc {
	return webui.WithID(func(w http.ResponseWriter, r *http.Request, id int64) {
		source, err := s.store.Q().SourceByID(r.Context(), id)
		if err != nil {
			s.ServerError(w, r, err)
			return
		}
		handle(w, r, source, webui.BackTo(r, webui.ClientPath(id)))
	})
}

func (s *Server) handleRenameSource(w http.ResponseWriter, r *http.Request, id int64) {
	s.RenameClient(w, r, webui.BackTo(r, webui.ClientPath(id)), id)
}

// handleDeleteSource withdraws the approval and removes the host. Its
// messages are then those of an unknown source.
func (s *Server) handleDeleteSource(w http.ResponseWriter, r *http.Request, source store.Source, back string) {
	err := s.change(r, "source.delete", func(ctx context.Context, q store.Queries) (string, error) {
		return source.Address, q.DeleteClient(ctx, source.ID)
	})
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	webui.Redirect(w, r, "/clients", "deleted")
}

// handleResolveSource repeats the reverse lookup of the address.
func (s *Server) handleResolveSource(w http.ResponseWriter, r *http.Request, id int64) {
	s.ResolveClient(w, r, webui.BackTo(r, webui.ClientPath(id)), s.ptr, id)
}

func (s *Server) handleSourceGroup(w http.ResponseWriter, r *http.Request, source store.Source, back string) {
	err := s.change(r, "source.group", func(ctx context.Context, q store.Queries) (string, error) {
		group, err := s.chosenGroup(ctx, q, r)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s group=%q", source.Address, group.Name), q.SetClientGroups(ctx, source.ID, []int64{group.ID})
	})
	s.Answer(w, r, back, err, "saved")
}

func (s *Server) handleSourceMode(w http.ResponseWriter, r *http.Request, source store.Source, back string) {
	mode := store.Mode(r.PostFormValue("mode"))
	if mode == modeInheritValue {
		mode = store.ModeInherit
	}
	s.Answer(w, r, back, s.setSourceMode(r, source, mode), "saved")
}

// modeInheritValue stands for store.ModeInherit in forms and texts.
const modeInheritValue = "inherit"

func (s *Server) setSourceMode(r *http.Request, source store.Source, mode store.Mode) error {
	return s.change(r, "source.mode", func(ctx context.Context, q store.Queries) (string, error) {
		name := string(mode)
		if mode == store.ModeInherit {
			name = modeInheritValue
		}
		return fmt.Sprintf("%s mode=%s", source.Address, name), q.SetSourceMode(ctx, source.ID, mode)
	})
}

// handleSourceExpiry gives a source a new lifetime. This also renews an
// approval that ended.
func (s *Server) handleSourceExpiry(w http.ResponseWriter, r *http.Request, source store.Source, back string) {
	expires, err := s.ParseExpiry(r, s.Now())
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	err = s.change(r, "source.expiry", func(ctx context.Context, q store.Queries) (string, error) {
		return source.Address + " " + webui.DescribeExpiry(expires), q.SetSourceExpiry(ctx, source.ID, expires)
	})
	s.Answer(w, r, back, err, "extended")
}
