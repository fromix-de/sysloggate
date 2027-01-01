package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/ingest"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// showRejected selects all messages that were not forwarded.
const showRejected = "rejected"

// logFilter is the validated filter of the log view.
type logFilter struct {
	// Show is empty for all messages, showRejected or a verdict.
	Show    string
	Address string
	Search  string
	// Compact selects the short rows of the overview: rejected messages
	// without those of ignored sources.
	Compact bool
}

func parseLogFilter(r *http.Request) logFilter {
	query := r.URL.Query()
	filter := logFilter{Compact: query.Get("view") == "compact"}
	if show := query.Get("show"); show == showRejected || store.Verdict(show).Valid() {
		filter.Show = show
	}
	if filter.Compact {
		filter.Show = showRejected
	}
	if addr, err := validate.IPAddress(query.Get("client")); err == nil {
		filter.Address = addr.String()
	}
	if search, err := validate.Text(query.Get("q"), 200); err == nil {
		filter.Search = search
	}
	return filter
}

// url returns the address of a page or stream with the filter.
func (f logFilter) url(path string) string {
	values := url.Values{}
	for name, value := range map[string]string{"show": f.Show, "client": f.Address, "q": f.Search} {
		if value != "" {
			values.Set(name, value)
		}
	}
	return webui.WithQuery(path, values)
}

// store returns the filter for the database.
func (f logFilter) store() store.MessageFilter {
	filter := store.MessageFilter{Address: f.Address, Search: f.Search}
	if f.Show == showRejected {
		filter.Rejected = true
	} else {
		filter.Verdict = store.Verdict(f.Show)
	}
	return filter
}

func (f logFilter) matches(m store.Message) bool {
	if f.Address != "" && f.Address != m.Address {
		return false
	}
	return f.Show == "" || f.Show == string(m.Verdict) || f.Show == showRejected && !m.Accepted()
}

// found reports whether the message as it is shown contains the search term.
func (f logFilter) found(m store.Message) bool {
	term := strings.ToLower(f.Search)
	return slices.ContainsFunc([]string{m.Text, m.Program, m.Host}, func(value string) bool {
		return strings.Contains(strings.ToLower(value), term)
	})
}

// excerptRunes is how much of a long message a row shows at first.
const excerptRunes = 160

// excerpt returns the start of a long text, ending between words if
// possible, and nothing for a text that is shown as a whole.
func excerpt(text string) string {
	runes := []rune(text)
	if len(runes) <= excerptRunes {
		return ""
	}
	start := string(runes[:excerptRunes])
	if space := strings.LastIndexByte(start, ' '); space > len(start)/2 {
		start = start[:space]
	}
	return start
}

// logRow is a message prepared for display.
type logRow struct {
	ingest.View
	// Listener is the name of the listener; empty when it was deleted.
	Listener string
	Delivery deliveryView
	ReturnTo string
}

// Class returns facility and severity; empty for an unparsed message.
func (r logRow) Class() string {
	if r.Facility == store.Unparsed {
		return ""
	}
	return store.Class{Facility: r.Facility, Severity: r.Severity}.String()
}

// Unknown reports whether the source can be approved.
func (r logRow) Unknown() bool { return r.Verdict == store.VerdictUnknown }

// Fixable reports whether a filter setting accepts messages like this one.
func (r logRow) Fixable() bool { return r.Verdict == store.VerdictDiscarded && fixable(r.Reason) }

func fixable(reason string) bool {
	return reason == journal.ReasonTooLarge || journal.FixedByTolerant(reason)
}

type rowContext struct {
	Page webui.Page
	Row  logRow
}

type logPage struct {
	Filter   logFilter
	Verdicts []store.Verdict
	Rows     []logRow
	LiveURL  string // stream of new messages
	OlderURL string // page with older messages, if there are any
	Live     bool
	MaxRows  int
	Tabs     logTabCounts
	// Sources are the known sources for the filter; AddressKnown tells
	// whether the filtered address is one of them.
	Sources      []store.Source
	AddressKnown bool
	Reveal       revealState
	// KeepAccepted is the retention time of accepted messages.
	KeepAccepted settings.KeepAccepted
}

// logTabCounts are the numbers shown on the tabs of the log pages.
type logTabCounts struct {
	Open    int
	Ignored int
}

// logTabs counts the open decisions and the ignored sources.
func (s *Server) logTabs(ctx context.Context) (logTabCounts, error) {
	open, err := s.loadOpen(ctx, "")
	if err != nil {
		return logTabCounts{}, err
	}
	return logTabCounts{Open: len(open.Unknown) + len(open.Discarded), Ignored: open.Ignored}, nil
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadLogPage(r)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "log", "nav.log", data)
}

func (s *Server) loadLogPage(r *http.Request) (logPage, error) {
	ctx := r.Context()
	filter := parseLogFilter(r)
	before := webui.QueryID(r, "before")
	pageSize := s.conf().UI.PageSize
	data := logPage{Filter: filter, LiveURL: filter.url("/events"), Verdicts: store.Verdicts,
		Live: before == 0 && filter.Search == "", MaxRows: s.conf().UI.LiveRows,
		Reveal: s.revealState(r), KeepAccepted: s.live.Values().Messages.KeepAccepted}
	messages, err := s.findMessages(r, filter, before, pageSize)
	if err != nil {
		return data, err
	}
	if data.Tabs, err = s.logTabs(ctx); err != nil {
		return data, err
	}
	if data.Sources, err = s.store.Q().ListSources(ctx); err != nil {
		return data, err
	}
	for _, source := range data.Sources {
		data.AddressKnown = data.AddressKnown || source.Address == filter.Address
	}
	if data.Rows, err = s.logRows(r, messages, data.Sources, filter.url("/log")); err != nil {
		return data, err
	}
	if len(messages) == pageSize {
		data.OlderURL = webui.WithParam(filter.url("/log"), "before", strconv.FormatInt(messages[len(messages)-1].ID, 10))
	}
	return data, nil
}

// searchBatch is how many hits of a search are read at once.
const searchBatch = 500

// findMessages returns the newest limit messages before an ID that match the
// filter. Hits in blackened parts do not count: neither a message nor a page
// that is not full may tell what is hidden.
func (s *Server) findMessages(r *http.Request, filter logFilter, before int64, limit int) ([]store.Message, error) {
	query := filter.store()
	query.BeforeID, query.Limit = before, limit
	if filter.Search == "" || s.revealed(r) {
		return s.store.Q().ListMessages(r.Context(), query)
	}
	query.Limit = searchBatch
	var found []store.Message
	for {
		batch, err := s.store.Q().ListMessages(r.Context(), query)
		if err != nil {
			return nil, err
		}
		for _, message := range batch {
			shown := message
			shown.Text = s.displayText(r, message.Text)
			if !filter.found(shown) {
				continue
			}
			if found = append(found, message); len(found) == limit {
				return found, nil
			}
		}
		if len(batch) < query.Limit {
			return found, nil
		}
		query.BeforeID = batch[len(batch)-1].ID
	}
}

// logRows prepares stored messages for display: it adds the names of sources
// and listeners and blackens sensitive data.
func (s *Server) logRows(r *http.Request, messages []store.Message, sources []store.Source, returnTo string) ([]logRow, error) {
	ctx := r.Context()
	listeners, err := s.listenerNames(ctx)
	if err != nil {
		return nil, err
	}
	overview, err := delivery.Load(ctx, s.store.Q(), s.Now())
	if err != nil {
		return nil, err
	}
	byAddress := make(map[string]store.Source, len(sources))
	for _, source := range sources {
		byAddress[source.Address] = source
	}
	rows := make([]logRow, 0, len(messages))
	for _, message := range messages {
		message.Text = s.displayText(r, message.Text)
		view := ingest.View{Message: message, SourceName: message.Address}
		if source, ok := byAddress[message.Address]; ok {
			view.SourceID, view.SourceName = source.ID, source.DisplayName()
		}
		rows = append(rows, logRow{View: view, Listener: listeners[message.ListenerID],
			Delivery: newDeliveryView(overview, message), ReturnTo: returnTo})
	}
	return rows, nil
}

func (s *Server) listenerNames(ctx context.Context) (map[int64]string, error) {
	listeners, err := s.store.Q().ListListeners(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(listeners))
	for _, listener := range listeners {
		names[listener.ID] = listener.Name
	}
	return names, nil
}

// handleEvents streams new messages as server-sent events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	filter := parseLogFilter(r)
	page := s.Renderer.Page(r, "nav.log", nil)
	template, returnTo := "logrow", filter.url("/log")
	if filter.Compact {
		template, returnTo = "blockrow", "/"
	}
	webui.Stream(s.Server, w, r, s.broker, func(ctx context.Context, message *strings.Builder, views []ingest.View) error {
		listeners, err := s.listenerNames(ctx)
		if err != nil {
			return err
		}
		overview, err := delivery.Load(ctx, s.store.Q(), s.Now())
		if err != nil {
			return err
		}
		ignored := map[string]bool{}
		if filter.Compact {
			if ignored, err = s.ignoredAddresses(ctx); err != nil {
				return err
			}
		}
		for _, view := range views {
			if !filter.matches(view.Message) || ignored[view.Address] {
				continue
			}
			view.Text = s.displayText(r, view.Text)
			row := logRow{View: view, Listener: listeners[view.ListenerID],
				Delivery: newDeliveryView(overview, view.Message), ReturnTo: returnTo}
			html, err := s.Renderer.Fragment("log", template, rowContext{Page: page, Row: row})
			if err != nil {
				return err
			}
			webui.WriteEvent(message, html)
		}
		return nil
	})
}

func (s *Server) ignoredAddresses(ctx context.Context) (map[string]bool, error) {
	entries, err := s.store.Q().ListIgnoredSources(ctx)
	if err != nil {
		return nil, err
	}
	addresses := make(map[string]bool, len(entries))
	for _, entry := range entries {
		addresses[entry.Address] = true
	}
	return addresses, nil
}
