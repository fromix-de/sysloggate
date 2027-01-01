package web

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/journal"
	"github.com/fromix-de/sysloggate/internal/profiles"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Unknown sources and discarded messages wait for a decision: approve or
// ignore the source, adjust the filter of its group, or mark the protocol
// error as settled.

const (
	// openWindow is the period whose messages can need a decision.
	openWindow = 24 * time.Hour
	// maxNoteLength limits the note of an ignored source.
	maxNoteLength = 200
)

// Decisions of the approval dialog, the values of the field "decision".
const (
	decideApprove       = "approve"
	decideIgnore        = "ignore"
	decideTolerantHost  = "tolerant_host"
	decideTolerantGroup = "tolerant_group"
	decideSize          = "size"
	decideSettle        = "settle"
)

// openItem is a source with messages that need a decision.
type openItem struct {
	store.Rejection
	// Source is set for discarded messages.
	Source store.Source
}

type openList struct {
	Unknown   []openItem
	Discarded []openItem
	// Ignored counts the ignored sources.
	Ignored int
}

// loadOpen returns the decisions that are still open: unknown sources that
// were neither approved nor ignored, and discarded messages that are not
// settled and that the current filter would discard again. address restricts the list to one source.
func (s *Server) loadOpen(ctx context.Context, address string) (openList, error) {
	q := s.store.Q()
	now := s.Now()
	var open openList
	ignored, err := s.ignoredAddresses(ctx)
	if err != nil {
		return open, err
	}
	open.Ignored = len(ignored)
	approvals, err := q.Approvals(ctx, now)
	if err != nil {
		return open, err
	}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return open, err
	}
	unknown, err := q.Rejections(ctx, now.Add(-openWindow), store.VerdictUnknown)
	if err != nil {
		return open, err
	}
	for _, rejection := range unknown {
		_, approved := approvals.Find(rejection.Latest.Address)
		if !approved && !ignored[rejection.Latest.Address] && (address == "" || address == rejection.Latest.Address) {
			open.Unknown = append(open.Unknown, openItem{Rejection: rejection})
		}
	}
	discarded, err := q.Rejections(ctx, now.Add(-openWindow), store.VerdictDiscarded)
	if err != nil {
		return open, err
	}
	for _, rejection := range discarded {
		source, approved := approvals.Find(rejection.Latest.Address)
		if approved && (address == "" || address == source.Address) && stillDiscarded(rejection.Latest, source, policies[source.GroupID]) {
			open.Discarded = append(open.Discarded, openItem{Rejection: rejection, Source: source})
		}
	}
	return open, nil
}

// effectiveMode is the format accepted from a source.
func effectiveMode(source store.Source, policy store.GroupPolicy) store.Mode {
	if source.Mode != store.ModeInherit {
		return source.Mode
	}
	return policy.Mode
}

// stillDiscarded reports whether the current filter rejects the message for
// the same reason.
func stillDiscarded(m store.Message, source store.Source, policy store.GroupPolicy) bool {
	if m.Reason == journal.ReasonTooLarge {
		return m.Size > policy.MaxSize
	}
	return effectiveMode(source, policy) != store.ModeTolerant || !journal.FixedByTolerant(m.Reason)
}

type openPage struct {
	openList
	Tabs logTabCounts
	// Client is the address the list is restricted to.
	Client string
	Reveal revealState
}

// ReturnTo is the address of the page for the approval dialog.
func (p openPage) ReturnTo() string {
	if p.Client == "" {
		return "/log/open"
	}
	return "/log/open?client=" + p.Client
}

func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	data := openPage{Reveal: s.revealState(r), Client: webui.QueryAddress(r.URL.Query())}
	var err error
	if data.openList, err = s.loadOpen(r.Context(), data.Client); err != nil {
		s.ServerError(w, r, err)
		return
	}
	for i := range data.Unknown {
		data.Unknown[i].Latest.Text = s.displayText(r, data.Unknown[i].Latest.Text)
	}
	if data.Tabs, err = s.logTabs(r.Context()); err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "logopen", "log.tab_open", data)
}

// groupChoice is an entry of the group selection: an existing group or a new
// one made from a profile.
type groupChoice struct {
	Value    string // "<id>" or "profile:<key>"
	Name     string
	Policy   store.GroupPolicy
	Selected bool
}

// groupChoices lists the groups and the profiles no group is named after.
type groupChoices struct {
	Groups   []groupChoice
	Profiles []groupChoice
}

// loadGroupChoices returns the groups. A new group from a profile is for users
// who may create groups.
func loadGroupChoices(ctx context.Context, q store.Queries, user core.User, selected int64) (groupChoices, error) {
	var choices groupChoices
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return choices, err
	}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return choices, err
	}
	names := map[string]bool{}
	for _, group := range groups {
		names[strings.ToLower(group.Name)] = true
		choices.Groups = append(choices.Groups, groupChoice{Value: strconv.FormatInt(group.ID, 10), Name: group.Name,
			Policy: policies[group.ID], Selected: group.ID == selected})
	}
	if !user.MayEditRules() {
		return choices, nil
	}
	available, err := profiles.All(ctx, q)
	if err != nil {
		return choices, err
	}
	for _, profile := range available {
		if !names[strings.ToLower(profile.Name)] {
			choices.Profiles = append(choices.Profiles, groupChoice{Value: "profile:" + profile.Key, Name: profile.Name, Policy: profile.Policy()})
		}
	}
	return choices, nil
}

// chosenGroup returns the group of the selection in the form. A profile
// becomes a new group.
func (s *Server) chosenGroup(ctx context.Context, q store.Queries, r *http.Request) (store.Group, error) {
	value := r.PostFormValue("group")
	if key, ok := strings.CutPrefix(value, "profile:"); ok && webui.CurrentUser(r).MayEditRules() {
		profile, err := findProfile(ctx, q, key)
		if err != nil {
			return store.Group{}, err
		}
		id, err := s.createGroup(ctx, q, profile.Name, "", profile.Policy())
		if err != nil {
			return store.Group{}, err
		}
		if err := s.Audit(ctx, q, r, "group.create", describePolicy(profile.Name, profile.Policy())); err != nil {
			return store.Group{}, err
		}
		return q.GroupByID(ctx, id)
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		return store.Group{}, webui.ErrInvalidInput
	}
	return q.GroupByID(ctx, id)
}

type approvePage struct {
	Row logRow
	// Known is set when the address was approved before or a network covers
	// it; Source is then its last state.
	Known  bool
	Source store.Source
	Policy store.GroupPolicy
	Count  int64
	// Decisions are the possible decisions; none for a message that needs
	// none.
	Decisions map[string]bool
	Decision  string
	Choices   groupChoices
	// MinSize is the size of the message, the smallest useful limit.
	MinSize, MaxSize int
	TTLs             []webui.TTLChoice
	ReturnTo         string
	Reveal           revealState
}

func (s *Server) handleApproveForm(w http.ResponseWriter, r *http.Request, id int64) {
	back := webui.SafeReturn(r.URL.Query().Get("return_to"), "/log/open")
	data, err := s.loadApprovePage(r, id, back)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	if decision := r.URL.Query().Get("decision"); data.Decisions[decision] {
		data.Decision = decision
	}
	s.Renderer.Render(w, r, http.StatusOK, "approve", "approve.title", data)
}

func (s *Server) loadApprovePage(r *http.Request, id int64, back string) (approvePage, error) {
	ctx, q := r.Context(), s.store.Q()
	data := approvePage{TTLs: s.TTLChoices(), ReturnTo: back, Reveal: s.revealState(r), MaxSize: store.MaxMessageSize}
	message, err := q.MessageByID(ctx, id)
	if err != nil {
		return data, err
	}
	data.MinSize = max(message.Size, store.MinMessageSize)
	if data.Source, data.Known, err = sourceByAddress(ctx, q, message.Address, s.Now()); err != nil {
		return data, err
	}
	var sources []store.Source
	if data.Known {
		sources = append(sources, data.Source)
		policies, err := q.GroupPolicies(ctx)
		if err != nil {
			return data, err
		}
		data.Policy = policies[data.Source.GroupID]
	}
	rows, err := s.logRows(r, []store.Message{message}, sources, back)
	if err != nil {
		return data, err
	}
	data.Row = rows[0]
	if data.Choices, err = loadGroupChoices(ctx, q, webui.CurrentUser(r), data.Source.GroupID); err != nil {
		return data, err
	}
	data.Decisions, data.Decision = decisions(message, data.Source, data.Policy, webui.CurrentUser(r), s.Now())
	rejections, err := q.Rejections(ctx, s.Now().Add(-openWindow), message.Verdict)
	if err != nil {
		return data, err
	}
	for _, rejection := range rejections {
		if rejection.Latest.Address == message.Address && rejection.Latest.Reason == message.Reason {
			data.Count = rejection.Count
		}
	}
	return data, nil
}

// sourceByAddress returns the approval of an address, its own also when it
// ended. ok is false when there never was one and no network covers it.
func sourceByAddress(ctx context.Context, q store.Queries, address string, now time.Time) (source store.Source, ok bool, err error) {
	approvals, err := q.Approvals(ctx, now)
	if err != nil {
		return store.Source{}, false, err
	}
	source, _ = approvals.Find(address)
	return source, source.Address != "", nil
}

// decisions returns what the user can decide about a message, and the
// preselected decision. What changes the filter is up to those who edit it.
func decisions(m store.Message, source store.Source, policy store.GroupPolicy, user core.User, now time.Time) (map[string]bool, string) {
	approved := source.Address != "" && source.ApprovedAtTime(now)
	switch {
	case m.Verdict == store.VerdictUnknown && !approved:
		return map[string]bool{decideApprove: true, decideIgnore: true}, decideApprove
	case m.Verdict != store.VerdictDiscarded || !approved || !stillDiscarded(m, source, policy):
		return nil, ""
	case !user.MayEditRules() || !fixable(m.Reason) || m.Reason == journal.ReasonTooLarge && m.Size > store.MaxMessageSize:
		return map[string]bool{decideSettle: true}, decideSettle
	case m.Reason == journal.ReasonTooLarge:
		return map[string]bool{decideSize: true, decideSettle: true}, decideSize
	case source.NetworkID != 0:
		return map[string]bool{decideTolerantGroup: true, decideSettle: true}, decideTolerantGroup
	case source.Mode != store.ModeInherit:
		return map[string]bool{decideTolerantHost: true, decideSettle: true}, decideTolerantHost
	default:
		return map[string]bool{decideTolerantHost: true, decideTolerantGroup: true, decideSettle: true}, decideTolerantHost
	}
}

// handleApprove carries out the decision on a message. Only the decisions
// offered for it are accepted.
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, id int64) {
	back := webui.BackTo(r, "/log/open")
	data, err := s.loadApprovePage(r, id, back)
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	decision := r.PostFormValue("decision")
	if !data.Decisions[decision] {
		s.Fail(w, r, back, errNoLongerOpen)
		return
	}
	flash := "filter_adjusted"
	switch decision {
	case decideApprove:
		flash = "approved"
		err = s.approveSource(r, data.Row.Address)
	case decideIgnore:
		flash = "ignored"
		err = s.ignoreSource(r, data.Row.Address)
	case decideTolerantHost:
		err = s.setSourceMode(r, data.Source, store.ModeTolerant)
	case decideTolerantGroup:
		policy := data.Policy
		policy.Mode = store.ModeTolerant
		err = s.setGroupPolicy(r, data.Source.GroupID, policy)
	case decideSize:
		policy := data.Policy
		if policy.MaxSize, err = webui.FormInt(r, "max_size"); err == nil {
			err = s.setGroupPolicy(r, data.Source.GroupID, policy)
		}
	case decideSettle:
		flash = "settled"
		err = s.settleError(r, data.Row.Message)
	}
	s.Answer(w, r, back, err, flash)
}

// approveSource approves address with the alias, group and lifetime of the
// form.
func (s *Server) approveSource(r *http.Request, address string) error {
	now := s.Now()
	alias, err := validate.OptionalName(r.PostFormValue("alias"))
	if err != nil {
		return err
	}
	expires, err := s.ParseExpiry(r, now)
	if err != nil {
		return err
	}
	var id int64
	err = s.change(r, "source.approve", func(ctx context.Context, q store.Queries) (string, error) {
		group, err := s.chosenGroup(ctx, q, r)
		if err != nil {
			return "", err
		}
		id, err = q.ApproveSource(ctx, store.Approval{Address: address, Alias: alias, GroupID: group.ID, ExpiresAt: expires,
			By: webui.CurrentUser(r).Username, At: now})
		return fmt.Sprintf("%s group=%q %s", address, group.Name, webui.DescribeExpiry(expires)), err
	})
	if err == nil {
		s.ptr.Enqueue(id, address)
	}
	return err
}

// ignoreSource keeps address blocked without asking again, also when a
// network that covers it is approved later.
func (s *Server) ignoreSource(r *http.Request, address string) error {
	note, err := validate.Text(r.PostFormValue("note"), maxNoteLength)
	if err != nil {
		return err
	}
	return s.change(r, "source.ignore", func(ctx context.Context, q store.Queries) (string, error) {
		return address, q.IgnoreSource(ctx, store.IgnoredSource{Address: address, Note: note, CreatedBy: webui.CurrentUser(r).Username, CreatedAt: s.Now()})
	})
}

// settleError closes the protocol error of m until it occurs again.
func (s *Server) settleError(r *http.Request, m store.Message) error {
	return s.record(r, "error.settle", func(ctx context.Context, q store.Queries) (string, error) {
		return fmt.Sprintf("%s reason=%s", m.Address, m.Reason), q.SettleError(ctx, m.Address, m.Reason, s.Now())
	})
}

type ignoredPage struct {
	Entries []ignoredRow
	Tabs    logTabCounts
	Days    int
}

type ignoredRow struct {
	store.IgnoredSource
	Messages int64
}

func (s *Server) handleIgnored(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := s.store.Q()
	now := s.Now()
	data := ignoredPage{Days: s.conf().Logs.RetentionDays}
	entries, err := q.ListIgnoredSources(ctx)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	counts, err := q.VerdictTotals(ctx, store.VerdictUnknown, now.AddDate(0, 0, -data.Days), now.Add(time.Hour))
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	for _, entry := range entries {
		data.Entries = append(data.Entries, ignoredRow{IgnoredSource: entry, Messages: counts[entry.Address]})
	}
	if data.Tabs, err = s.logTabs(ctx); err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "ignored", "log.tab_ignored", data)
}

func (s *Server) handleDeleteIgnored(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.change(r, "source.unignore", func(ctx context.Context, q store.Queries) (string, error) {
		return fmt.Sprintf("entry=%d", id), q.DeleteIgnoredSource(ctx, id)
	})
	s.Answer(w, r, "/ignored", err, "unignored")
}
