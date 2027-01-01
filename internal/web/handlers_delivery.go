package web

import (
	"net/http"
	"strings"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/store"
)

// maxDeliveryIDs limits the messages of one request for their state.
const maxDeliveryIDs = 200

// maxTargetNames is how many targets of one state are named; more are
// counted.
const maxTargetNames = 2

// deliveryView is the transmission state of a message as shown in the log.
type deliveryView struct {
	MessageID int64
	// Recorded is false for rejected messages and those that are not stored:
	// their state could not be updated.
	Recorded bool
	Groups   []deliveryGroup
}

type deliveryGroup struct{ delivery.Group }

// Names returns all targets of the group.
func (g deliveryGroup) Names() string { return strings.Join(g.Targets, ", ") }

// Many reports whether the targets are counted instead of named.
func (g deliveryGroup) Many() bool { return len(g.Targets) > maxTargetNames }

func newDeliveryView(overview delivery.Overview, m store.Message) deliveryView {
	view := deliveryView{MessageID: m.ID, Recorded: m.Targets != nil && m.ID != 0}
	for _, group := range overview.Groups(m) {
		view.Groups = append(view.Groups, deliveryGroup{group})
	}
	return view
}

// Open reports whether the state can still change.
func (v deliveryView) Open() bool {
	for _, group := range v.Groups {
		if !group.State.Final() {
			return true
		}
	}
	return false
}

// handleDelivery returns the current state of messages for the rows that are
// already on the page.
func (s *Server) handleDelivery(w http.ResponseWriter, r *http.Request) {
	ctx, q := r.Context(), s.store.Q()
	ids, err := store.ParseIDs(r.URL.Query().Get("ids"))
	if err != nil || len(ids) > maxDeliveryIDs {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	messages, err := q.MessagesByID(ctx, ids)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	overview, err := delivery.Load(ctx, q, s.Now())
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	page := s.Renderer.Page(r, "nav.log", nil)
	var body strings.Builder
	for _, message := range messages {
		html, err := s.Renderer.Fragment("log", "delivery", webui.ValueContext{Page: page, Value: newDeliveryView(overview, message)})
		if err != nil {
			s.ServerError(w, r, err)
			return
		}
		body.WriteString(html)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(body.String()))
}
