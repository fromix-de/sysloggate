package web

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/redact"
)

// revealTime is how long a user sees sensitive data after asking
// for it.
const revealTime = 15 * time.Minute

// reveals holds the users who see sensitive data, with the end of that time.
type reveals struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (v *reveals) set(user string, until time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.until[user] = until
}

func (v *reveals) active(user string, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return now.Before(v.until[user])
}

// revealState is the switch for sensitive data on a page.
type revealState struct {
	Active bool
	// ReturnTo is the page with the switch.
	ReturnTo string
}

func (s *Server) revealState(r *http.Request) revealState {
	return revealState{Active: s.revealed(r), ReturnTo: r.URL.RequestURI()}
}

// revealed reports whether the user of the request sees sensitive data.
func (s *Server) revealed(r *http.Request) bool {
	user := webui.CurrentUser(r)
	return user.MayEditRules() && s.reveals.active(user.Username, s.Now())
}

// displayText returns the text of a message as the user may see it.
func (s *Server) displayText(r *http.Request, text string) string {
	if s.revealed(r) {
		return text
	}
	return redact.Text(text)
}

// handleReveal shows or blackens sensitive data for the user. Showing it is
// recorded in the audit log.
func (s *Server) handleReveal(w http.ResponseWriter, r *http.Request) {
	back := webui.SafeReturn(r.PostFormValue("return_to"), "/log")
	user := webui.CurrentUser(r).Username
	if !webui.FormBool(r, "show") {
		s.reveals.set(user, time.Time{})
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	if err := s.Audit(r.Context(), s.store.Q(), r, "log.reveal", strings.SplitN(back, "?", 2)[0]); err != nil {
		s.Fail(w, r, back, err)
		return
	}
	s.reveals.set(user, s.Now().Add(revealTime))
	http.Redirect(w, r, back, http.StatusSeeOther)
}
