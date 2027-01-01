package delivery

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fromix-de/sysloggate/internal/store"
)

const (
	// tolerated is how long a target may be slow or restart.
	tolerated = 5 * time.Minute
	// lossShown is how long a loss is shown.
	lossShown = 24 * time.Hour
	// remindAfter is how often a lasting problem is stored again, so that
	// every daily summary names it.
	remindAfter = 6 * time.Hour
)

// Problem is a target that does not get its messages: Waiting, Uncertain
// (messages can be lost) or Unknown.
type Problem struct {
	Name  string
	State State
	Since time.Time
}

// EventDetail returns the detail of store.EventTarget, ParseDetail reads it.
func EventDetail(p Problem) string { return string(p.State) + " " + p.Name }

// ParseDetail returns the state and the name of a target from an event.
func ParseDetail(detail string) (State, string) {
	state, name, _ := strings.Cut(detail, " ")
	return State(state), name
}

type problemKey struct {
	target int64
	state  State
}

// health knows the present problems. The tracker writes it, the pages read it.
type health struct {
	mu       sync.Mutex
	current  map[problemKey]Problem
	reported map[problemKey]time.Time
}

// settle is called when every message has been sent: only losses remain.
func (h *health) settle() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clear()
}

// clear removes what does not last.
func (h *health) clear() {
	for key := range h.current {
		if key.state != Uncertain {
			delete(h.current, key)
		}
	}
}

// update takes over a sample: names are the targets in it, waiting the time
// of the oldest message not sent, lost the targets with a new gap. It returns
// the problems to report.
func (h *health) update(names map[int64]string, waiting map[int64]time.Time, lost map[int64]bool, now time.Time) []Problem {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clear()
	for id, since := range waiting {
		h.set(problemKey{id, Waiting}, Problem{Name: names[id], State: Waiting, Since: since})
	}
	for id := range lost {
		key := problemKey{id, Uncertain}
		h.set(key, Problem{Name: names[id], State: Uncertain, Since: now})
		// Every loss is an event of its own.
		delete(h.reported, key)
	}
	return h.due(now)
}

// unknown is called when syslog-ng does not report its counters.
func (h *health) unknown(targets []store.Target, now time.Time) []Problem {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, target := range targets {
		key := problemKey{target.ID, Unknown}
		if _, known := h.current[key]; target.Enabled && !known {
			h.set(key, Problem{Name: target.Name, State: Unknown, Since: now})
		}
	}
	return h.due(now)
}

func (h *health) set(key problemKey, p Problem) {
	if h.current == nil {
		h.current, h.reported = map[problemKey]Problem{}, map[problemKey]time.Time{}
	}
	h.current[key] = p
}

// visible reports whether p matters at now.
func (p Problem) visible(now time.Time) bool {
	if p.State == Uncertain {
		return now.Sub(p.Since) < lossShown
	}
	return now.Sub(p.Since) >= tolerated
}

// due returns the visible problems that were not reported lately.
func (h *health) due(now time.Time) []Problem {
	var out []Problem
	for key, at := range h.reported {
		if _, present := h.current[key]; !present || now.Sub(at) >= remindAfter && key.state != Uncertain {
			delete(h.reported, key)
		}
	}
	for key, p := range h.current {
		if _, done := h.reported[key]; !done && p.visible(now) {
			h.reported[key] = now
			out = append(out, p)
		}
	}
	return sorted(out)
}

func (h *health) problems(now time.Time) []Problem {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []Problem
	for _, p := range h.current {
		if p.visible(now) {
			out = append(out, p)
		}
	}
	return sorted(out)
}

func sorted(list []Problem) []Problem {
	slices.SortFunc(list, func(a, b Problem) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.State, b.State)) })
	return list
}
