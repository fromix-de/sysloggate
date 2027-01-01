package delivery

import (
	"context"
	"time"

	"github.com/fromix-de/sysloggate/internal/store"
)

// State of a message for one target; also i18n key (delivery.<state>).
type State string

const (
	Sent      State = "sent"      // written to the connection
	Sending   State = "sending"   // received a moment ago
	Waiting   State = "waiting"   // in the buffer
	Uncertain State = "uncertain" // messages of that time were lost
	Unknown   State = "unknown"   // syslog-ng does not report its counters
)

// States lists the states in display order.
var States = []State{Sent, Sending, Waiting, Uncertain, Unknown}

// Final reports whether the state no longer changes.
func (s State) Final() bool { return s == Sent || s == Uncertain }

// Problem reports whether the message may not arrive.
func (s State) Problem() bool { return s == Waiting || s == Uncertain }

const (
	// sendingTime is how long a new message counts as being sent; the
	// counters are read in between.
	sendingTime = 3 * Interval
	// sampleTimeout is the age after which the counters are outdated.
	sampleTimeout = 6 * Interval
)

// Overview answers questions about single messages.
type Overview struct {
	targets map[int64]store.TargetDelivery
	gaps    map[int64][]store.DeliveryGap
	now     time.Time
}

// Load reads the state of the targets.
func Load(ctx context.Context, q store.Queries, now time.Time) (Overview, error) {
	o := Overview{targets: map[int64]store.TargetDelivery{}, gaps: map[int64][]store.DeliveryGap{}, now: now}
	deliveries, err := q.ListTargetDeliveries(ctx)
	if err != nil {
		return o, err
	}
	for _, d := range deliveries {
		o.targets[d.TargetID] = d
	}
	gaps, err := q.ListDeliveryGaps(ctx)
	for _, gap := range gaps {
		o.gaps[gap.TargetID] = append(o.gaps[gap.TargetID], gap)
	}
	return o, err
}

// Group are the targets of a message with the same state.
type Group struct {
	State   State
	Targets []string
}

// Groups returns the targets of a message by state.
func (o Overview) Groups(m store.Message) []Group {
	names := map[State][]string{}
	for _, id := range m.Targets {
		state := o.state(m.Time, id)
		names[state] = append(names[state], o.targets[id].Name)
	}
	var groups []Group
	for _, state := range States {
		if len(names[state]) > 0 {
			groups = append(groups, Group{State: state, Targets: names[state]})
		}
	}
	return groups
}

func (o Overview) state(received time.Time, targetID int64) State {
	for _, gap := range o.gaps[targetID] {
		if received.After(gap.From) && !received.After(gap.To) {
			return Uncertain
		}
	}
	target := o.targets[targetID]
	switch {
	case !received.After(target.SentUntil):
		return Sent
	case o.now.Sub(received) < sendingTime:
		return Sending
	case o.now.Sub(target.Last.At) > sampleTimeout:
		return Unknown
	}
	return Waiting
}
