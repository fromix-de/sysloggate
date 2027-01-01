package store

import (
	"context"

	core "github.com/fromix-de/libgate/store"
)

// SetupFacts are the states of the store that the commissioning checks.
type SetupFacts struct {
	// Targets and Listeners count the enabled ones.
	Targets   int
	Listeners int
	// Sources counts the approved senders, also those whose approval ended.
	Sources int
	// Traffic is set once any message has arrived, accepted or not.
	Traffic bool
}

// SetupFacts reads the states of the store that the commissioning checks.
func (q Queries) SetupFacts(ctx context.Context) (SetupFacts, error) {
	var f SetupFacts
	err := q.q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM targets WHERE enabled = 1),
		(SELECT COUNT(*) FROM listeners WHERE enabled = 1),
		(SELECT COUNT(*) FROM sources) + (SELECT COUNT(*) FROM networks),
		EXISTS (SELECT 1 FROM messages) OR EXISTS (SELECT 1 FROM stats_messages)
			OR EXISTS (SELECT 1 FROM clients WHERE last_seen_at > 0)`).Scan(&f.Targets, &f.Listeners, &f.Sources, &f.Traffic)
	return f, core.Wrap("read setup facts", err)
}
