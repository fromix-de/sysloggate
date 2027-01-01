package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/fromix-de/libgate/sharedstate"
	core "github.com/fromix-de/libgate/store"
)

// ClearShared prepares the lists the nodes of a pair share for the state of
// the partner. Sources, groups, profiles, listeners and targets stay, so that
// they keep the ids stored messages refer to. The ports of the listeners are
// freed, so that two of them can exchange theirs.
func (q Queries) ClearShared(ctx context.Context) error {
	for _, statement := range []string{
		"DELETE FROM ignored_sources", sharedstate.ClearNetworks, "DELETE FROM group_listeners", "UPDATE listeners SET port = -id", sharedstate.ClearReactions,
	} {
		if _, err := q.q.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("clear shared state: %w", err)
		}
	}
	return nil
}

// PutSource stores a source with its approval, whatever state it had before.
func (q Queries) PutSource(ctx context.Context, s Source) error {
	client, err := q.ClientByAddress(ctx, s.Address)
	if errors.Is(err, ErrNotFound) {
		client.ID, err = q.CreateClient(ctx, s.Address, s.Alias, s.ApprovedAt)
	}
	if err != nil {
		return err
	}
	if err := errors.Join(q.SetClientAlias(ctx, client.ID, s.Alias), q.SetClientGroups(ctx, client.ID, []int64{s.GroupID})); err != nil {
		return err
	}
	_, err = q.q.ExecContext(ctx, `INSERT INTO sources (client_id, active, expires_at, approved_by, approved_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (client_id) DO UPDATE SET active = excluded.active, expires_at = excluded.expires_at,
		    approved_by = excluded.approved_by, approved_at = excluded.approved_at`,
		client.ID, s.Active, core.UnixTime(s.ExpiresAt), s.ApprovedBy, core.UnixTime(s.ApprovedAt))
	if err != nil {
		return fmt.Errorf("store source: %w", err)
	}
	return q.SetSourceMode(ctx, client.ID, s.Mode)
}
