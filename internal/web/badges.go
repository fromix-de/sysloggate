package web

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
)

// navBadges counts what waits on the pages of the side menu: open decisions
// of the live log and approvals that end within a day.
func (s *Server) navBadges(ctx context.Context) (map[string]webui.NavBadge, error) {
	now := s.Now()
	open, err := s.loadOpen(ctx, "")
	if err != nil {
		return nil, err
	}
	sources, err := s.store.Q().ListSources(ctx)
	if err != nil {
		return nil, err
	}
	badges := map[string]webui.NavBadge{}
	if count := len(open.Unknown) + len(open.Discarded); count > 0 {
		badges["/log"] = webui.NavBadge{Count: count, Level: "act"}
	}
	if count := len(expiringSources(sources, now)); count > 0 {
		badges["/clients"] = webui.NavBadge{Count: count, Level: "soon"}
	}
	return badges, nil
}

// expiringSources are the approvals that end soon.
func expiringSources(sources []store.Source, now time.Time) []store.Source {
	var expiring []store.Source
	for _, source := range sources {
		if source.ApprovedAtTime(now) && !source.Permanent() && source.ExpiresAt.Before(now.Add(expiringWithin)) {
			expiring = append(expiring, source)
		}
	}
	return expiring
}
