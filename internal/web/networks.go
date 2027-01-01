package web

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/module/system"
	"github.com/fromix-de/libgate/webui"
)

// networks connects the approved networks with the policy. Like a source, a
// network is in exactly one group.
func (s *Server) networks() *webui.Networks {
	return &webui.Networks{
		OneGroup: true,
		LogPath:  "/log?client=",
		Change:   webui.CoreChange(s.applier.Change),
		Seen: func(ctx context.Context, since time.Time) (map[string]int64, error) {
			traffic, err := s.store.Q().TrafficBySource(ctx, since, s.Now().Add(time.Hour))
			seen := make(map[string]int64, len(traffic))
			for address, count := range traffic {
				seen[address] = count.Messages
			}
			return seen, err
		},
		Allowed: system.AllowedClients(s.Server),
	}
}
