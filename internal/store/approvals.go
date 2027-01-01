package store

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// Approvals answers which approval an address has: one of its own or that of
// a network. The decision about a single address goes before the network, even
// when it says that the address stays blocked: an approval that ended, an
// ignored address and an address excluded from a network are not accepted
// because a network covers them. Of several networks the narrowest counts.
type Approvals struct {
	Sources  []Source
	Networks []core.Network // in force
	now      time.Time
	groups   map[int64]string
	own      map[string]Source
	blocked  map[string]bool // ignored or excluded
}

// Approvals reads the approvals at now.
func (q Queries) Approvals(ctx context.Context, now time.Time) (Approvals, error) {
	a := Approvals{now: now, groups: map[int64]string{}, own: map[string]Source{}, blocked: map[string]bool{}}
	var err error
	if a.Sources, err = q.ListSources(ctx); err != nil {
		return a, err
	}
	for _, source := range a.Sources {
		a.own[source.Address] = source
	}
	if a.Networks, err = q.ActiveNetworks(ctx, now); err != nil {
		return a, err
	}
	for _, network := range a.Networks {
		if len(network.GroupIDs) != 1 {
			return a, fmt.Errorf("network %s belongs to %d groups instead of one", network.Prefix, len(network.GroupIDs))
		}
		for _, address := range network.Excluded {
			a.blocked[address.String()] = true
		}
	}
	ignored, err := q.ListIgnoredSources(ctx)
	if err != nil {
		return a, err
	}
	for _, entry := range ignored {
		a.blocked[entry.Address] = true
	}
	groups, err := q.ListGroups(ctx)
	for _, group := range groups {
		a.groups[group.ID] = group.Name
	}
	return a, err
}

// Find returns the approval in force for address: that of the source, or a
// source made from the network that covers it.
func (a Approvals) Find(address string) (Source, bool) {
	if source, ok := a.own[address]; ok {
		return source, source.ApprovedAtTime(a.now)
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || a.blocked[address] {
		return Source{}, false
	}
	network, ok := core.NarrowestNetwork(a.Networks, addr)
	if !ok {
		return Source{}, false
	}
	group := network.GroupIDs[0]
	return Source{Client: Client{Address: address}, GroupID: group, GroupName: a.groups[group], Active: true, ExpiresAt: network.ExpiresAt,
		ApprovedBy: network.CreatedBy, ApprovedAt: network.CreatedAt, NetworkID: network.ID, NetworkName: network.DisplayName()}, true
}

// decided are the addresses no network speaks for.
func (a Approvals) decided() []string {
	var addresses []string
	for address := range a.own {
		addresses = append(addresses, address)
	}
	for address := range a.blocked {
		if _, own := a.own[address]; !own {
			addresses = append(addresses, address)
		}
	}
	return addresses
}
