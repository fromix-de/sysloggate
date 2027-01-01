package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/fromix-de/libgate/netset"
	core "github.com/fromix-de/libgate/store"
)

// Mode is the message format accepted from a source.
type Mode string

const (
	// ModeInherit uses the mode of the group; only valid for a source.
	ModeInherit Mode = ""
	// ModeRFC5424 accepts only complete RFC 5424 messages.
	ModeRFC5424 Mode = "rfc5424"
	// ModeRFC3164 accepts only messages with priority, timestamp and host
	// name as described in RFC 3164.
	ModeRFC3164 Mode = "rfc3164"
	// ModeTolerant accepts every message with a valid priority and completes
	// missing header fields.
	ModeTolerant Mode = "tolerant"
)

// Modes lists the modes of a group in display order.
var Modes = []Mode{ModeRFC5424, ModeRFC3164, ModeTolerant}

// Limits of a group policy.
const (
	MinMessageSize = 480   // the minimum every RFC 5424 receiver must accept
	MaxMessageSize = 65535 // the listeners read one byte more than this
	MinRateLimit   = 1
	MaxRateLimit   = 100_000
)

var (
	// ErrInvalidPolicy: a mode or limit is out of range.
	ErrInvalidPolicy = errors.New("invalid group policy")
	// ErrGroupInUse: a group with sources or networks cannot be deleted,
	// because each of them needs a group.
	ErrGroupInUse = errors.New("the group still has sources or networks")
	// ErrGroupOfTarget: a target only gets the messages of this group.
	// Deleting it would send those of all groups there.
	ErrGroupOfTarget = errors.New("a target is restricted to this group")
)

// GroupPolicy is the filter of a group.
type GroupPolicy struct {
	Mode      Mode
	MaxSize   int
	RateLimit int // accepted messages per second and source
	// Profile is the key of the parser profile the values came from.
	Profile string
}

// Validate checks the values.
func (p GroupPolicy) Validate() error {
	if !slices.Contains(Modes, p.Mode) || p.MaxSize < MinMessageSize || p.MaxSize > MaxMessageSize ||
		p.RateLimit < MinRateLimit || p.RateLimit > MaxRateLimit {
		return ErrInvalidPolicy
	}
	return nil
}

// SetGroupPolicy stores the filter of a group.
func (q Queries) SetGroupPolicy(ctx context.Context, groupID int64, policy GroupPolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx,
		`INSERT INTO group_policies (group_id, mode, max_size, rate_limit, profile) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (group_id) DO UPDATE SET mode = excluded.mode, max_size = excluded.max_size,
		     rate_limit = excluded.rate_limit, profile = excluded.profile`,
		groupID, policy.Mode, policy.MaxSize, policy.RateLimit, policy.Profile)
	return core.Wrap("set group policy", err)
}

// GroupPolicies returns the filters of all groups by group id.
func (q Queries) GroupPolicies(ctx context.Context) (map[int64]GroupPolicy, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT group_id, mode, max_size, rate_limit, profile FROM group_policies")
	if err != nil {
		return nil, fmt.Errorf("list group policies: %w", err)
	}
	defer rows.Close()
	policies := map[int64]GroupPolicy{}
	for rows.Next() {
		var id int64
		var policy GroupPolicy
		if err := rows.Scan(&id, &policy.Mode, &policy.MaxSize, &policy.RateLimit, &policy.Profile); err != nil {
			return nil, fmt.Errorf("scan group policy: %w", err)
		}
		policies[id] = policy
	}
	return policies, rows.Err()
}

// GroupListeners returns the listeners each group is restricted to. Groups
// without an entry may use every listener.
func (q Queries) GroupListeners(ctx context.Context) (map[int64][]int64, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT group_id, listener_id FROM group_listeners ORDER BY group_id, listener_id")
	if err != nil {
		return nil, fmt.Errorf("list group listeners: %w", err)
	}
	defer rows.Close()
	result := map[int64][]int64{}
	for rows.Next() {
		var groupID, listenerID int64
		if err := rows.Scan(&groupID, &listenerID); err != nil {
			return nil, fmt.Errorf("scan group listener: %w", err)
		}
		result[groupID] = append(result[groupID], listenerID)
	}
	return result, rows.Err()
}

// SetGroupListeners restricts a group to listeners; none allows all.
func (q Queries) SetGroupListeners(ctx context.Context, groupID int64, listenerIDs []int64) error {
	if _, err := q.q.ExecContext(ctx, "DELETE FROM group_listeners WHERE group_id = ?", groupID); err != nil {
		return fmt.Errorf("clear group listeners: %w", err)
	}
	for _, id := range listenerIDs {
		if _, err := q.q.ExecContext(ctx, "INSERT INTO group_listeners (group_id, listener_id) VALUES (?, ?)", groupID, id); err != nil {
			return fmt.Errorf("set group listener: %w", err)
		}
	}
	return nil
}

// DeleteEmptyGroup removes a group without sources and networks.
func (q Queries) DeleteEmptyGroup(ctx context.Context, id int64) error {
	group, err := q.GroupByID(ctx, id)
	if err != nil {
		return err
	}
	networks, err := q.ListNetworks(ctx)
	if err != nil {
		return err
	}
	if group.MemberCount > 0 || slices.ContainsFunc(networks, func(n core.Network) bool { return slices.Contains(n.GroupIDs, id) }) {
		return ErrGroupInUse
	}
	targets, err := q.ListTargets(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(targets, func(t Target) bool { return slices.Equal(t.Groups, []int64{id}) }) {
		return ErrGroupOfTarget
	}
	return q.DeleteGroup(ctx, id)
}

// UnitNetwork is an approved network without the narrower approved networks
// inside it, which belong to a unit of their own.
type UnitNetwork struct {
	Prefix   netip.Prefix
	Narrower []netip.Prefix
}

// Unit is a set of sources with the same filter: a group, or a single source
// with its own mode.
type Unit struct {
	// Key names the unit in the configuration and the journal: "g<id>" or
	// "h<id>".
	Key       string
	GroupID   int64
	Mode      Mode
	MaxSize   int
	RateLimit int
	// AllListeners is false when only Listeners may be used.
	AllListeners bool
	Listeners    []int64
	Addresses    []string
	Networks     []UnitNetwork
}

// MayUse reports whether the sources of the unit may send to a listener.
func (u Unit) MayUse(listenerID int64) bool {
	return u.AllListeners || slices.Contains(u.Listeners, listenerID)
}

// Policy is the state the syslog-ng configuration is made from.
type Policy struct {
	Listeners []Listener
	Targets   []Target
	Units     []Unit
	// Decided are the addresses the networks of the units do not speak for:
	// each has a decision of its own. Empty without networks.
	Decided []string
}

// LoadPolicy collects the enabled listeners and targets and the units of the
// approved sources.
func (q Queries) LoadPolicy(ctx context.Context, now time.Time) (Policy, error) {
	var policy Policy
	listeners, err := q.ListListeners(ctx)
	if err != nil {
		return policy, err
	}
	for _, listener := range listeners {
		if listener.Enabled {
			policy.Listeners = append(policy.Listeners, listener)
		}
	}
	targets, err := q.ListTargets(ctx)
	if err != nil {
		return policy, err
	}
	for _, target := range targets {
		if target.Enabled {
			policy.Targets = append(policy.Targets, target)
		}
	}
	approvals, err := q.Approvals(ctx, now)
	if err != nil {
		return policy, err
	}
	if len(approvals.Networks) > 0 {
		policy.Decided = approvals.decided()
		slices.Sort(policy.Decided)
	}
	policy.Units, err = q.loadUnits(ctx, approvals, now)
	return policy, err
}

func (q Queries) loadUnits(ctx context.Context, approvals Approvals, now time.Time) ([]Unit, error) {
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return nil, err
	}
	listeners, err := q.GroupListeners(ctx)
	if err != nil {
		return nil, err
	}
	units := map[string]*Unit{}
	// unit returns the unit of a group, or that of a source with its own mode.
	unit := func(groupID int64, source Source) (*Unit, error) {
		policy, ok := policies[groupID]
		if !ok {
			return nil, fmt.Errorf("group %d has no policy", groupID)
		}
		key := fmt.Sprintf("g%d", groupID)
		if source.Mode != ModeInherit {
			key, policy.Mode = fmt.Sprintf("h%d", source.ID), source.Mode
		}
		if units[key] == nil {
			restricted, limited := listeners[groupID]
			units[key] = &Unit{Key: key, GroupID: groupID, Mode: policy.Mode, MaxSize: policy.MaxSize, RateLimit: policy.RateLimit,
				AllListeners: !limited, Listeners: restricted}
		}
		return units[key], nil
	}
	for _, source := range approvals.Sources {
		if !source.ApprovedAtTime(now) {
			continue
		}
		u, err := unit(source.GroupID, source)
		if err != nil {
			return nil, err
		}
		u.Addresses = append(u.Addresses, source.Address)
	}
	for _, network := range approvals.Networks {
		u, err := unit(network.GroupIDs[0], Source{})
		if err != nil {
			return nil, err
		}
		entry := UnitNetwork{Prefix: network.Prefix}
		for _, other := range approvals.Networks {
			if other.Prefix.Bits() > network.Prefix.Bits() && network.Prefix.Contains(other.Prefix.Addr()) {
				entry.Narrower = append(entry.Narrower, other.Prefix)
			}
		}
		entry.Narrower = netset.Reduce(entry.Narrower)
		u.Networks = append(u.Networks, entry)
	}
	result := make([]Unit, 0, len(units))
	for _, unit := range units {
		result = append(result, *unit)
	}
	// Groups before sources, "g2" before "g10": the generated file does not
	// depend on the order of the sources.
	slices.SortFunc(result, func(a, b Unit) int {
		return cmp.Or(cmp.Compare(a.Key[:1], b.Key[:1]), cmp.Compare(len(a.Key), len(b.Key)), cmp.Compare(a.Key, b.Key))
	})
	return result, nil
}

// UsesTLS reports whether a listener or target uses certificates.
func (p Policy) UsesTLS() bool {
	return slices.ContainsFunc(p.Listeners, func(l Listener) bool { return l.Transport == TransportTLS }) ||
		slices.ContainsFunc(p.Targets, func(t Target) bool { return t.Transport == TransportTLS })
}
