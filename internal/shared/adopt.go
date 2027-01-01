package shared

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/fromix-de/libgate/sharedstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/anomaly"
	"github.com/fromix-de/sysloggate/internal/profiles"
	"github.com/fromix-de/sysloggate/internal/store"
)

// errOwnAddress is reported for a listener with an address of one node.
var errOwnAddress = errors.New("in a pair a listener needs the address 0.0.0.0 or ::, the packet filter limits it to the shared address")

func (l Listener) entry(id int64) store.Listener {
	return store.Listener{ID: id, Name: l.Name, Transport: l.Transport, Address: l.Address, Port: l.Port, Framing: l.Framing,
		ClientCert: l.ClientCert, Enabled: l.Enabled}
}

func (t Target) entry(id int64) store.Target {
	return store.Target{ID: id, Name: t.Name, Host: t.Host, Port: t.Port, Transport: t.Transport, OwnCA: t.OwnCA,
		ClientCert: t.ClientCert, BufferMB: t.BufferMB, Enabled: t.Enabled, MinSeverity: t.MinSeverity}
}

func (p Profile) entry(id int64) store.CustomProfile {
	return store.CustomProfile{ID: id, Name: p.Name, Mode: store.Mode(p.Mode), MaxSize: p.MaxSize, RateLimit: p.RateLimit, Hint: p.Hint}
}

// Check validates every value like the web interface does.
func (c *Content) Check() error {
	var checks sharedstate.Checker
	checks.Users(c.Users)
	for _, p := range c.Profiles {
		checks.Name("profile", p.Name)
		checks.Text("profile hint", p.Hint)
		checks.Report(fmt.Sprintf("profile %q", p.Name), p.entry(0).Policy().Validate())
	}
	for _, l := range c.Listeners {
		checks.Name("listener", l.Name)
		err := l.entry(0).Validate()
		if err == nil && l.Enabled && !netip.MustParseAddr(l.Address).IsUnspecified() {
			err = errOwnAddress
		}
		checks.Report(fmt.Sprintf("listener %q", l.Name), err)
	}
	for _, t := range c.Targets {
		checks.Name("target", t.Name)
		checks.Report(fmt.Sprintf("target %q", t.Name), t.entry(0).Validate())
	}
	for _, g := range c.Groups {
		checks.Name("group", g.Name)
		checks.Text("group description", g.Description)
		if _, known := profiles.BuiltIn.Find(g.Profile); g.Profile != "" && !known {
			checks.Report(fmt.Sprintf("group %q", g.Name), fmt.Errorf("unknown profile %q", g.Profile))
		}
		checks.Report(fmt.Sprintf("group %q", g.Name),
			store.GroupPolicy{Mode: store.Mode(g.Mode), MaxSize: g.MaxSize, RateLimit: g.RateLimit}.Validate())
	}
	for _, s := range c.Sources {
		checks.Host(s.Address, s.Alias)
		checks.Text("source", s.CreatedBy)
	}
	for _, i := range c.Ignored {
		checks.Address("ignored source", i.Address)
		checks.Text("ignored source", i.Note)
		checks.Text("ignored source", i.CreatedBy)
	}
	checks.Networks(c.Networks, true)
	checks.Reactions(c.Reactions, anomaly.Known)
	return checks.Err()
}

// SettingsFile is the settings file of the state.
func (c *Content) SettingsFile() string { return c.Settings }

// Write stores the state in place of the present one.
func (c *Content) Write(ctx context.Context, q store.Queries, now time.Time) error {
	if err := q.ClearShared(ctx); err != nil {
		return err
	}
	if err := sharedstate.WriteUsers(ctx, q.Queries, c.Users, now); err != nil {
		return err
	}
	listeners, err := c.writeListeners(ctx, q)
	if err != nil {
		return err
	}
	custom, err := c.writeProfiles(ctx, q)
	if err != nil {
		return err
	}
	groups, obsolete, err := c.writeGroups(ctx, q, listeners, custom, now)
	if err != nil {
		return err
	}
	if err := c.writeTargets(ctx, q, groups, now); err != nil {
		return err
	}
	for _, id := range obsolete {
		if err := q.DeleteEmptyGroup(ctx, id); err != nil {
			return err
		}
	}
	for _, i := range c.Ignored {
		if err := q.IgnoreSource(ctx, store.IgnoredSource{Address: i.Address, Note: i.Note, CreatedBy: i.CreatedBy, CreatedAt: i.Time()}); err != nil {
			return err
		}
	}
	return sharedstate.WriteReactions(ctx, q.Queries, c.Reactions)
}

// replace makes the present entries, id by name, equal to wanted: entries
// keep their id, those that are not wanted are removed first.
func replace[E any](present map[string]int64, wanted []E, name func(E) string,
	remove func(id int64) error, create func(E) (int64, error), update func(id int64, entry E) error) (map[string]int64, error) {
	ids := map[string]int64{}
	for key, id := range present {
		if !slices.ContainsFunc(wanted, func(e E) bool { return name(e) == key }) {
			if err := remove(id); err != nil {
				return nil, err
			}
		}
	}
	for _, entry := range wanted {
		key := name(entry)
		id, exists := present[key]
		var err error
		if exists {
			err = update(id, entry)
		} else {
			id, err = create(entry)
		}
		if err != nil {
			return nil, fmt.Errorf("shared state: %q: %w", key, err)
		}
		ids[key] = id
	}
	return ids, nil
}

func (c *Content) writeTargets(ctx context.Context, q store.Queries, groups map[string]int64, now time.Time) error {
	list, err := q.ListTargets(ctx)
	if err != nil {
		return err
	}
	present := map[string]int64{}
	for _, t := range list {
		present[t.Name] = t.ID
	}
	entry := func(id int64, t Target) (store.Target, error) {
		target := t.entry(id)
		for _, name := range t.Groups {
			if groups[name] == 0 {
				return target, fmt.Errorf("unknown group %q", name)
			}
			target.Groups = append(target.Groups, groups[name])
		}
		return target, nil
	}
	_, err = replace(present, c.Targets, func(t Target) string { return t.Name },
		func(id int64) error { return q.DeleteTarget(ctx, id, now) },
		func(t Target) (int64, error) {
			target, err := entry(0, t)
			if err != nil {
				return 0, err
			}
			return q.CreateTarget(ctx, target)
		},
		func(id int64, t Target) error {
			target, err := entry(id, t)
			if err != nil {
				return err
			}
			return q.UpdateTarget(ctx, target, now)
		})
	return err
}

func (c *Content) writeListeners(ctx context.Context, q store.Queries) (map[string]int64, error) {
	list, err := q.ListListeners(ctx)
	if err != nil {
		return nil, err
	}
	present := map[string]int64{}
	for _, l := range list {
		present[l.Name] = l.ID
	}
	return replace(present, c.Listeners, func(l Listener) string { return l.Name },
		func(id int64) error { return q.DeleteListener(ctx, id) },
		func(l Listener) (int64, error) { return q.CreateListener(ctx, l.entry(0)) },
		func(id int64, l Listener) error { return q.UpdateListener(ctx, l.entry(id)) })
}

// writeProfiles returns the keys of the profiles by name.
func (c *Content) writeProfiles(ctx context.Context, q store.Queries) (map[string]string, error) {
	list, err := q.ListCustomProfiles(ctx)
	if err != nil {
		return nil, err
	}
	present := map[string]int64{}
	for _, p := range list {
		present[p.Name] = p.ID
	}
	ids, err := replace(present, c.Profiles, func(p Profile) string { return p.Name },
		func(id int64) error { _, err := q.DeleteCustomProfile(ctx, id); return err },
		func(p Profile) (int64, error) { return q.CreateCustomProfile(ctx, p.entry(0)) },
		func(id int64, p Profile) error { return q.UpdateCustomProfile(ctx, p.entry(id)) })
	keys := map[string]string{}
	for name, id := range ids {
		keys[name] = store.CustomProfile{ID: id}.Policy().Profile
	}
	return keys, err
}

// writeGroups stores the groups and their sources and returns the ids of the
// groups by name. The obsolete ones are left: sources and targets move first.
func (c *Content) writeGroups(ctx context.Context, q store.Queries, listeners map[string]int64, custom map[string]string, now time.Time) (ids map[string]int64, obsolete []int64, err error) {
	list, err := q.ListGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	present := map[string]int64{}
	for _, g := range list {
		present[g.Name] = g.ID
	}
	put := func(id int64, g Group) error { return writeGroup(ctx, q, id, g, listeners, custom) }
	ids, err = replace(present, c.Groups, func(g Group) string { return g.Name },
		func(id int64) error { obsolete = append(obsolete, id); return nil },
		func(g Group) (int64, error) {
			id, err := q.CreateGroup(ctx, g.Name, g.Description, now)
			if err != nil {
				return 0, err
			}
			return id, put(id, g)
		}, put)
	if err != nil {
		return nil, nil, err
	}
	if err := c.writeSources(ctx, q, ids); err != nil {
		return nil, nil, err
	}
	return ids, obsolete, sharedstate.WriteNetworks(ctx, q.Queries, c.Networks, ids)
}

func writeGroup(ctx context.Context, q store.Queries, id int64, g Group, listeners map[string]int64, custom map[string]string) error {
	policy := store.GroupPolicy{Mode: store.Mode(g.Mode), MaxSize: g.MaxSize, RateLimit: g.RateLimit, Profile: g.Profile}
	if g.CustomProfile != "" {
		if policy.Profile = custom[g.CustomProfile]; policy.Profile == "" {
			return fmt.Errorf("unknown profile %q", g.CustomProfile)
		}
	}
	var allowed []int64
	for _, name := range g.Listeners {
		if listeners[name] == 0 {
			return fmt.Errorf("unknown listener %q", name)
		}
		allowed = append(allowed, listeners[name])
	}
	return errors.Join(q.UpdateGroup(ctx, id, g.Name, g.Description), q.SetGroupPolicy(ctx, id, policy), q.SetGroupListeners(ctx, id, allowed))
}

func (c *Content) writeSources(ctx context.Context, q store.Queries, groups map[string]int64) error {
	present, err := q.ListSources(ctx)
	if err != nil {
		return err
	}
	for _, s := range present {
		if !slices.ContainsFunc(c.Sources, func(wanted Source) bool { return wanted.Address == s.Address }) {
			if err := q.DeleteClient(ctx, s.ID); err != nil {
				return err
			}
		}
	}
	for _, s := range c.Sources {
		if groups[s.Group] == 0 {
			return fmt.Errorf("shared state: unknown group %q", s.Group)
		}
		if err := q.PutSource(ctx, store.Source{Client: core.Client{Address: s.Address, Alias: s.Alias}, GroupID: groups[s.Group],
			Mode: store.Mode(s.Mode), Active: s.Active, ExpiresAt: core.FromUnix(s.ExpiresAt), ApprovedBy: s.CreatedBy, ApprovedAt: s.Time()}); err != nil {
			return err
		}
	}
	return nil
}
