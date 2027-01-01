// Package shared exports the state of syslogGate that the two nodes of a pair
// have in common, and adopts the state of the partner.
package shared

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/fromix-de/libgate/sharedstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Content is the shared state. Entries refer to each other by name and
// address, because the database ids differ between the nodes. Times are Unix
// seconds, 0 means none. Messages, statistics and the buffers of the targets
// belong to one node.
type Content struct {
	// Settings is a settings file without the values of settings.WithLocal.
	Settings  string                 `json:"settings"`
	Users     []sharedstate.User     `json:"users"`
	Profiles  []Profile              `json:"profiles"`
	Listeners []Listener             `json:"listeners"`
	Targets   []Target               `json:"targets"`
	Groups    []Group                `json:"groups"`
	Sources   []Source               `json:"sources"`
	Networks  []sharedstate.Network  `json:"networks"`
	Ignored   []Ignored              `json:"ignored"`
	Reactions []sharedstate.Reaction `json:"reactions"`
}

// Profile is a parser profile of the administrators.
type Profile struct {
	Name      string `json:"name"`
	Mode      string `json:"mode"`
	MaxSize   int    `json:"max_size"`
	RateLimit int    `json:"rate_limit"`
	Hint      string `json:"hint,omitempty"`
}

// Listener receives messages.
type Listener struct {
	Name       string `json:"name"`
	Transport  string `json:"transport"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	Framing    string `json:"framing"`
	ClientCert bool   `json:"client_cert,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// Target gets the accepted messages.
type Target struct {
	Name       string `json:"name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Transport  string `json:"transport"`
	OwnCA      bool   `json:"own_ca,omitempty"`
	ClientCert bool   `json:"client_cert,omitempty"`
	BufferMB   int    `json:"buffer_mb"`
	Enabled    bool   `json:"enabled"`
	// MinSeverity and Groups restrict the messages, "" and none for all.
	MinSeverity string   `json:"min_severity,omitempty"`
	Groups      []string `json:"groups,omitempty"`
}

// Group is a group with its filter. CustomProfile and Profile name where the
// values came from: a profile of the state or one of the program.
type Group struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Mode          string   `json:"mode"`
	MaxSize       int      `json:"max_size"`
	RateLimit     int      `json:"rate_limit"`
	Profile       string   `json:"profile,omitempty"`
	CustomProfile string   `json:"custom_profile,omitempty"`
	Listeners     []string `json:"listeners,omitempty"` // none: all
}

// Source is a sender. An approval that ended stays with Active false.
type Source struct {
	Address   string `json:"address"`
	Alias     string `json:"alias,omitempty"`
	Group     string `json:"group"`
	Mode      string `json:"mode,omitempty"`
	Active    bool   `json:"active"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	sharedstate.Origin
}

// Ignored is an unknown address that is not reported.
type Ignored struct {
	Address string `json:"address"`
	Note    string `json:"note,omitempty"`
	sharedstate.Origin
}

// read collects the state visible to q together with values.
func read(ctx context.Context, q store.Queries, values settings.Values, now time.Time) (*Content, error) {
	c := new(Content)
	text, err := settings.Format.Encode(values.WithLocal(settings.Values{}))
	if err != nil {
		return c, err
	}
	c.Settings = string(text)
	if c.Users, err = sharedstate.ReadUsers(ctx, q.Queries); err != nil {
		return c, err
	}
	if err := c.readEndpoints(ctx, q); err != nil {
		return c, err
	}
	if err := c.readSources(ctx, q); err != nil {
		return c, err
	}
	if c.Networks, err = sharedstate.ReadNetworks(ctx, q.Queries); err != nil {
		return c, err
	}
	if c.Reactions, err = sharedstate.ReadReactions(ctx, q.Queries, now); err != nil {
		return c, err
	}
	return c, c.Settle(now)
}

func (c *Content) readEndpoints(ctx context.Context, q store.Queries) error {
	listeners, err := q.ListListeners(ctx)
	if err != nil {
		return err
	}
	listenerNames := map[int64]string{}
	for _, l := range listeners {
		listenerNames[l.ID] = l.Name
		c.Listeners = append(c.Listeners, Listener{Name: l.Name, Transport: l.Transport, Address: l.Address, Port: l.Port,
			Framing: l.Framing, ClientCert: l.ClientCert, Enabled: l.Enabled})
	}
	custom, err := q.ListCustomProfiles(ctx)
	if err != nil {
		return err
	}
	profileNames := map[string]string{}
	for _, p := range custom {
		profileNames[p.Policy().Profile] = p.Name
		c.Profiles = append(c.Profiles, Profile{Name: p.Name, Mode: string(p.Mode), MaxSize: p.MaxSize, RateLimit: p.RateLimit, Hint: p.Hint})
	}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return err
	}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return err
	}
	allowed, err := q.GroupListeners(ctx)
	if err != nil {
		return err
	}
	groupNames := map[int64]string{}
	for _, g := range groups {
		groupNames[g.ID] = g.Name
		policy := policies[g.ID]
		entry := Group{Name: g.Name, Description: g.Description, Mode: string(policy.Mode), MaxSize: policy.MaxSize,
			RateLimit: policy.RateLimit, CustomProfile: profileNames[policy.Profile]}
		if entry.CustomProfile == "" {
			entry.Profile = policy.Profile
		}
		for _, id := range allowed[g.ID] {
			entry.Listeners = append(entry.Listeners, listenerNames[id])
		}
		slices.Sort(entry.Listeners)
		c.Groups = append(c.Groups, entry)
	}
	targets, err := q.ListTargets(ctx)
	if err != nil {
		return err
	}
	for _, t := range targets {
		entry := Target{Name: t.Name, Host: t.Host, Port: t.Port, Transport: t.Transport,
			OwnCA: t.OwnCA, ClientCert: t.ClientCert, BufferMB: t.BufferMB, Enabled: t.Enabled, MinSeverity: t.MinSeverity}
		for _, id := range t.Groups {
			entry.Groups = append(entry.Groups, groupNames[id])
		}
		slices.Sort(entry.Groups)
		c.Targets = append(c.Targets, entry)
	}
	return nil
}

func (c *Content) readSources(ctx context.Context, q store.Queries) error {
	sources, err := q.ListSources(ctx)
	if err != nil {
		return err
	}
	for _, s := range sources {
		entry := Source{Address: s.Address, Alias: s.Alias, Group: s.GroupName, Mode: string(s.Mode), Active: s.Active,
			ExpiresAt: core.UnixTime(s.ExpiresAt), Origin: sharedstate.NewOrigin(s.ApprovedBy, s.ApprovedAt)}
		c.Sources = append(c.Sources, entry)
	}
	ignored, err := q.ListIgnoredSources(ctx)
	for _, i := range ignored {
		c.Ignored = append(c.Ignored, Ignored{Address: i.Address, Note: i.Note, Origin: sharedstate.NewOrigin(i.CreatedBy, i.CreatedAt)})
	}
	return err
}

// Settle ends the approvals whose time is over at now, removes expired
// reactions and brings the entries into a fixed order.
func (c *Content) Settle(now time.Time) error {
	for i := range c.Sources {
		c.Sources[i].Active = c.Sources[i].Active && !sharedstate.Expired(c.Sources[i].ExpiresAt, now)
	}
	sharedstate.SettleNetworks(c.Networks, now)
	c.Reactions = sharedstate.SettleReactions(c.Reactions, now)
	return errors.Join(sharedstate.Order(c.Users), sharedstate.Order(c.Profiles), sharedstate.Order(c.Listeners), sharedstate.Order(c.Targets),
		sharedstate.Order(c.Groups), sharedstate.Order(c.Sources), sharedstate.Order(c.Networks), sharedstate.Order(c.Ignored), sharedstate.Order(c.Reactions))
}
