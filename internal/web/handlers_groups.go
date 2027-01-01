package web

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/profiles"
	"github.com/fromix-de/sysloggate/internal/store"
)

// limits are the bounds of the policy form.
type limits struct{ MinSize, MaxSize, MinRate, MaxRate int }

var policyLimits = limits{MinSize: store.MinMessageSize, MaxSize: store.MaxMessageSize, MinRate: store.MinRateLimit, MaxRate: store.MaxRateLimit}

// groupRow is one line of the group table.
type groupRow struct {
	store.Group
	Policy    store.GroupPolicy
	Profile   string // name of the profile the values came from
	Listeners []store.Listener
}

type groupsPage struct {
	Rows     []groupRow
	Profiles profiles.List
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := s.store.Q()
	var data groupsPage
	var err error
	if data.Profiles, err = profiles.All(ctx, q); err != nil {
		s.ServerError(w, r, err)
		return
	}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	for _, group := range groups {
		profile, _ := data.Profiles.Find(policies[group.ID].Profile)
		row := groupRow{Group: group, Policy: policies[group.ID], Profile: profile.Name}
		if row.Listeners, err = allowedListeners(ctx, q, group.ID); err != nil {
			s.ServerError(w, r, err)
			return
		}
		data.Rows = append(data.Rows, row)
	}
	s.Renderer.Render(w, r, http.StatusOK, "groups", "nav.groups", data)
}

func describePolicy(name string, policy store.GroupPolicy) string {
	details := fmt.Sprintf("group=%q mode=%s max_size=%d rate_limit=%d", name, policy.Mode, policy.MaxSize, policy.RateLimit)
	if policy.Profile != "" {
		details += " profile=" + policy.Profile
	}
	return details
}

// createGroup stores a group with its filter.
func (s *Server) createGroup(ctx context.Context, q store.Queries, name, description string, policy store.GroupPolicy) (int64, error) {
	id, err := q.CreateGroup(ctx, name, description, s.Now())
	if err != nil {
		return 0, err
	}
	return id, q.SetGroupPolicy(ctx, id, policy)
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	name, description, err := webui.NameForm(r)
	if err != nil {
		s.Fail(w, r, "/groups", err)
		return
	}
	var id int64
	err = s.change(r, "group.create", func(ctx context.Context, q store.Queries) (string, error) {
		profile, err := findProfile(ctx, q, r.PostFormValue("profile"))
		if err != nil {
			return "", err
		}
		id, err = s.createGroup(ctx, q, name, description, profile.Policy())
		return describePolicy(name, profile.Policy()), err
	})
	if err != nil {
		s.Fail(w, r, "/groups", err)
		return
	}
	webui.Redirect(w, r, webui.GroupPath(id), "saved")
}

type groupPage struct {
	Group  store.Group
	Policy store.GroupPolicy
	// Profile is the one the values came from; empty for own values.
	Profile   profiles.Profile
	Profiles  profiles.List
	Limits    limits
	Members   []store.Source
	Listeners []store.Listener
	// Allowed are the listeners the group is restricted to.
	Allowed []int64
	// Targets are the enabled targets that get messages of the group.
	Targets []store.Target
}

func (s *Server) handleGroup(w http.ResponseWriter, r *http.Request, group store.Group, _ string) {
	data, err := s.loadGroup(r.Context(), group)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "group", "group.title", data)
}

func (s *Server) loadGroup(ctx context.Context, group store.Group) (groupPage, error) {
	q := s.store.Q()
	data := groupPage{Group: group, Limits: policyLimits}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return data, err
	}
	data.Policy = policies[group.ID]
	if data.Profiles, err = profiles.All(ctx, q); err != nil {
		return data, err
	}
	data.Profile, _ = data.Profiles.Find(data.Policy.Profile)
	sources, err := q.ListSources(ctx)
	if err != nil {
		return data, err
	}
	data.Members = slices.DeleteFunc(sources, func(source store.Source) bool { return source.GroupID != group.ID })
	if data.Listeners, err = q.ListListeners(ctx); err != nil {
		return data, err
	}
	allowed, err := q.GroupListeners(ctx)
	if err != nil {
		return data, err
	}
	data.Allowed = allowed[group.ID]
	targets, err := q.ListTargets(ctx)
	data.Targets = slices.DeleteFunc(targets, func(target store.Target) bool { return !target.Enabled || !target.Serves(group.ID) })
	return data, err
}

// withGroup passes the group of the path and the page to return to.
func (s *Server) withGroup(handle func(w http.ResponseWriter, r *http.Request, group store.Group, back string)) http.HandlerFunc {
	return webui.WithID(func(w http.ResponseWriter, r *http.Request, id int64) {
		group, err := s.store.Q().GroupByID(r.Context(), id)
		if err != nil {
			s.ServerError(w, r, err)
			return
		}
		handle(w, r, group, webui.BackTo(r, webui.GroupPath(id)))
	})
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request, id int64) {
	s.RenameGroup(w, r, webui.BackTo(r, webui.GroupPath(id)), id)
}

func (s *Server) handleGroupPolicy(w http.ResponseWriter, r *http.Request, group store.Group, back string) {
	policy := store.GroupPolicy{Mode: store.Mode(r.PostFormValue("mode"))}
	var err error
	if policy.MaxSize, err = webui.FormInt(r, "max_size"); err != nil {
		s.Fail(w, r, back, err)
		return
	}
	if policy.RateLimit, err = webui.FormInt(r, "rate_limit"); err != nil {
		s.Fail(w, r, back, err)
		return
	}
	s.Answer(w, r, back, s.setGroupPolicy(r, group.ID, policy), "saved")
}

// setGroupPolicy stores the filter of a group. The profile is only kept
// while the values are those it recommends.
func (s *Server) setGroupPolicy(r *http.Request, groupID int64, policy store.GroupPolicy) error {
	return s.change(r, "group.policy", func(ctx context.Context, q store.Queries) (string, error) {
		group, err := q.GroupByID(ctx, groupID)
		if err != nil {
			return "", err
		}
		policies, err := q.GroupPolicies(ctx)
		if err != nil {
			return "", err
		}
		policy.Profile = policies[groupID].Profile
		available, err := profiles.All(ctx, q)
		if err != nil {
			return "", err
		}
		if profile, ok := available.Find(policy.Profile); !ok || profile.Policy() != policy {
			policy.Profile = ""
		}
		return describePolicy(group.Name, policy), q.SetGroupPolicy(ctx, groupID, policy)
	})
}

// handleGroupProfile copies the values of a profile into a group.
func (s *Server) handleGroupProfile(w http.ResponseWriter, r *http.Request, group store.Group, back string) {
	err := s.change(r, "group.policy", func(ctx context.Context, q store.Queries) (string, error) {
		profile, err := findProfile(ctx, q, r.PostFormValue("profile"))
		if err != nil {
			return "", err
		}
		return describePolicy(group.Name, profile.Policy()), q.SetGroupPolicy(ctx, group.ID, profile.Policy())
	})
	s.Answer(w, r, back, err, "saved")
}

// handleGroupListeners restricts a group to the selected listeners.
func (s *Server) handleGroupListeners(w http.ResponseWriter, r *http.Request, group store.Group, back string) {
	var ids []int64
	if r.PostFormValue("scope") == "selected" {
		var err error
		if ids, err = webui.FormIDs(r, "listener"); err != nil || len(ids) == 0 {
			s.Fail(w, r, back, webui.ErrInvalidInput)
			return
		}
	}
	err := s.change(r, "group.listeners", func(ctx context.Context, q store.Queries) (string, error) {
		names := []string{"all"}
		if len(ids) > 0 {
			names = nil
		}
		for _, id := range ids {
			listener, err := q.ListenerByID(ctx, id)
			if err != nil {
				return "", err
			}
			names = append(names, listener.Name)
		}
		return fmt.Sprintf("group=%q listeners=%s", group.Name, strings.Join(names, ", ")), q.SetGroupListeners(ctx, group.ID, ids)
	})
	s.Answer(w, r, back, err, "saved")
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request, group store.Group, back string) {
	err := s.change(r, "group.delete", func(ctx context.Context, q store.Queries) (string, error) {
		return group.Name, q.DeleteEmptyGroup(ctx, group.ID)
	})
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	webui.Redirect(w, r, "/groups", "deleted")
}
