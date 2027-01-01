package web

import (
	"context"
	"fmt"
	"net/http"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/profiles"
	"github.com/fromix-de/sysloggate/internal/store"
)

const maxHintLength = 500

type profilesPage struct {
	Custom  profiles.List
	BuiltIn profiles.List
	Limits  limits
	// New are the values of the form for a new profile, those of another
	// profile when Copy is set.
	New  profiles.Profile
	Copy bool
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	custom, err := profiles.Custom(r.Context(), s.store.Q())
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	data := profilesPage{Custom: custom, BuiltIn: profiles.BuiltIn, Limits: policyLimits,
		New: profiles.Profile{Mode: store.ModeRFC5424, MaxSize: defaultMaxSize, RateLimit: defaultRateLimit}}
	key := r.URL.Query().Get("copy")
	original, found := custom.Find(key)
	if !found {
		original, found = profiles.BuiltIn.Find(key)
	}
	if found {
		translator := s.Renderer.Page(r, "nav.profiles", nil).L
		if original.ID == 0 {
			original.Hint = translator.T("profile." + original.Key + ".hint")
		}
		original.Name = translator.T("profiles.copy_name", original.Name)
		data.New, data.Copy = original, true
	}
	s.Renderer.Render(w, r, http.StatusOK, "profiles", "nav.profiles", data)
}

// Suggested limits of a new profile, those of a server.
const (
	defaultMaxSize   = 8 << 10
	defaultRateLimit = 500
)

// findProfile returns the profile a form selected.
func findProfile(ctx context.Context, q store.Queries, key string) (profiles.Profile, error) {
	available, err := profiles.All(ctx, q)
	if err != nil {
		return profiles.Profile{}, err
	}
	profile, ok := available.Find(key)
	if !ok {
		return profile, webui.ErrInvalidInput
	}
	return profile, nil
}

func profileForm(r *http.Request) (store.CustomProfile, error) {
	profile := store.CustomProfile{Mode: store.Mode(r.PostFormValue("mode"))}
	var err error
	if profile.Name, err = validate.Name(r.PostFormValue("name")); err != nil {
		return profile, err
	}
	if profiles.Reserved(profile.Name) {
		return profile, store.ErrConflict
	}
	if profile.MaxSize, err = webui.FormInt(r, "max_size"); err != nil {
		return profile, err
	}
	if profile.RateLimit, err = webui.FormInt(r, "rate_limit"); err != nil {
		return profile, err
	}
	profile.Hint, err = validate.Text(r.PostFormValue("hint"), maxHintLength)
	return profile, err
}

func describeProfile(p store.CustomProfile) string {
	return fmt.Sprintf("id=%d name=%q mode=%s max_size=%d rate_limit=%d", p.ID, p.Name, p.Mode, p.MaxSize, p.RateLimit)
}

func (s *Server) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	profile, err := profileForm(r)
	if err == nil {
		err = s.record(r, "profile.create", func(ctx context.Context, q store.Queries) (string, error) {
			var err error
			profile.ID, err = q.CreateCustomProfile(ctx, profile)
			return describeProfile(profile), err
		})
	}
	s.Answer(w, r, "/profiles", err, "saved")
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request, id int64) {
	profile, err := profileForm(r)
	if err == nil {
		profile.ID = id
		err = s.record(r, "profile.update", func(ctx context.Context, q store.Queries) (string, error) {
			return describeProfile(profile), q.UpdateCustomProfile(ctx, profile)
		})
	}
	s.Answer(w, r, "/profiles", err, "saved")
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.record(r, "profile.delete", func(ctx context.Context, q store.Queries) (string, error) {
		name, err := q.DeleteCustomProfile(ctx, id)
		return fmt.Sprintf("id=%d name=%q", id, name), err
	})
	s.Answer(w, r, "/profiles", err, "deleted")
}
