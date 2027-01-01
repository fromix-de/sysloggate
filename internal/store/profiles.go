package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	core "github.com/fromix-de/libgate/store"
)

// CustomProfile is a profile created by an administrator.
type CustomProfile struct {
	ID        int64
	Name      string
	Mode      Mode
	MaxSize   int
	RateLimit int
	// Hint explains what to configure on the sender.
	Hint string
}

// Policy returns the group policy of the profile.
func (p CustomProfile) Policy() GroupPolicy {
	return GroupPolicy{Mode: p.Mode, MaxSize: p.MaxSize, RateLimit: p.RateLimit, Profile: fmt.Sprintf("custom-%d", p.ID)}
}

// ListCustomProfiles returns the custom profiles ordered by name.
func (q Queries) ListCustomProfiles(ctx context.Context) ([]CustomProfile, error) {
	scan := func(row scanner) (CustomProfile, error) {
		var p CustomProfile
		err := row.Scan(&p.ID, &p.Name, &p.Mode, &p.MaxSize, &p.RateLimit, &p.Hint)
		return p, err
	}
	return list(ctx, q, "list custom profiles", scan, "SELECT id, name, mode, max_size, rate_limit, hint FROM custom_profiles ORDER BY name")
}

// CreateCustomProfile stores a new profile.
func (q Queries) CreateCustomProfile(ctx context.Context, p CustomProfile) (int64, error) {
	if err := p.Policy().Validate(); err != nil {
		return 0, err
	}
	id, err := core.InsertID(q.q.ExecContext(ctx, "INSERT INTO custom_profiles (name, mode, max_size, rate_limit, hint) VALUES (?, ?, ?, ?, ?)",
		p.Name, p.Mode, p.MaxSize, p.RateLimit, p.Hint))
	return id, core.Wrap("create custom profile", err)
}

// UpdateCustomProfile replaces the values of a profile. Groups keep their
// filter; those that differ from it now no longer refer to the profile.
func (q Queries) UpdateCustomProfile(ctx context.Context, p CustomProfile) error {
	policy := p.Policy()
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := q.update(ctx, "update custom profile", "UPDATE custom_profiles SET name = ?, mode = ?, max_size = ?, rate_limit = ?, hint = ? WHERE id = ?",
		p.Name, p.Mode, p.MaxSize, p.RateLimit, p.Hint, p.ID); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, "UPDATE group_policies SET profile = '' WHERE profile = ? AND (mode <> ? OR max_size <> ? OR rate_limit <> ?)",
		policy.Profile, p.Mode, p.MaxSize, p.RateLimit)
	return core.Wrap("detach groups from custom profile", err)
}

// DeleteCustomProfile removes a profile and returns its name. Groups keep
// their filter.
func (q Queries) DeleteCustomProfile(ctx context.Context, id int64) (string, error) {
	var name string
	err := q.q.QueryRowContext(ctx, "DELETE FROM custom_profiles WHERE id = ? RETURNING name", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", core.Wrap("delete custom profile", err)
	}
	_, err = q.q.ExecContext(ctx, "UPDATE group_policies SET profile = '' WHERE profile = ?", CustomProfile{ID: id}.Policy().Profile)
	return name, core.Wrap("detach groups from custom profile", err)
}
