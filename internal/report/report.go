// Package report collects the approved state of the log gateway for the
// system documentation: the filter rules of the groups, the approved sources,
// the listeners, the forwarding targets and their certificates.
//
// The model holds only data; render.go writes it into the chapter on the
// function of the product.
package report

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/pairstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/sysloggate/internal/profiles"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// Report is the approved state at one point in time.
type Report struct {
	Networks  []core.Network // approved networks in force
	Groups    []Group
	Sources   []store.Source // approved at that time
	Listeners []store.Listener
	Targets   []store.Target
	// Certificates are missing when the helper did not answer.
	Certificates      tlscert.Status
	CertificatesKnown bool
	LastChange        time.Time // latest change of the approvals in the audit log; zero without one
}

// Group is a group with its filter.
type Group struct {
	store.Group
	Policy store.GroupPolicy
	// Profile is the name of the profile the values came from.
	Profile string
	// Listeners are the only listeners the group may use; empty allows all.
	Listeners []store.Listener
	// Sources is the number of approved sources.
	Sources int
}

// PolicyActions are the audit actions that change the approved state.
// Downloads and settings are not among them. The state a pair adopts can
// contain such changes, too.
var PolicyActions = []string{"source.", "network.", "group.", "listener.", "target.", "certificate.", pairstate.ActionAdopt}

// Build reads the approved state at time now.
func Build(ctx context.Context, q store.Queries, now time.Time) (Report, error) {
	var report Report
	sources, err := q.ListSources(ctx)
	if err != nil {
		return Report{}, err
	}
	members := map[int64]int{}
	for _, source := range sources {
		if source.ApprovedAtTime(now) {
			report.Sources = append(report.Sources, source)
			members[source.GroupID]++
		}
	}
	if report.Networks, err = q.ActiveNetworks(ctx, now); err != nil {
		return Report{}, err
	}
	if report.Listeners, err = q.ListListeners(ctx); err != nil {
		return Report{}, err
	}
	if report.Targets, err = q.ListTargets(ctx); err != nil {
		return Report{}, err
	}
	if report.LastChange, err = q.LastAuditOf(ctx, PolicyActions); err != nil {
		return Report{}, err
	}
	report.Groups, err = loadGroups(ctx, q, report.Listeners, members)
	return report, err
}

func loadGroups(ctx context.Context, q store.Queries, listeners []store.Listener, members map[int64]int) ([]Group, error) {
	stored, err := q.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	policies, err := q.GroupPolicies(ctx)
	if err != nil {
		return nil, err
	}
	restrictions, err := q.GroupListeners(ctx)
	if err != nil {
		return nil, err
	}
	available, err := profiles.All(ctx, q)
	if err != nil {
		return nil, err
	}
	byID := map[int64]store.Listener{}
	for _, listener := range listeners {
		byID[listener.ID] = listener
	}
	groups := make([]Group, 0, len(stored))
	for _, item := range stored {
		profile, _ := available.Find(policies[item.ID].Profile)
		group := Group{Group: item, Policy: policies[item.ID], Profile: profile.Name, Sources: members[item.ID]}
		for _, id := range restrictions[item.ID] {
			group.Listeners = append(group.Listeners, byID[id])
		}
		groups = append(groups, group)
	}
	return groups, nil
}
