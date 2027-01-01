package web

import (
	"context"
	"net/http"

	"github.com/fromix-de/libgate/module"
	"github.com/fromix-de/sysloggate/internal/delivery"
)

// transportState is the state of listeners, targets and their certificates.
type transportState struct {
	Listeners, Targets int                // enabled
	Problems           []delivery.Problem // targets that do not get their messages
	// FirewallError: the packet filter does not allow the connections.
	FirewallError string
	// CertError: the certificate helper did not answer. Certificates are
	// all four otherwise.
	CertError    bool
	Certificates []certView
}

// Warnings are the certificates that need attention.
func (t transportState) Warnings() []certView {
	var warnings []certView
	for _, view := range t.Certificates {
		if view.State.Warning() {
			warnings = append(warnings, view)
		}
	}
	return warnings
}

// loadTransport reads the state. The certificate helper is only called while
// its last answer is unknown; the periodic job keeps the answer current.
func (s *Server) loadTransport(ctx context.Context) (transportState, error) {
	state := transportState{Problems: s.problems(), FirewallError: s.applier.Firewall.Problem()}
	listeners, err := s.store.Q().ListListeners(ctx)
	if err != nil {
		return state, err
	}
	for _, listener := range listeners {
		if listener.Enabled {
			state.Listeners++
		}
	}
	targets, err := s.store.Q().ListTargets(ctx)
	if err != nil {
		return state, err
	}
	for _, target := range targets {
		if target.Enabled {
			state.Targets++
		}
	}
	status, err := s.certs.Status(ctx)
	if err != nil {
		s.Logger.Warn("reading the certificate status failed", "error", err)
		state.CertError = true
		return state, nil
	}
	sides, err := s.certSides(ctx, status)
	for _, side := range sides {
		state.Certificates = append(state.Certificates, side.Certs...)
	}
	return state, err
}

// settingsTiles summarises the settings of syslogGate on the overview of the
// settings.
func (s *Server) settingsTiles(r *http.Request) []module.Tile {
	on, all := 0, indicatorStates(s.live.Values().Anomalies)
	for _, indicator := range all {
		if indicator.on {
			on++
		}
	}
	anomalies := module.Tile{Path: "/settings?tab=anomalies", TitleKey: "settings.tab.anomalies",
		Texts: []module.Text{{Key: "anomaly.tile", Args: []any{on, len(all)}}}}

	listeners := module.Tile{Path: listenersPage, TitleKey: "settings.tab.listeners", Status: "ok", StatusKey: "state.enabled"}
	targets := module.Tile{Path: targetsPage, TitleKey: "settings.tab.targets", Status: "ok", StatusKey: "state.enabled"}
	certificates := module.Tile{Path: certificatesPage, TitleKey: "settings.tab.certificates", Status: "off", StatusKey: "tls.state.missing"}
	state, err := s.loadTransport(r.Context())
	if err != nil {
		s.Logger.Error("reading listeners and targets failed", "error", err)
		for _, tile := range []*module.Tile{&listeners, &targets, &certificates} {
			tile.Status, tile.StatusKey = "warn", "overview.unreadable"
		}
		return []module.Tile{listeners, targets, certificates, anomalies}
	}
	listeners.Texts = []module.Text{{Key: "endpoint.tile", Args: []any{state.Listeners}}}
	targets.Texts = []module.Text{{Key: "endpoint.tile", Args: []any{state.Targets}}}
	if state.Listeners == 0 {
		listeners.Status, listeners.StatusKey = "warn", "endpoint.none_active"
	}
	if state.Targets == 0 {
		targets.Status, targets.StatusKey = "warn", "endpoint.none_active"
	}
	for _, view := range state.Certificates {
		if view.State == certInstalled && certificates.Status == "off" {
			certificates.Status, certificates.StatusKey = "ok", "tls.state.installed"
		}
	}
	if warnings := state.Warnings(); state.CertError {
		certificates.Status, certificates.StatusKey = "warn", "overview.unreadable"
	} else if len(warnings) > 0 {
		certificates.Status, certificates.StatusKey = "warn", warnings[0].StateKey()
		certificates.Texts = []module.Text{{Key: warnings[0].Title()}}
	}
	return []module.Tile{listeners, targets, certificates, anomalies}
}
