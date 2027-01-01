package web

import (
	"context"
	"net/http"
	"net/netip"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Steps of the commissioning until syslogGate filters and forwards real
// messages; the translation keys are setup.<step>.*. The rules of the
// firewall cannot be seen from here.
const (
	stepTarget   = "target"
	stepListener = "listener"
	stepFirewall = "firewall"
	stepSenders  = "senders"
	stepSources  = "sources"
)

// setupEndpoint is a listener as the senders address it. Any is set for a
// listener on all addresses of the system.
type setupEndpoint struct {
	store.Listener
	Any bool
}

func (s *Server) setup() *webui.Setup {
	return &webui.Setup{Steps: s.setupSteps, Traffic: s.traffic, More: certificatesPage}
}

// traffic reports whether any message has arrived.
func (s *Server) traffic(ctx context.Context) (bool, error) {
	facts, err := s.store.Q().SetupFacts(ctx)
	return facts.Traffic, err
}

// setupSteps determines the steps; the template "setupstep" lists the usable
// listeners.
func (s *Server) setupSteps(r *http.Request, status webui.StatusList) ([]webui.SetupStep, any, error) {
	ctx, q := r.Context(), s.store.Q()
	facts, err := q.SetupFacts(ctx)
	if err != nil {
		return nil, nil, err
	}
	listeners, err := q.ListListeners(ctx)
	if err != nil {
		return nil, nil, err
	}
	var endpoints []setupEndpoint
	for _, listener := range listeners {
		if listener.Enabled {
			addr, err := netip.ParseAddr(listener.Address)
			endpoints = append(endpoints, setupEndpoint{Listener: listener, Any: err != nil || addr.IsUnspecified()})
		}
	}
	t := s.Renderer.Translator(r).T
	counted := func(id, stateKey string, count int, link string) webui.SetupStep {
		step := webui.SetupStep{ID: id, Kind: webui.SetupAuto, Done: count > 0, Link: link}
		if step.Done {
			step.State = t(stateKey, count)
		}
		return step
	}
	firewall := webui.SetupStep{ID: stepFirewall, Kind: webui.SetupConfirm}
	// gateOS keeps its own rules; the firewall of the network remains.
	if s.onGateOS() {
		firewall.Explain = t("setup.firewall.explain_gateos")
	}
	return []webui.SetupStep{
		counted(stepTarget, "endpoint.tile", facts.Targets, targetsPage),
		counted(stepListener, "endpoint.tile", facts.Listeners, listenersPage),
		firewall,
		{ID: stepSenders, Kind: webui.SetupAuto, Done: facts.Traffic, Wait: true},
		counted(stepSources, "setup.sources.state", facts.Sources, "/log/open"),
	}, endpoints, nil
}
