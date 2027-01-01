// Package web is the web interface of syslogGate on top of the common one
// in libgate/webui.
package web

import (
	"context"
	"net/http"
	"time"

	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/ingest"
	"github.com/fromix-de/sysloggate/internal/policy"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// TargetStats returns the counters of the targets by target id.
type TargetStats func(ctx context.Context) (map[int64]store.TargetStats, error)

// Deps are the services used by the web interface.
type Deps struct {
	// Core holds the services of the common web interface.
	Core webui.Deps
	// Live has the current settings.
	Live         *settings.Live
	Certificates *tlscert.Service
	TargetStats  TargetStats
	// TargetProblems names the targets that do not get their messages.
	TargetProblems func() []delivery.Problem
	Store          *store.Store
	Applier        *policy.Applier
	Broker         *events.Broker[[]ingest.View]
	PTR            *dnsptr.Worker
}

// Server handles the HTTP requests of syslogGate.
type Server struct {
	*webui.Server
	live        *settings.Live
	certs       *tlscert.Service
	targetStats TargetStats
	problems    func() []delivery.Problem
	store       *store.Store
	applier     *policy.Applier
	broker      *events.Broker[[]ingest.View]
	ptr         *dnsptr.Worker
	reveals     *reveals
}

// NewServer creates the server.
func NewServer(deps Deps) *Server {
	return &Server{
		Server:      webui.NewServer(deps.Core),
		live:        deps.Live,
		certs:       deps.Certificates,
		targetStats: deps.TargetStats,
		problems:    deps.TargetProblems,
		store:       deps.Store,
		applier:     deps.Applier,
		broker:      deps.Broker,
		ptr:         deps.PTR,
		reveals:     &reveals{until: map[string]time.Time{}},
	}
}

// conf returns the configuration with the current settings.
func (s *Server) conf() config.Config {
	return s.live.Config()
}

// Handler returns the complete HTTP handler with all security middleware.
func (s *Server) Handler() (http.Handler, error) {
	return s.Server.Handler(webui.Extension{Routes: s.routes, Tabs: s.settingsTabs(), SystemValues: s.systemValues,
		Tiles: s.settingsTiles, NavBadges: s.navBadges, Setup: s.setup(), Networks: s.networks(), FieldLabels: fieldLabels, Documentation: s.documentation,
		Timeline: s.store.Q().Timeline})
}

func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.handleOverview)
	mux.HandleFunc("GET /stats", s.handleStats)

	mux.HandleFunc("GET /log", s.handleLog)
	mux.HandleFunc("GET /events", s.handleEvents)
	mux.HandleFunc("GET /log/open", s.handleOpen)
	mux.HandleFunc("GET /log/delivery", s.handleDelivery)
	mux.Handle("POST /log/reveal", webui.Require(core.RightRules, s.handleReveal))
	mux.HandleFunc("GET /approve/{id}", webui.WithID(s.handleApproveForm))
	mux.Handle("POST /approve/{id}", webui.Require(core.RightApprove, webui.WithID(s.handleApprove)))
	mux.HandleFunc("GET /ignored", s.handleIgnored)
	mux.Handle("POST /ignored/{id}/delete", webui.Require(core.RightApprove, webui.WithID(s.handleDeleteIgnored)))

	mux.HandleFunc("GET /clients", s.handleSources)
	mux.Handle("POST /clients", webui.Require(core.RightApprove, s.handleCreateSource))
	mux.HandleFunc("GET /clients/{id}", webui.WithID(s.handleSource))
	mux.Handle("POST /clients/{id}", webui.Require(core.RightApprove, webui.WithID(s.handleRenameSource)))
	mux.Handle("POST /clients/{id}/delete", webui.Require(core.RightApprove, s.withSource(s.handleDeleteSource)))
	mux.Handle("POST /clients/{id}/ptr", webui.Require(core.RightApprove, webui.WithID(s.handleResolveSource)))
	mux.Handle("POST /clients/{id}/group", webui.Require(core.RightApprove, s.withSource(s.handleSourceGroup)))
	mux.Handle("POST /clients/{id}/mode", webui.Require(core.RightRules, s.withSource(s.handleSourceMode)))
	mux.Handle("POST /clients/{id}/expiry", webui.Require(core.RightApprove, s.withSource(s.handleSourceExpiry)))

	mux.HandleFunc("GET /groups", s.handleGroups)
	mux.Handle("POST /groups", webui.Require(core.RightRules, s.handleCreateGroup))
	mux.HandleFunc("GET /groups/{id}", s.withGroup(s.handleGroup))
	mux.Handle("POST /groups/{id}", webui.Require(core.RightRules, webui.WithID(s.handleUpdateGroup)))
	mux.Handle("POST /groups/{id}/policy", webui.Require(core.RightRules, s.withGroup(s.handleGroupPolicy)))
	mux.Handle("POST /groups/{id}/profile", webui.Require(core.RightRules, s.withGroup(s.handleGroupProfile)))
	mux.Handle("POST /groups/{id}/listeners", webui.Require(core.RightRules, s.withGroup(s.handleGroupListeners)))
	mux.Handle("POST /groups/{id}/delete", webui.Require(core.RightRules, s.withGroup(s.handleDeleteGroup)))
	mux.HandleFunc("GET /profiles", s.handleProfiles)
	mux.Handle("POST /profiles", webui.Require(core.RightRules, s.handleCreateProfile))
	mux.Handle("POST /profiles/{id}", webui.Require(core.RightRules, webui.WithID(s.handleUpdateProfile)))
	mux.Handle("POST /profiles/{id}/delete", webui.Require(core.RightRules, webui.WithID(s.handleDeleteProfile)))

	mux.Handle("POST "+listenersPath, webui.Require(core.RightRules, s.Draftable(s.handleListener)))
	mux.Handle("POST "+targetsPath, webui.Require(core.RightRules, s.Draftable(s.handleTarget)))
	mux.Handle("POST "+certificatesPath+"/refresh", webui.Require(core.RightRules, s.handleRefreshCertificates))
	mux.Handle("GET "+certificatesPath+"/{slot}/csr", webui.Require(core.RightRules, s.handleDownloadCSR))
	mux.Handle("POST "+certificatesPath+"/{name}/{action}", webui.Require(core.RightRules, s.handleCertificate))
}

// mutation is a change in a transaction; it returns the details for the audit
// log.
type mutation = func(ctx context.Context, q store.Queries) (details string, err error)

// change carries out a change of the policy with its audit entry and
// activates it.
func (s *Server) change(r *http.Request, action string, mutate mutation) error {
	return webui.Change(s.Server, r, s.applier.Change, action, mutate)
}

// record carries out a change that does not affect the configuration of
// syslog-ng, with its audit entry.
func (s *Server) record(r *http.Request, action string, mutate mutation) error {
	return webui.Change(s.Server, r, s.store.InTx, action, mutate)
}
