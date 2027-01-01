package main

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/events"
	"github.com/fromix-de/libgate/jobs"
	"github.com/fromix-de/libgate/module"
	corenotify "github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/libgate/sandbox"
	"github.com/fromix-de/libgate/service"
	"github.com/fromix-de/libgate/webui"
	product "github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/ingest"
	productjobs "github.com/fromix-de/sysloggate/internal/jobs"
	"github.com/fromix-de/sysloggate/internal/locales"
	"github.com/fromix-de/sysloggate/internal/notify"
	"github.com/fromix-de/sysloggate/internal/policy"
	"github.com/fromix-de/sysloggate/internal/report"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/shared"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/syslogconf"
	"github.com/fromix-de/sysloggate/internal/tlscert"
	"github.com/fromix-de/sysloggate/internal/web"
)

// program describes syslogGate as a service. It is no variable, because the
// linker sets version after the compiler has copied initial values.
func program() service.Product[settings.Values, product.Config, store.Queries] {
	return service.Product[settings.Values, product.Config, store.Queries]{
		Info: product.Product, Version: version, Settings: settings.Format, Open: store.Open, Texts: locales.Load,
		Summary: func(db *store.Store, live *settings.Live) corenotify.Source {
			return notify.Source{Store: db, Live: live}
		},
		Build: build, PolicyActions: report.PolicyActions,
	}
}

// build adds the components of syslogGate to s and starts the web interface.
func build(ctx context.Context, s *service.Service, db *store.Store, live *settings.Live) error {
	cfg, logger := live.Config(), s.Logger
	certs := tlscert.NewService(tlscert.Doas(cfg.SyslogNG.Doas, cfg.TLS.Helper), cfg.Path)
	controller := syslogconf.DoasController{Doas: cfg.SyslogNG.Doas, User: cfg.SyslogNG.User, SyslogNG: cfg.SyslogNG.Binary,
		SyslogCtl: cfg.SyslogNG.Control, Socket: cfg.SyslogNG.ControlSocket, MainConfig: cfg.SyslogNG.MainConfig, Timeout: cfg.SyslogNG.CommandTimeout}
	applier := policy.NewApplier(db, cfg, controller, certs.Status, logger)
	if err := s.Load(web.Product(), applier.Status, module.Env{}); err != nil {
		return err
	}
	applier.Firewall = s.Firewall

	refresh := func(ctx context.Context) error {
		_, err := certs.Refresh(ctx)
		return err
	}
	if err := s.Share(ctx, shared.New(db, live, applier, s.Catalog.Languages(), refresh)); err != nil {
		return err
	}

	broker := events.NewBroker[[]ingest.View](cfg.HTTP.MaxEventStreams)
	messages := ingest.New(cfg, db, broker, s.PTR, func() bool { return live.Values().Messages.KeepAccepted != settings.KeepNone }, logger)
	tracker := delivery.NewTracker(db, controller.Stats, logger, time.Now)
	s.Notifier.Alarms = append(s.Notifier.Alarms, applier.Alarms, tracker.Alarms)

	retention := s.Days(func(cfg config.Base) int { return cfg.Logs.RetentionDays })
	s.Background("ingest", messages.Run)
	s.Every(delivery.Interval, "delivery", tracker.Run)
	s.Every(cfg.Rules.ExpiryCheckInterval, "expiry", jobs.EndApprovals(db.Q(), applier.Change, "hosts",
		store.Queries.CountExpiredSources, store.Queries.EndExpiredSources, logger))
	// The first run applies the policy after an update; later ones have an
	// effect only when a previous run failed or a file was changed.
	s.Every(cfg.TLS.StatusInterval, "sync", applier.Sync)
	s.Every(cfg.Logs.RetentionInterval, "message-retention", jobs.Prune("messages", db.Q().DeleteMessagesBefore, retention, logger))
	s.Every(cfg.Logs.RetentionInterval, "accepted-retention", jobs.Prune("accepted messages", db.Q().DeleteAcceptedBefore,
		func() time.Duration { return live.Values().Messages.KeepAccepted.Duration(retention()) }, logger))
	s.Every(cfg.Logs.RetentionInterval, "delivery-retention", jobs.Prune("delivery problems", db.Q().DeleteDeliveryProblemsBefore, retention, logger))
	s.Every(cfg.TLS.StatusInterval, "certificates", productjobs.CheckCertificates(certs, db,
		func() int { return live.Values().Anomalies.Certificate.WarnDays }, &s.Certificates))
	s.Every(service.FirewallInterval, "firewall", applier.CheckFirewall)

	create := func(common webui.Deps) service.Web {
		return web.NewServer(web.Deps{Core: common, Live: live, Certificates: certs, TargetStats: controller.Stats, TargetProblems: tracker.Problems,
			Store: db, Applier: applier, Broker: broker, PTR: s.PTR})
	}
	return s.Start(create,
		sandbox.Path{Path: cfg.SyslogNG.Journal, Permissions: "r"},
		sandbox.Path{Path: cfg.SyslogNG.ConfDir, Permissions: "rwc"},
		sandbox.Path{Path: cfg.SyslogNG.ListDir, Permissions: "rwc"},
		sandbox.Path{Path: cfg.SyslogNG.Doas, Permissions: "x"},
		sandbox.Path{Path: cfg.TLS.Helper, Permissions: "x"})
}
