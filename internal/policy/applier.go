// Package policy applies database changes to syslog-ng. A change is
// committed to the database only if syslog-ng accepts the resulting
// configuration.
package policy

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/fromix-de/libgate/activate"
	"github.com/fromix-de/libgate/firewall"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/syslogconf"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// Status describes the outcome of the most recent apply.
type Status = activate.Status

// CertificateSource returns the state of the TLS certificates.
type CertificateSource func(ctx context.Context) (tlscert.Status, error)

// Applier serialises all policy changes.
type Applier struct {
	*activate.Applier[store.Queries]
	// Firewall lets the packet filter follow the policy. It is nil without
	// one and must not change after the first apply.
	Firewall *firewall.Client

	store        *store.Store
	writer       *activate.Writer
	controller   syslogconf.Controller
	layout       syslogconf.Layout
	options      syslogconf.Options
	certificates CertificateSource
	logger       *slog.Logger
}

// CheckFirewall passes the current connections to the packet filter if they
// changed, and otherwise at intervals.
func (a *Applier) CheckFirewall(ctx context.Context) error {
	policy, err := a.store.Q().LoadPolicy(ctx, time.Now())
	if err != nil {
		return err
	}
	a.allow(ctx, a.store.Q(), policy)
	return nil
}

// allow passes the connections of policy to the packet filter.
func (a *Applier) allow(ctx context.Context, q store.Queries, policy store.Policy) {
	a.Firewall.Allow(ctx, q.Queries, gatectl.Outbound{Proxy: syslogconf.Outgoing(policy), Listen: syslogconf.Listening(policy)})
}

// NewApplier creates an Applier for the paths in cfg.
func NewApplier(db *store.Store, cfg config.Config, controller syslogconf.Controller, certificates CertificateSource,
	logger *slog.Logger) *Applier {
	layout := syslogconf.Layout{ConfFile: cfg.ConfFilePath(), ListDir: cfg.SyslogNG.ListDir}
	a := &Applier{store: db, writer: syslogconf.NewWriter(layout, controller), controller: controller, layout: layout,
		options: options(cfg), certificates: certificates, logger: logger}
	a.Applier = activate.NewApplier(activate.Config[store.Queries]{InTx: db.InTx, Install: a.install,
		NotActivated: syslogconf.ErrNotReloaded, Event: func(error) string { return store.EventSyslogConfig },
		Record: db.Store.Q().RecordSystemEvent, Logger: logger})
	return a
}

func options(cfg config.Config) syslogconf.Options {
	files := tlscert.Files{Dir: cfg.TLS.Dir}
	options := syslogconf.Options{Journal: cfg.SyslogNG.Journal, JournalOwner: cfg.SyslogNG.User,
		JournalGroup: cfg.SyslogNG.JournalGroup, BufferDir: cfg.SyslogNG.BufferDir, MaxConnections: cfg.SyslogNG.MaxConnections,
		RejectedRate: cfg.SyslogNG.RejectedRate, UnknownRate: cfg.SyslogNG.UnknownRate,
		Certificates: syslogconf.Certificates{SourcesCA: files.Bundle(tlscert.Sources), TargetsCA: files.Bundle(tlscert.Targets),
			SystemCA: cfg.TLS.CABundle}}
	options.Certificates.ServerCert, options.Certificates.ServerKey = files.Certificate(tlscert.Server)
	options.Certificates.ClientCert, options.Certificates.ClientKey = files.Certificate(tlscert.Client)
	return options
}

// Reload makes syslog-ng read its files again after a certificate was
// replaced. The configuration itself does not change in that case.
func (a *Applier) Reload(ctx context.Context) error { return a.Run(ctx, a.controller.Reload) }

// install renders the policy visible to q and installs it. It reports
// whether new files were installed.
func (a *Applier) install(ctx context.Context, q store.Queries) (bool, error) {
	policy, err := q.LoadPolicy(ctx, time.Now())
	if err != nil {
		return false, err
	}
	if err := a.checkCertificates(ctx, policy); err != nil {
		return false, err
	}
	files, err := syslogconf.Render(policy, a.layout, a.options)
	if err != nil {
		return false, err
	}
	changed, err := a.writer.Apply(ctx, files, a.controller.Reload)
	if err == nil && changed {
		a.logger.Info("syslog-ng configuration applied", "files", len(files))
	}
	if err == nil || errors.Is(err, syslogconf.ErrNotReloaded) {
		a.allow(ctx, q, policy)
	}
	return changed, err
}

// checkCertificates names the missing certificates of a policy. syslog-ng
// rejects such a configuration as well, but only with the name of a file;
// it decides alone when the helper does not answer.
func (a *Applier) checkCertificates(ctx context.Context, policy store.Policy) error {
	needs := certificateNeeds(policy)
	if needs == (tlscert.Needs{}) {
		return nil
	}
	status, err := a.certificates(ctx)
	if err != nil {
		a.logger.Warn("certificate status unknown", "error", err)
		return nil
	}
	return status.Check(needs)
}

func certificateNeeds(policy store.Policy) tlscert.Needs {
	var needs tlscert.Needs
	for _, listener := range policy.Listeners {
		needs.Server = needs.Server || listener.Transport == store.TransportTLS
		needs.SourcesCA = needs.SourcesCA || listener.ClientCert
	}
	for _, target := range policy.Targets {
		needs.Client = needs.Client || target.ClientCert
		needs.TargetsCA = needs.TargetsCA || target.OwnCA
	}
	return needs
}
