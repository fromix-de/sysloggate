package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// settingsTabs returns the settings tabs of syslogGate.
func (s *Server) settingsTabs() map[string]webui.SettingsTab {
	return map[string]webui.SettingsTab{
		"messages": {
			Load: func(r *http.Request) (any, error) { return s.messagesTab(r.Context(), s.live.Values()) },
			Save: s.saveMessages,
		},
		"listeners":    {Load: s.loadListenersTab},
		"targets":      {Load: s.loadTargetsTab},
		"certificates": {Load: s.loadCertificatesTab},
		"anomalies":    webui.AnomalyTab(s.Server, s.live, parseAnomalies),
	}
}

// messagesTab is the data of the settings tab "messages".
type messagesTab struct {
	Values settings.Values
	// NoTarget: without an active target the copy in the database is the only
	// one.
	NoTarget bool
}

func (s *Server) messagesTab(ctx context.Context, values settings.Values) (messagesTab, error) {
	targets, err := s.store.Q().ListTargets(ctx)
	active := slices.ContainsFunc(targets, func(target store.Target) bool { return target.Enabled })
	return messagesTab{Values: values, NoTarget: !active}, err
}

// saveMessages stores the retention of the messages.
func (s *Server) saveMessages(r *http.Request) (any, error) {
	values := s.live.Values()
	values.Messages.KeepAccepted = settings.KeepAccepted(r.PostFormValue("keep_accepted"))
	values, err := webui.SaveSettings(s.Server, r, s.live, values)
	tab, loadErr := s.messagesTab(r.Context(), values)
	return tab, errors.Join(err, loadErr)
}

func parseAnomalies(r *http.Request, values *settings.Values) error {
	a := &values.Anomalies
	for name, target := range map[string]*bool{
		"rate_spike": &a.RateSpike.Enabled, "discard_rise": &a.DiscardRise.Enabled, "unusual_class": &a.UnusualClass.Enabled,
		"unusual_hour": &a.UnusualHour.Enabled, "blocked_listeners": &a.BlockedListeners.Enabled, "silent_hosts": &a.SilentHosts.Enabled,
	} {
		*target = webui.FormBool(r, name)
	}
	for name, target := range map[string]*float64{"rate_spike_factor": &a.RateSpike.Factor, "discard_rise_factor": &a.DiscardRise.Factor} {
		value, err := webui.FormFloat(r, name)
		if err != nil {
			return err
		}
		*target = value
	}
	for name, target := range map[string]*int{
		"rate_spike_min": &a.RateSpike.MinMessages, "rate_spike_days": &a.RateSpike.BaselineDays,
		"discard_rise_min": &a.DiscardRise.MinMessages, "discard_rise_days": &a.DiscardRise.BaselineDays,
		"unusual_class_min": &a.UnusualClass.MinMessages, "unusual_class_days": &a.UnusualClass.BaselineDays,
		"unusual_hour_min": &a.UnusualHour.MinMessages, "unusual_hour_days": &a.UnusualHour.BaselineDays,
		"blocked_listeners_min": &a.BlockedListeners.MinMessages,
		"silent_hosts_hours":    &a.SilentHosts.Hours,
		"certificate_warn_days": &a.Certificate.WarnDays,
	} {
		value, err := webui.FormInt(r, name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		*target = value
	}
	return nil
}

// systemValues lists the values of syslogGate that can only be changed in
// config.yaml.
func (s *Server) systemValues() []webui.SystemValue {
	cfg := s.live.Base()
	return []webui.SystemValue{
		{Key: "syslog_ng.main_config", Value: cfg.SyslogNG.MainConfig},
		{Key: "syslog_ng.conf_dir", Value: cfg.SyslogNG.ConfDir},
		{Key: "syslog_ng.conf_file_name", Value: cfg.SyslogNG.ConfFileName},
		{Key: "syslog_ng.list_dir", Value: cfg.SyslogNG.ListDir},
		{Key: "syslog_ng.journal", Value: cfg.SyslogNG.Journal},
		{Key: "syslog_ng.buffer_dir", Value: cfg.SyslogNG.BufferDir},
		{Key: "syslog_ng.max_connections", Value: strconv.Itoa(cfg.SyslogNG.MaxConnections)},
		{Key: "syslog_ng.rejected_rate", Value: strconv.Itoa(cfg.SyslogNG.RejectedRate)},
		{Key: "syslog_ng.unknown_rate", Value: strconv.Itoa(cfg.SyslogNG.UnknownRate)},
		{Key: "tls.dir", Value: cfg.TLS.Dir},
		{Key: "tls.ca_bundle", Value: cfg.TLS.CABundle},
	}
}
