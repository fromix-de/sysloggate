// Package settings holds the values of syslogGate that can be changed in the
// web interface: those of every product (see the libgate package settings),
// the retention of the messages and the thresholds of the anomaly indicators.
// The file accepts only the keys listed in file, so the web interface can
// never change paths, the sandbox or other system values.
package settings

import (
	"slices"
	"time"

	core "github.com/fromix-de/libgate/settings"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/sysloggate/internal/config"
)

// NotifyEvents are the events of the daily summary. The anomaly keys match
// the indicators of package anomaly, the system keys the event kinds of
// package store.
var NotifyEvents = []string{
	core.EventNewHosts,
	"rate_spike", "discard_rise", "unusual_class", "unusual_hour", "blocked_listeners", "silent_hosts",
	"certificate", "syslog_config", "cert_helper", "target", "firewall_ports", "backup",
	"update", "system", "log_host", "pair",
}

// Values are the settings that can be changed at runtime.
type Values struct {
	core.Values
	Messages  Messages
	Anomalies Anomalies
}

// Messages configure the copy of the messages in the database.
type Messages struct {
	// KeepAccepted is how long accepted messages are kept. The targets have
	// them, too; rejected ones exist only here and are kept for
	// logs.retention_days.
	KeepAccepted KeepAccepted `yaml:"keep_accepted"`
}

// KeepAccepted is a retention time of accepted messages.
type KeepAccepted string

const (
	KeepNone       KeepAccepted = "none" // not stored at all
	KeepHour       KeepAccepted = "1h"
	KeepDay        KeepAccepted = "24h"
	KeepWeek       KeepAccepted = "7d"
	KeepAsRejected KeepAccepted = "as_rejected"
)

// KeepChoices lists the retention times in display order.
var KeepChoices = []KeepAccepted{KeepNone, KeepHour, KeepDay, KeepWeek, KeepAsRejected}

// Duration returns the retention time; that of the rejected messages is the
// longest possible.
func (k KeepAccepted) Duration(rejected time.Duration) time.Duration {
	switch k {
	case KeepNone:
		return 0
	case KeepHour:
		return min(time.Hour, rejected)
	case KeepDay:
		return min(24*time.Hour, rejected)
	case KeepWeek:
		return min(7*24*time.Hour, rejected)
	}
	return rejected
}

// Validate checks the retention time.
func (m Messages) Validate() error {
	if !slices.Contains(KeepChoices, m.KeepAccepted) {
		return validate.Field("messages.keep_accepted", validate.RuleOneOf, m.KeepAccepted)
	}
	return nil
}

// Anomalies configure the indicators on the overview. Every indicator
// compares a source with its own past.
type Anomalies struct {
	RateSpike        Spike             `yaml:"rate_spike"`
	DiscardRise      Spike             `yaml:"discard_rise"`
	UnusualClass     Unusual           `yaml:"unusual_class"`
	UnusualHour      Unusual           `yaml:"unusual_hour"`
	BlockedListeners Threshold         `yaml:"blocked_listeners"`
	SilentHosts      SilentHosts       `yaml:"silent_hosts"`
	Certificate      CertificateExpiry `yaml:"certificate"`
}

// Spike flags sources with far more messages in the last 24 hours than on an
// average day before.
type Spike struct {
	Enabled      bool    `yaml:"enabled"`
	Factor       float64 `yaml:"factor"`
	BaselineDays int     `yaml:"baseline_days"`
	MinMessages  int     `yaml:"min_messages"`
}

// Unusual flags messages of a kind (facility and severity, hour of the day)
// the source never sent during the baseline.
type Unusual struct {
	Enabled      bool `yaml:"enabled"`
	MinMessages  int  `yaml:"min_messages"`
	BaselineDays int  `yaml:"baseline_days"`
}

// Threshold is an indicator with a minimum number of messages in 24 hours.
type Threshold struct {
	Enabled     bool `yaml:"enabled"`
	MinMessages int  `yaml:"min_messages"`
}

// SilentHosts flags approved sources that stopped sending.
type SilentHosts struct {
	Enabled bool `yaml:"enabled"`
	Hours   int  `yaml:"hours"`
}

// CertificateExpiry warns before a TLS certificate expires.
type CertificateExpiry struct {
	WarnDays int `yaml:"warn_days"`
}

// DefaultAnomalies are the indicator settings of a new installation.
func DefaultAnomalies() Anomalies {
	return Anomalies{
		RateSpike:        Spike{Enabled: true, Factor: 5, BaselineDays: 7, MinMessages: 1000},
		DiscardRise:      Spike{Enabled: true, Factor: 5, BaselineDays: 7, MinMessages: 20},
		UnusualClass:     Unusual{Enabled: true, MinMessages: 5, BaselineDays: 30},
		UnusualHour:      Unusual{Enabled: true, MinMessages: 10, BaselineDays: 30},
		BlockedListeners: Threshold{Enabled: true, MinMessages: 1},
		SilentHosts:      SilentHosts{Enabled: true, Hours: 24},
		Certificate:      CertificateExpiry{WarnDays: 30},
	}
}

// Limits of the thresholds.
const (
	maxMessages     = 1_000_000_000
	maxBaselineDays = 90
	maxFactor       = 1000
	maxSilentHours  = 8760
)

// Validate checks the indicator settings.
func (a Anomalies) Validate() error {
	checks := []struct {
		key        string
		value, max int
	}{
		{"rate_spike.baseline_days", a.RateSpike.BaselineDays, maxBaselineDays},
		{"rate_spike.min_messages", a.RateSpike.MinMessages, maxMessages},
		{"discard_rise.baseline_days", a.DiscardRise.BaselineDays, maxBaselineDays},
		{"discard_rise.min_messages", a.DiscardRise.MinMessages, maxMessages},
		{"unusual_class.baseline_days", a.UnusualClass.BaselineDays, maxBaselineDays},
		{"unusual_class.min_messages", a.UnusualClass.MinMessages, maxMessages},
		{"unusual_hour.baseline_days", a.UnusualHour.BaselineDays, maxBaselineDays},
		{"unusual_hour.min_messages", a.UnusualHour.MinMessages, maxMessages},
		{"blocked_listeners.min_messages", a.BlockedListeners.MinMessages, maxMessages},
		{"silent_hosts.hours", a.SilentHosts.Hours, maxSilentHours},
		{"certificate.warn_days", a.Certificate.WarnDays, 365},
	}
	for _, check := range checks {
		if check.value < 1 || check.value > check.max {
			return validate.Field("anomalies."+check.key, validate.RuleRange, 1, check.max)
		}
	}
	for key, spike := range map[string]Spike{"rate_spike": a.RateSpike, "discard_rise": a.DiscardRise} {
		// The comparison also refuses NaN.
		if !(spike.Factor >= 1 && spike.Factor <= maxFactor) {
			return validate.Field("anomalies."+key+".factor", validate.RuleRange, 1, maxFactor)
		}
	}
	return nil
}

// FromConfig takes the values from config.yaml.
func FromConfig(cfg config.Config) Values {
	return Values{Values: core.FromConfig(cfg.Base, NotifyEvents), Messages: Messages{KeepAccepted: KeepDay}, Anomalies: DefaultAnomalies()}
}

// WithCommon returns v with other common values.
func (v Values) WithCommon(common core.Values) Values {
	v.Values = common
	return v
}

// WithLocal returns v with those values of node that belong to one node only.
func (v Values) WithLocal(node Values) Values {
	v.Values = v.Values.WithLocal(node.Values)
	return v
}

// ApplyTo writes the values into cfg.
func (v Values) ApplyTo(cfg *config.Config) { v.Values.ApplyTo(&cfg.Base) }

// Validate checks the values together with the rest of the configuration.
// languages lists the available interface languages; nil skips that check.
func (v Values) Validate(base config.Config, languages []string) error {
	merged := base
	// The file's own path was checked when config.yaml was loaded.
	merged.SettingsFile = "/settings.yaml"
	v.ApplyTo(&merged)
	if err := merged.Validate(); err != nil {
		return err
	}
	if err := v.Messages.Validate(); err != nil {
		return err
	}
	if err := v.Anomalies.Validate(); err != nil {
		return err
	}
	return v.Values.Validate(languages, NotifyEvents)
}

// file is the YAML layout of the settings file.
type file struct {
	core.GeneralSections `yaml:",inline"`
	Messages             Messages  `yaml:"messages"`
	Anomalies            Anomalies `yaml:"anomalies"`
	core.ServiceSections `yaml:",inline"`
}

func (v Values) toFile() file {
	f := file{Messages: v.Messages, Anomalies: v.Anomalies}
	f.GeneralSections, f.ServiceSections = v.Values.Sections()
	return f
}

func fromFile(f file, defaults Values) (Values, error) {
	common, err := core.FromSections(f.GeneralSections, f.ServiceSections, defaults.Values)
	return Values{Values: common, Messages: f.Messages, Anomalies: f.Anomalies}, err
}

// Live holds the current values and the file they are stored in.
type Live = core.Live[Values, config.Config]

// Format reads and writes the settings file.
var Format = core.NewFormat(config.Product.Name, FromConfig, Values.toFile, fromFile)
