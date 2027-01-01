// Package config loads and validates the YAML configuration file. Every
// operational value of syslogGate is configurable; Defaults documents the
// values used when a key is omitted.
package config

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"time"

	"github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/product"
)

// Product is the identity of syslogGate.
var Product = product.Info{Name: "syslogGate", Service: "sysloggate"}

var (
	confFileNamePattern = regexp.MustCompile(`^[a-z0-9_-]+\.conf$`)
	accountPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
)

// Config is the complete runtime configuration: the values every product
// has and those of syslog-ng.
type Config struct {
	config.Base `yaml:",inline"`
	SyslogNG    SyslogNG `yaml:"syslog_ng"`
	TLS         TLS      `yaml:"tls"`
}

// SyslogNG configures paths, commands and limits of the syslog-ng
// installation.
type SyslogNG struct {
	Binary  string `yaml:"binary"`
	Control string `yaml:"control"`
	// ControlSocket is the socket of the running syslog-ng, as in the rc.d
	// script sysloggate_ng.
	ControlSocket string `yaml:"control_socket"`
	// User is the unprivileged account syslog-ng runs as. It owns the
	// journal; its primary group may read the TLS keys.
	User         string `yaml:"user"`
	MainConfig   string `yaml:"main_config"`
	Doas         string `yaml:"doas"`
	ConfDir      string `yaml:"conf_dir"`
	ConfFileName string `yaml:"conf_file_name"`
	// ListDir holds the address lists of the groups.
	ListDir string `yaml:"list_dir"`
	// Journal is the file syslog-ng writes every message to, with its
	// verdict. It belongs to User and is readable for JournalGroup.
	Journal      string `yaml:"journal"`
	JournalGroup string `yaml:"journal_group"`
	// BufferDir holds the disk buffers of the targets.
	BufferDir string `yaml:"buffer_dir"`
	// MaxConnections limits every TCP and TLS listener.
	MaxConnections int `yaml:"max_connections"`
	// RejectedRate limits the rejected messages in the journal per second
	// and approved source, UnknownRate those of all unknown sources
	// together.
	RejectedRate   int           `yaml:"rejected_rate"`
	UnknownRate    int           `yaml:"unknown_rate"`
	CommandTimeout time.Duration `yaml:"command_timeout"`
}

// TLS configures the certificates of the TLS listeners and targets.
type TLS struct {
	// Dir holds certificates, keys and CA bundles; the helper writes them.
	Dir string `yaml:"dir"`
	// CABundle checks the certificates of targets without an own CA.
	CABundle string `yaml:"ca_bundle"`
	// Helper is the syslogGate binary that doas runs as root for the
	// certificate functions of the web interface.
	Helper string `yaml:"helper"`
	// StatusInterval is how often the certificates are checked.
	StatusInterval time.Duration `yaml:"status_interval"`
}

// Defaults returns the configuration used for omitted keys.
func Defaults() Config {
	return Config{
		Base: config.Defaults(Product.Service, Product.Name),
		SyslogNG: SyslogNG{
			Binary:         "/usr/local/sbin/syslog-ng",
			Control:        "/usr/local/sbin/syslog-ng-ctl",
			ControlSocket:  "/var/db/sysloggate-ng/syslog-ng.ctl",
			User:           "_syslogng",
			MainConfig:     "/etc/syslog-ng/syslog-ng.conf",
			Doas:           "/usr/bin/doas",
			ConfDir:        "/etc/syslog-ng/conf.d",
			ConfFileName:   "sysloggate.conf",
			ListDir:        "/etc/syslog-ng/sysloggate",
			Journal:        "/var/log/sysloggate/events.log",
			JournalGroup:   "_sysloggate",
			BufferDir:      "/var/spool/sysloggate",
			MaxConnections: 100,
			RejectedRate:   20,
			UnknownRate:    20,
			CommandTimeout: 30 * time.Second,
		},
		TLS: TLS{
			Dir:            "/etc/syslog-ng/sysloggate-tls",
			CABundle:       "/etc/ssl/cert.pem",
			Helper:         "/usr/local/bin/sysloggate",
			StatusInterval: time.Hour,
		},
	}
}

// Load reads path and applies it on top of Defaults.
func Load(path string) (Config, error) { return config.Load(path, Defaults()) }

// Validate checks all values for consistency.
func (c Config) Validate() error {
	if err := c.Base.Validate(); err != nil {
		return err
	}
	if err := c.validatePaths(); err != nil {
		return err
	}
	return c.validateSyslogNG()
}

// ConfFilePath returns the full path of the generated include file.
func (c Config) ConfFilePath() string { return path.Join(c.SyslogNG.ConfDir, c.SyslogNG.ConfFileName) }

// CheckEnvironment verifies that the directories the service needs exist on
// this system. The sandbox can only expose paths whose directories exist,
// so a missing directory would otherwise surface as an unveil error.
func (c Config) CheckEnvironment() error {
	return errors.Join(c.Base.CheckEnvironment(), config.CheckDirectories([]config.Directory{
		{Key: "syslog_ng.conf_dir", Path: c.SyslogNG.ConfDir},
		{Key: "syslog_ng.list_dir", Path: c.SyslogNG.ListDir},
		{Key: "syslog_ng.journal (directory)", Path: filepath.Dir(c.SyslogNG.Journal)},
	}))
}

func (c Config) validatePaths() error {
	return config.CheckPaths(map[string]string{
		"syslog_ng.binary":         c.SyslogNG.Binary,
		"syslog_ng.control":        c.SyslogNG.Control,
		"syslog_ng.control_socket": c.SyslogNG.ControlSocket,
		"syslog_ng.main_config":    c.SyslogNG.MainConfig,
		"syslog_ng.doas":           c.SyslogNG.Doas,
		"syslog_ng.conf_dir":       c.SyslogNG.ConfDir,
		"syslog_ng.list_dir":       c.SyslogNG.ListDir,
		"syslog_ng.journal":        c.SyslogNG.Journal,
		"syslog_ng.buffer_dir":     c.SyslogNG.BufferDir,
		"tls.dir":                  c.TLS.Dir,
		"tls.ca_bundle":            c.TLS.CABundle,
		"tls.helper":               c.TLS.Helper,
	}, nil)
}

func (c Config) validateSyslogNG() error {
	s := c.SyslogNG
	if !confFileNamePattern.MatchString(s.ConfFileName) {
		return errors.New("syslog_ng.conf_file_name must match [a-z0-9_-]+.conf")
	}
	if !accountPattern.MatchString(s.User) || !accountPattern.MatchString(s.JournalGroup) {
		return errors.New("syslog_ng.user and journal_group must match [A-Za-z0-9_-]{1,32}")
	}
	if s.User == "root" {
		return errors.New("syslog_ng.user must be an unprivileged account")
	}
	for _, limit := range []struct {
		key   string
		value int
		max   int
	}{
		{"max_connections", s.MaxConnections, 10_000},
		{"rejected_rate", s.RejectedRate, 10_000},
		{"unknown_rate", s.UnknownRate, 10_000},
	} {
		if limit.value < 1 || limit.value > limit.max {
			return fmt.Errorf("syslog_ng.%s must be between 1 and %d", limit.key, limit.max)
		}
	}
	if s.CommandTimeout <= 0 || c.TLS.StatusInterval <= 0 {
		return errors.New("syslog_ng.command_timeout and tls.status_interval must be positive")
	}
	return nil
}
