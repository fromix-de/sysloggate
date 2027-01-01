package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadAppliesOverridesToDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, "product:\n  name: Log Nord\nsyslog_ng:\n  unknown_rate: 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Product.Name != "Log Nord" || cfg.SyslogNG.UnknownRate != 5 || cfg.ConfFilePath() != "/etc/syslog-ng/conf.d/sysloggate.conf" {
		t.Fatalf("config = %+v", cfg.SyslogNG)
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	for name, content := range map[string]string{
		"unknown key":     "syslog_ng:\n  binari: /x\n",
		"relative path":   "syslog_ng:\n  list_dir: etc/lists\n",
		"path with quote": "tls:\n  dir: \"/etc/x\\\"y\"\n",
		"file name":       "syslog_ng:\n  conf_file_name: ../x.conf\n",
		"account":         "syslog_ng:\n  journal_group: 'a b'\n",
		"option as user":  "syslog_ng:\n  user: 'a b'\n",
		"root":            "syslog_ng:\n  user: root\n",
		"control socket":  "syslog_ng:\n  control_socket: syslog-ng.ctl\n",
		"connections":     "syslog_ng:\n  max_connections: 0\n",
		"rate":            "syslog_ng:\n  unknown_rate: 100000\n",
		"timeout":         "syslog_ng:\n  command_timeout: 0s\n",
	} {
		if _, err := Load(writeConfig(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestExampleShowsDefaults keeps deploy/config.example.yaml in step with
// Defaults.
func TestExampleShowsDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Modules) != 0 {
		t.Errorf("modules = %v", cfg.Modules)
	}
	cfg.Path, cfg.Modules = "", nil
	if want := Defaults(); !reflect.DeepEqual(cfg, want) {
		t.Errorf("example = %+v\ndefaults = %+v", cfg, want)
	}
}
