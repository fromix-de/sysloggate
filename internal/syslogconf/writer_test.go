package syslogconf

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fromix-de/sysloggate/internal/config"
)

// The arguments of doas, the rules in install.sh, the options in the rc.d
// script and the defaults must name the same account and socket. A
// difference would only show on the installed system.
func TestInstallationMatchesDefaults(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join("..", "..", "deploy", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n")))
	}
	defaults := config.Defaults().SyslogNG
	dir := defaults.ControlSocket[:strings.LastIndex(defaults.ControlSocket, "/")]
	for _, want := range []string{"\nSYSLOG_USER=" + defaults.User + "\n", "\nSYSLOG_DIR=" + dir + "\n",
		"\nSYSLOG_SOCKET=$SYSLOG_DIR" + strings.TrimPrefix(defaults.ControlSocket, dir) + "\n",
		"as $SYSLOG_USER cmd $SYSLOG_NG args --syntax-only -f $SYSLOG_CONF\"",
		"as $SYSLOG_USER cmd $SYSLOG_CTL args reload --control=$SYSLOG_SOCKET\"",
		"as $SYSLOG_USER cmd $SYSLOG_CTL args stats --control=$SYSLOG_SOCKET\""} {
		if !strings.Contains(read("install.sh"), want) {
			t.Errorf("install.sh misses %q", want)
		}
	}
	script := read("rc.d/sysloggate_ng")
	for _, want := range []string{"daemon=\"" + defaults.Binary + "\"\n", "daemon_user=\"" + defaults.User + "\"\n",
		"--control=" + defaults.ControlSocket + " ", "--persist-file=" + dir + "/",
		"\npexp=\"${daemon}\"\n"} {
		if !strings.Contains(script, want) {
			t.Errorf("rc.d/sysloggate_ng misses %q", want)
		}
	}
}
