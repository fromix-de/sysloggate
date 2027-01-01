package syslogconf

import (
	"context"
	"errors"
	"time"

	"github.com/fromix-de/libgate/activate"
	"github.com/fromix-de/libgate/doas"
	"github.com/fromix-de/sysloggate/internal/store"
)

// ErrRejected is returned when syslog-ng rejects the generated configuration.
// The previous files have been restored in that case.
var ErrRejected = errors.New("syslog-ng rejected the configuration")

// ErrNotReloaded is returned when the configuration was installed but
// syslog-ng could not be told to load it.
var ErrNotReloaded = errors.New("syslog-ng could not be reloaded")

// Controller runs the maintenance commands of syslog-ng.
type Controller interface {
	// Check validates the configuration on disk.
	Check(ctx context.Context) error
	// Reload makes syslog-ng load it.
	Reload(ctx context.Context) error
}

// DoasController runs syslog-ng and syslog-ng-ctl through doas(1) as the
// unprivileged account of syslog-ng. The argument lists must match the rules
// in doas.conf.
type DoasController struct {
	Doas       string
	User       string
	SyslogNG   string
	SyslogCtl  string
	Socket     string
	MainConfig string
	Timeout    time.Duration
}

// Check runs "syslog-ng --syntax-only".
func (c DoasController) Check(ctx context.Context) error {
	_, err := c.run(ctx, "syslog-ng --syntax-only", c.SyslogNG, "--syntax-only", "-f", c.MainConfig)
	return err
}

// Reload runs "syslog-ng-ctl reload".
func (c DoasController) Reload(ctx context.Context) error {
	_, err := c.run(ctx, "syslog-ng-ctl reload", c.SyslogCtl, "reload", "--control="+c.Socket)
	return err
}

// Stats returns the counters of the targets.
func (c DoasController) Stats(ctx context.Context) (map[int64]store.TargetStats, error) {
	output, err := c.run(ctx, "syslog-ng-ctl stats", c.SyslogCtl, "stats", "--control="+c.Socket)
	if err != nil {
		return nil, err
	}
	return parseStats(string(output)), nil
}

func (c DoasController) run(ctx context.Context, label string, args ...string) ([]byte, error) {
	return doas.Run(ctx, doas.Command{Doas: c.Doas, Args: append([]string{"-n", "-u", c.User}, args...), Timeout: c.Timeout, Label: label})
}

// NewWriter returns a writer for the files of layout that validates with
// controller. Other files in the list directory are never touched.
func NewWriter(layout Layout, controller Controller) *activate.Writer {
	return activate.NewWriter(activate.Target{Files: []string{layout.ConfFile}, Dir: layout.ListDir, Pattern: listFilePattern,
		Rejected: ErrRejected, NotActivated: ErrNotReloaded}, controller.Check)
}
