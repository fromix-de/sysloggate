// Command syslogGate is the web interface and policy engine for syslog-ng as
// a filtering log proxy.
package main

import (
	_ "time/tzdata" // time zones without /usr/share/zoneinfo inside the sandbox

	"github.com/fromix-de/libgate/cli"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	service := program()
	cli.Program[config.Config]{
		Info: config.Product, Version: version, Load: config.Load, Peek: settings.Format.Peek, Helper: tlscert.RunHelper,
		Serve: service.Serve, Open: service.OpenStore,
	}.Main()
}
