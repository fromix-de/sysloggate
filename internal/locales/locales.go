// Package locales holds the texts of syslogGate. They are added to the texts
// of the core.
package locales

import (
	"embed"

	"github.com/fromix-de/libgate/i18n"
)

//go:embed *.json
var files embed.FS

// Load returns the texts of the core and syslogGate, extended by the
// catalogs in extraDir if it is not empty. fallback is the language used
// for missing texts.
func Load(extraDir, fallback string) (*i18n.Catalog, error) {
	return i18n.Load(files, extraDir, fallback)
}
