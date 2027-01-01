package shared

import (
	"context"

	"github.com/fromix-de/libgate/sharedstate"
	"github.com/fromix-de/sysloggate/internal/policy"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/syslogconf"
)

// Product connects syslogGate to the exchange of package pairstate.
type Product = sharedstate.Product[store.Queries, settings.Values, Content, *Content]

// New returns the product. prepare reads the state of the certificates, which
// gatectl replaces before it hands over a state that needs them.
func New(db *store.Store, live *settings.Live, applier *policy.Applier, languages []string,
	prepare func(context.Context) error) Product {
	return Product{Store: db, Settings: live, Applier: applier, NotActivated: syslogconf.ErrNotReloaded, Languages: languages,
		Read: read, Prepare: prepare}
}
