package web

import (
	"net/http"
	"slices"
	"time"

	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/module"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/anomaly"
	"github.com/fromix-de/sysloggate/internal/store"
)

// The overview is the start page: the state in one sentence, the messages of
// the day, the messages that wait for a decision, the findings of the
// anomaly detection and tiles for hosts, deadlines and the system whose
// details open below them. Everything else is on the statistics page.

const (
	// overviewItems is the length of each list on the overview.
	overviewItems = 5
	// rejectionItems is the number of the newest rejected messages.
	rejectionItems = 8
	// expiringWithin is the horizon of the approvals that end soon.
	expiringWithin = 24 * time.Hour
)

type overviewPage struct {
	webui.StartPage
	Rejections []logRow
	MaxRows    int
	// Unknown and Discarded are the newest open decisions, OpenAll counts
	// all of them.
	Unknown   []openItem
	Discarded []openItem
	OpenAll   int
	Ignored   int
	// ActiveSources sent a message in the last 24 hours, Sources are
	// approved.
	ActiveSources int
	Sources       int
	Expiring      []store.Source
	TTLs          []webui.TTLChoice
	Transport     transportState
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	start, ok := s.StartPage(w, r)
	if !ok {
		return
	}
	start.Drawer = "drawer-rejections"
	// The page names the problems of these tabs in detail and for viewers
	// as well.
	start.Status.Tiles = slices.DeleteFunc(slices.Clone(start.Status.Tiles), func(tile module.Tile) bool {
		return tile.Path == listenersPage || tile.Path == targetsPage || tile.Path == certificatesPage
	})
	translator := s.Renderer.Translator(r)
	data, err := s.loadOverview(r, translator, start)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	notes := len(data.Transport.Problems) + len(data.Transport.Warnings())
	for _, note := range []bool{data.Transport.Listeners == 0, data.Transport.Targets == 0, data.Transport.CertError, data.Transport.FirewallError != ""} {
		if note {
			notes++
		}
	}
	data.Sum(translator, data.OpenAll+len(data.Expiring), notes)
	s.Renderer.Render(w, r, http.StatusOK, "overview", "nav.overview", data)
}

func (s *Server) loadOverview(r *http.Request, translator i18n.Translator, start webui.StartPage) (overviewPage, error) {
	ctx, q := r.Context(), s.store.Q()
	now := s.Now()
	data := overviewPage{StartPage: start, TTLs: s.TTLChoices(), MaxRows: rejectionItems}
	sources, err := q.ListSources(ctx)
	if err != nil {
		return data, err
	}
	for _, source := range sources {
		if source.ApprovedAtTime(now) {
			data.Sources++
			if !source.LastSeenAt.Before(now.Add(-trafficWindow)) {
				data.ActiveSources++
			}
		}
	}
	data.Expiring = expiringSources(sources, now)
	indicators, err := anomaly.Evaluate(ctx, q, s.live.Values().Anomalies, now, s.Renderer.Location())
	if err != nil {
		return data, err
	}
	data.Watch = webui.NewWatch(translator, indicators, watchText)
	open, err := s.loadOpen(ctx, "")
	if err != nil {
		return data, err
	}
	data.Ignored, data.OpenAll = open.Ignored, len(open.Unknown)+len(open.Discarded)
	data.Unknown = open.Unknown[:min(overviewItems, len(open.Unknown))]
	data.Discarded = open.Discarded[:min(overviewItems, len(open.Discarded))]
	if data.Transport, err = s.loadTransport(ctx); err != nil {
		return data, err
	}
	return data, s.loadRejections(r, &data, sources)
}

// loadRejections fills the newest rejected messages without those of
// ignored sources.
func (s *Server) loadRejections(r *http.Request, data *overviewPage, sources []store.Source) error {
	ctx := r.Context()
	ignored, err := s.ignoredAddresses(ctx)
	if err != nil {
		return err
	}
	messages, err := s.store.Q().ListMessages(ctx, store.MessageFilter{Rejected: true, Limit: rejectionItems * 4})
	if err != nil {
		return err
	}
	var shown []store.Message
	for _, message := range messages {
		if !ignored[message.Address] && len(shown) < rejectionItems {
			shown = append(shown, message)
		}
	}
	data.Rejections, err = s.logRows(r, shown, sources, "/")
	return err
}

// watchText describes the indicators. The named ones count rejected
// messages.
var watchText = webui.WatchText{
	Describe: anomaly.Describe,
	Blocks:   []string{anomaly.DiscardRise},
}
