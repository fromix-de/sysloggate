package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
)

type statsPage struct {
	webui.StatsPage
	Totals          store.StatsTotals
	Rejected        int64
	RejectedPercent float64
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	data := statsPage{StatsPage: s.NewStatsPage(r, s.Now())}
	if err := s.loadStats(r.Context(), &data); err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "stats", "nav.stats", data)
}

func (s *Server) loadStats(ctx context.Context, data *statsPage) error {
	q := s.store.Q()
	from, to := data.Range.From, data.Range.To
	var err error
	if data.Totals, err = q.Totals(ctx, from, to); err != nil {
		return err
	}
	total := data.Totals.Messages
	data.Rejected = data.Totals.Rejected()
	data.HasData = total > 0
	data.RejectedPercent = webui.Percent(data.Rejected, total)
	hours, err := q.Timeline(ctx, from, to)
	if err != nil {
		return err
	}
	s.SetTimeline(&data.StatsPage, hours)
	names, err := s.statNames(ctx)
	if err != nil {
		return err
	}
	for _, spec := range []struct {
		list      webui.TopList
		dimension store.Dimension
		rejected  bool
		total     int64
	}{
		{webui.TopList{TitleKey: "stats.top_sources", ColumnKey: "log.client", ValueKey: "stats.messages", ShowDeny: true}, store.ByAddress, false, total},
		{webui.TopList{TitleKey: "stats.top_listeners", ColumnKey: "log.listener", ValueKey: "stats.messages", ShowDeny: true}, store.ByListener, false, total},
		{webui.TopList{TitleKey: "stats.top_rejected", ColumnKey: "log.client", ValueKey: "dashboard.col_denied"}, store.ByAddress, true, data.Rejected},
		{webui.TopList{TitleKey: "stats.top_facilities", ColumnKey: "stats.facility", ValueKey: "stats.messages", ShowDeny: true}, store.ByFacility, false, total},
	} {
		counts, err := q.Top(ctx, spec.dimension, from, to, spec.rejected, s.conf().Stats.TopN)
		if err != nil {
			return err
		}
		spec.list.Rows = names.rows(counts, spec.dimension, spec.total, spec.rejected)
		data.Lists = append(data.Lists, spec.list)
	}
	return s.loadShares(ctx, data, from, to)
}

func (s *Server) loadShares(ctx context.Context, data *statsPage, from, to time.Time) error {
	q := s.store.Q()
	t := data.Totals
	data.Shares = []webui.ShareBar{webui.MakeShare("stats.share_verdict", "stats.share_verdict_sub", []webui.SharePart{
		{Label: "verdict.accepted", Value: t.Accepted, Class: "c1"},
		{Label: "verdict.unknown", Value: t.Unknown, Class: "c2"},
		{Label: "verdict.discarded", Value: t.Discarded, Class: "c3"},
		{Label: "verdict.limited", Value: t.Limited, Class: "c4"},
		{Label: "verdict.listener", Value: t.Listener, Class: "other"},
	})}
	severities, err := q.Top(ctx, store.BySeverity, from, to, false, webui.ShareParts)
	if err != nil {
		return err
	}
	reasons, err := q.Top(ctx, store.ByReason, from, to, true, webui.ShareParts)
	if err != nil {
		return err
	}
	for index := range severities {
		severities[index].Key = className(severities[index].Key, store.SeverityName)
	}
	severityParts := webui.TopParts(severities, t.Messages)
	// Reasons are texts of the interface, not values of the messages.
	reasonParts := webui.TopParts(reasons, t.Discarded)
	for index := range min(len(reasons), len(reasonParts)) {
		reasonParts[index].Label, reasonParts[index].Mono = "reason."+reasons[index].Key, false
	}
	data.Shares = append(data.Shares,
		webui.MakeShare("stats.share_severity", "dashboard.share_top_sub", severityParts),
		webui.MakeShare("stats.share_reason", "dashboard.share_top_sub", reasonParts))
	return nil
}

// className returns the keyword of a facility or severity stored as number.
func className(value string, name func(int) string) string {
	number, err := strconv.Atoi(value)
	if err != nil || name(number) == "" {
		return "–"
	}
	return name(number)
}

// statNames are the names shown for addresses and listeners.
type statNames struct {
	sources   map[string]string
	listeners map[int64]string
}

func (s *Server) statNames(ctx context.Context) (statNames, error) {
	names := statNames{sources: map[string]string{}}
	sources, err := s.store.Q().ListSources(ctx)
	if err != nil {
		return names, err
	}
	for _, source := range sources {
		names.sources[source.Address] = source.DisplayName()
	}
	names.listeners, err = s.listenerNames(ctx)
	return names, err
}

func (n statNames) rows(counts []store.StatsCount, dimension store.Dimension, total int64, rejected bool) []webui.StatRow {
	rows := webui.RankedRows(counts, total, rejected)
	for index, count := range counts {
		row := &rows[index]
		row.Name = count.Key
		switch dimension {
		case store.ByAddress:
			if name := n.sources[count.Key]; name != "" && name != count.Key {
				row.Name, row.Sub = name, count.Key
			}
			values := url.Values{"client": {count.Key}}
			if rejected {
				values.Set("show", showRejected)
			}
			row.Link = "/log?" + values.Encode()
		case store.ByListener:
			id, err := strconv.ParseInt(count.Key, 10, 64)
			if name := n.listeners[id]; err == nil && name != "" {
				row.Name = name
			}
		case store.ByFacility:
			row.Name = className(count.Key, store.FacilityName)
		}
	}
	return rows
}
