package anomaly

import (
	"context"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/anomaly"
	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Load reads the input of the indicators from q and computes them for the
// window that ends at now.
func Load(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time, location *time.Location) ([]Indicator, error) {
	start := windowStart(now)
	before := func(days int) time.Time { return start.AddDate(0, 0, -days) }
	input := Input{Now: now, Location: location}
	approvals, err := q.Approvals(ctx, now)
	if err != nil {
		return nil, err
	}
	input.Sources = approvals.Sources
	if input.Listeners, err = q.ListListeners(ctx); err != nil {
		return nil, err
	}
	if input.Recent, err = q.SourceHours(ctx, start, now.Add(time.Hour)); err != nil {
		return nil, err
	}
	// The hosts of an approved network are known by their messages only.
	seen := map[string]bool{}
	for _, row := range input.Recent {
		if source, ok := approvals.Find(row.Address); ok && source.NetworkID != 0 && !seen[row.Address] {
			seen[row.Address] = true
			input.Sources = append(input.Sources, source)
		}
	}
	if input.AcceptedBefore, err = q.VerdictTotals(ctx, store.VerdictAccepted, before(cfg.RateSpike.BaselineDays), start); err != nil {
		return nil, err
	}
	if input.DiscardedBefore, err = q.VerdictTotals(ctx, store.VerdictDiscarded, before(cfg.DiscardRise.BaselineDays), start); err != nil {
		return nil, err
	}
	if input.ClassesBefore, err = q.SourceClasses(ctx, before(cfg.UnusualClass.BaselineDays), start); err != nil {
		return nil, err
	}
	longest := max(cfg.RateSpike.BaselineDays, cfg.UnusualClass.BaselineDays, cfg.UnusualHour.BaselineDays)
	if input.HoursBefore, err = q.ActiveHours(ctx, before(longest), start); err != nil {
		return nil, err
	}
	return Compute(input, cfg), nil
}

// Evaluate computes the indicators for the window that ends at now and
// applies the administrators' reactions. Acknowledgements of sources that
// are no longer flagged and expired reactions are removed.
func Evaluate(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time, location *time.Location) ([]Indicator, error) {
	indicators, err := Load(ctx, q, cfg, now, location)
	if err != nil {
		return nil, err
	}
	return core.Settle(ctx, q.Queries, indicators, now)
}

// Describe explains why a source was flagged by the indicator key.
func Describe(translator i18n.Translator, key string, detail []string) string {
	if len(detail) == 0 {
		return ""
	}
	message := "anomaly." + key + ".host"
	rest := strings.Join(detail[1:], ", ")
	switch key {
	case RateSpike, DiscardRise:
		// The average is stored with a decimal point; show it with the
		// separator of the language.
		return translator.T(message, detail[0], strings.Replace(rest, ".", translator.T("number.decimal"), 1))
	case UnusualClass, BlockedListeners:
		return translator.T(message, detail[0], rest)
	case UnusualHour:
		return translator.T(message, strings.Join(detail, ", "))
	}
	return translator.T(message, detail[0])
}
