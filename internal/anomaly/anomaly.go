// Package anomaly computes the indicators on the overview page that point
// at faulty, misconfigured or compromised systems. Every indicator compares
// a source with its own past or with the policy; the thresholds come from
// the settings.
//
// Compute is pure; Load reads its input from the store.
package anomaly

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	core "github.com/fromix-de/libgate/anomaly"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Indicator keys, also used as i18n keys (anomaly.<key>.*).
const (
	RateSpike        = "rate_spike"
	DiscardRise      = "discard_rise"
	UnusualClass     = "unusual_class"
	UnusualHour      = "unusual_hour"
	BlockedListeners = "blocked_listeners"
	SilentHosts      = "silent_hosts"
)

// Keys lists the indicators in the order of the overview.
var Keys = []string{RateSpike, DiscardRise, UnusualClass, UnusualHour, BlockedListeners, SilentHosts}

// Known reports whether key names an indicator.
func Known(key string) bool { return slices.Contains(Keys, key) }

// minBaselineDays is the number of days with messages a source needs before
// it is compared with its habits; new sources have none yet.
const minBaselineDays = 3

// maxDetails limits the classes and listeners named for one source.
const maxDetails = 3

// Host and Indicator are the results in the form of the core.
type (
	Host      = core.Host
	Indicator = core.Indicator
)

// Input is the data the indicators need. The baselines end where the window
// starts; their lengths come from the settings.
type Input struct {
	Now       time.Time
	Location  *time.Location
	Sources   []store.Source
	Listeners []store.Listener
	// Recent are the messages of the window.
	Recent []store.SourceHour
	// AcceptedBefore and DiscardedBefore are the messages in the baselines
	// of RateSpike and DiscardRise.
	AcceptedBefore, DiscardedBefore map[string]int64
	// ClassesBefore are the classes in the baseline of UnusualClass.
	ClassesBefore []store.SourceClass
	// HoursBefore are the active hours of the longest baseline.
	HoursBefore []store.ActiveHour
}

// Compute evaluates all indicators.
func Compute(in Input, cfg settings.Anomalies) []Indicator {
	c := newCalc(in, cfg)
	checks := map[string]struct {
		enabled bool
		compute func() []Host
	}{
		RateSpike:        {cfg.RateSpike.Enabled, c.rateSpike},
		DiscardRise:      {cfg.DiscardRise.Enabled, c.discardRise},
		UnusualClass:     {cfg.UnusualClass.Enabled, c.unusualClass},
		UnusualHour:      {cfg.UnusualHour.Enabled, c.unusualHour},
		BlockedListeners: {cfg.BlockedListeners.Enabled, c.blockedListeners},
		SilentHosts:      {cfg.SilentHosts.Enabled, c.silentHosts},
	}
	indicators := make([]Indicator, 0, len(Keys))
	for _, key := range Keys {
		indicator := Indicator{Key: key, Enabled: checks[key].enabled}
		if indicator.Enabled {
			indicator.Hosts = checks[key].compute()
		}
		indicators = append(indicators, indicator)
	}
	return indicators
}

// windowStart is the first hour of the window: the statistics count whole
// hours.
func windowStart(now time.Time) time.Time {
	start := now.Add(-core.Window)
	return time.Unix(start.Unix()-start.Unix()%3600, 0)
}

type calc struct {
	in      Input
	cfg     settings.Anomalies
	start   time.Time
	sources map[string]store.Source
	// activeDays are the days with messages before the window per address.
	activeDays map[string]map[string]bool
}

func newCalc(in Input, cfg settings.Anomalies) *calc {
	c := &calc{in: in, cfg: cfg, start: windowStart(in.Now), sources: map[string]store.Source{}, activeDays: map[string]map[string]bool{}}
	for _, source := range in.Sources {
		c.sources[source.Address] = source
	}
	for _, active := range in.HoursBefore {
		add(c.activeDays, active.Address, active.Hour.In(in.Location).Format(time.DateOnly))
	}
	return c
}

// add puts value into the set of key.
func add[K, V comparable](sets map[K]map[V]bool, key K, value V) {
	if sets[key] == nil {
		sets[key] = map[V]bool{}
	}
	sets[key][value] = true
}

func (c *calc) hasHabits(address string) bool { return len(c.activeDays[address]) >= minBaselineDays }

// approved reports whether the messages of address are judged: unknown
// addresses are listed as open tasks instead.
func (c *calc) approved(address string) bool {
	source, ok := c.sources[address]
	return ok && source.ApprovedAtTime(c.in.Now)
}

func (c *calc) host(address string, value float64, detail ...string) Host {
	source := c.sources[address]
	return Host{Address: address, Name: source.DisplayName(), ClientID: source.ID, Value: value, Detail: detail}
}

// sorted orders the sources by value, the highest first.
func sorted(hosts []Host) []Host {
	slices.SortFunc(hosts, func(a, b Host) int {
		return cmp.Or(cmp.Compare(b.Value, a.Value), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Address, b.Address))
	})
	return hosts
}

// count sums the messages of approved sources in the window for which use
// returns true.
func (c *calc) count(use func(store.SourceHour) bool) map[string]int64 {
	counts := map[string]int64{}
	for _, row := range c.in.Recent {
		if c.approved(row.Address) && use(row) {
			counts[row.Address] += row.Messages
		}
	}
	return counts
}

func withVerdict(verdict store.Verdict) func(store.SourceHour) bool {
	return func(row store.SourceHour) bool { return row.Verdict == verdict }
}

// spikes compares the window with the daily average of the baseline.
func (c *calc) spikes(recent, before map[string]int64, cfg settings.Spike, judged func(string) bool) []Host {
	var hosts []Host
	for address, count := range recent {
		average := float64(before[address]) / float64(cfg.BaselineDays)
		if count < int64(cfg.MinMessages) || float64(count) <= cfg.Factor*average || !judged(address) {
			continue
		}
		hosts = append(hosts, c.host(address, float64(count), strconv.FormatInt(count, 10), strconv.FormatFloat(average, 'f', 1, 64)))
	}
	return sorted(hosts)
}

// rateSpike: far more accepted messages than on an average day before.
func (c *calc) rateSpike() []Host {
	return c.spikes(c.count(withVerdict(store.VerdictAccepted)), c.in.AcceptedBefore, c.cfg.RateSpike, c.hasHabits)
}

// discardRise: far more protocol errors than on an average day before. New
// sources are judged as well: they should not cause any.
func (c *calc) discardRise() []Host {
	return c.spikes(c.count(withVerdict(store.VerdictDiscarded)), c.in.DiscardedBefore, c.cfg.DiscardRise,
		func(string) bool { return true })
}

// unusualClass: messages with a facility and severity the source never used
// during the baseline.
func (c *calc) unusualClass() []Host {
	known := map[store.SourceClass]bool{}
	for _, class := range c.in.ClassesBefore {
		known[class] = true
	}
	counts := map[store.SourceClass]int64{}
	for _, row := range c.in.Recent {
		class := store.SourceClass{Address: row.Address, Facility: row.Facility, Severity: row.Severity}
		if row.Verdict == store.VerdictAccepted && !known[class] && c.approved(row.Address) && c.hasHabits(row.Address) {
			counts[class] += row.Messages
		}
	}
	totals := map[string]int64{}
	classes := map[string]map[string]bool{}
	for class, count := range counts {
		if count >= int64(c.cfg.UnusualClass.MinMessages) {
			totals[class.Address] += count
			add(classes, class.Address, class.String())
		}
	}
	return c.named(totals, classes)
}

// named returns the sources with their count and the first names.
func (c *calc) named(totals map[string]int64, names map[string]map[string]bool) []Host {
	var hosts []Host
	for address, total := range totals {
		var list []string
		for name := range names[address] {
			list = append(list, name)
		}
		slices.Sort(list)
		hosts = append(hosts, c.host(address, float64(total),
			append([]string{strconv.FormatInt(total, 10)}, list[:min(len(list), maxDetails)]...)...))
	}
	return sorted(hosts)
}

// unusualHour: messages in an hour of the day in which the source was never
// active during the baseline.
func (c *calc) unusualHour() []Host {
	location := c.in.Location
	baselineStart := c.start.AddDate(0, 0, -c.cfg.UnusualHour.BaselineDays)
	habits := map[string]map[int]bool{}
	for _, active := range c.in.HoursBefore {
		if !active.Hour.Before(baselineStart) {
			add(habits, active.Address, active.Hour.In(location).Hour())
		}
	}
	type activeHour struct {
		address string
		hour    int64
	}
	counts := map[activeHour]int64{}
	for _, row := range c.in.Recent {
		if row.Verdict == store.VerdictAccepted && c.approved(row.Address) && c.hasHabits(row.Address) &&
			!habits[row.Address][row.Hour.In(location).Hour()] {
			counts[activeHour{row.Address, row.Hour.Unix()}] += row.Messages
		}
	}
	totals := map[string]int64{}
	hours := map[string][]int64{}
	for active, count := range counts {
		if count >= int64(c.cfg.UnusualHour.MinMessages) {
			totals[active.address] += count
			hours[active.address] = append(hours[active.address], active.hour)
		}
	}
	var hosts []Host
	for address, total := range totals {
		slices.Sort(hours[address])
		var detail []string
		for _, hour := range hours[address] {
			start := time.Unix(hour, 0).In(location)
			detail = append(detail, start.Format("15:04")+"–"+start.Add(time.Hour).Format("15:04"))
		}
		hosts = append(hosts, c.host(address, float64(total), detail...))
	}
	return sorted(hosts)
}

// blockedListeners: messages to listeners the source may not use.
func (c *calc) blockedListeners() []Host {
	endpoints := map[int64]string{}
	for _, listener := range c.in.Listeners {
		endpoints[listener.ID] = listener.Endpoint()
	}
	totals := c.count(withVerdict(store.VerdictListener))
	names := map[string]map[string]bool{}
	for _, row := range c.in.Recent {
		if row.Verdict == store.VerdictListener && endpoints[row.ListenerID] != "" {
			add(names, row.Address, endpoints[row.ListenerID])
		}
	}
	for address, total := range totals {
		if total < int64(c.cfg.BlockedListeners.MinMessages) {
			delete(totals, address)
		}
	}
	return c.named(totals, names)
}

// silentHosts: approved sources that sent nothing for some hours.
func (c *calc) silentHosts() []Host {
	limit := c.in.Now.Add(-time.Duration(c.cfg.SilentHosts.Hours) * time.Hour)
	var hosts []Host
	for _, source := range c.in.Sources {
		last := source.LastActivity()
		// Nobody expects messages from every address of a network.
		if source.NetworkID != 0 || !c.approved(source.Address) || last.After(limit) {
			continue
		}
		hours := int(c.in.Now.Sub(last) / time.Hour)
		hosts = append(hosts, c.host(source.Address, float64(hours), strconv.Itoa(hours)))
	}
	return sorted(hosts)
}
