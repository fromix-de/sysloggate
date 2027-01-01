package syslogconf

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/fromix-de/sysloggate/internal/store"
)

var targetIDPattern = regexp.MustCompile(`^d_sg_t([0-9]+)#`)

// stateOrphaned marks the counters of a driver that is no longer configured.
const stateOrphaned = "o"

// parseStats reads the output of "syslog-ng-ctl stats", lines of the form
// SourceName;SourceId;SourceInstance;State;Type;Number. Only the rows of the
// target drivers are used; their SourceId is "<destination>#<n>".
func parseStats(output string) map[int64]store.TargetStats {
	result := map[int64]store.TargetStats{}
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Split(strings.TrimSpace(line), ";")
		if len(fields) != 6 || !strings.HasPrefix(fields[0], "dst.") {
			continue
		}
		match := targetIDPattern.FindStringSubmatch(fields[1])
		if match == nil {
			continue
		}
		id, idErr := strconv.ParseInt(match[1], 10, 64)
		value, valueErr := strconv.ParseInt(fields[5], 10, 64)
		if idErr != nil || valueErr != nil {
			continue
		}
		stats := result[id]
		switch fields[4] {
		case "written":
			stats.Written += value
		case "queued":
			if fields[3] != stateOrphaned {
				stats.Queued += value
			}
		case "dropped":
			stats.Dropped += value
		default:
			continue
		}
		result[id] = stats
	}
	return result
}
