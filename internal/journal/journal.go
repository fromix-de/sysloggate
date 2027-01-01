// Package journal reads the lines syslog-ng writes for every message (see
// the template t_sg_journal in package syslogconf) and explains why a
// message was discarded.
package journal

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/sysloggate/internal/store"
)

// ErrFormat is returned for a line that does not have the expected format.
var ErrFormat = errors.New("not a journal line")

const (
	lineVersion = "2"
	fieldCount  = 13
)

// Parse reads one line: version, time, listener, address, verdict, unit,
// facility, severity, host, program, size, message and targets, separated by
// tabs.
func Parse(line string) (store.Message, error) {
	fields := strings.Split(line, "\t")
	if len(fields) != fieldCount || fields[0] != lineVersion {
		return store.Message{}, ErrFormat
	}
	received, err := parseTime(fields[1])
	if err != nil {
		return store.Message{}, err
	}
	listener, err := strconv.ParseInt(strings.TrimPrefix(fields[2], "s_sg_l"), 10, 64)
	if err != nil {
		return store.Message{}, fmt.Errorf("%w: listener %q", ErrFormat, fields[2])
	}
	address, err := netip.ParseAddr(fields[3])
	if err != nil {
		return store.Message{}, fmt.Errorf("%w: address %q", ErrFormat, fields[3])
	}
	m := store.Message{Time: received, ListenerID: listener, Address: address.Unmap().String(), Verdict: store.Verdict(fields[4]),
		Facility: store.Unparsed, Severity: store.Unparsed}
	if !m.Verdict.Valid() {
		return store.Message{}, fmt.Errorf("%w: verdict %q", ErrFormat, fields[4])
	}
	if m.Size, err = strconv.Atoi(fields[10]); err != nil {
		return store.Message{}, fmt.Errorf("%w: size %q", ErrFormat, fields[10])
	}
	if m.Text, err = decode(fields[11]); err != nil {
		return store.Message{}, err
	}
	if m.Verdict == store.VerdictDiscarded {
		unit, err := parseUnit(fields[5])
		if err != nil {
			return store.Message{}, err
		}
		m.Reason = unit.reason(m.Text, m.Size)
	}
	if m.Verdict == store.VerdictAccepted {
		if m.Targets, err = store.ParseIDs(fields[12]); err != nil {
			return store.Message{}, fmt.Errorf("%w: %w", ErrFormat, err)
		}
	}
	// Only these messages were parsed; for the others syslog-ng reports the
	// defaults of an unparsed message.
	if m.Verdict != store.VerdictAccepted && m.Verdict != store.VerdictLimited {
		return m, nil
	}
	return m, parseHeader(&m, fields)
}

func parseHeader(m *store.Message, fields []string) error {
	var err error
	if m.Facility, err = strconv.Atoi(fields[6]); err != nil || m.Facility < 0 || m.Facility > 23 {
		return fmt.Errorf("%w: facility %q", ErrFormat, fields[6])
	}
	if m.Severity, err = strconv.Atoi(fields[7]); err != nil || m.Severity < 0 || m.Severity > 7 {
		return fmt.Errorf("%w: severity %q", ErrFormat, fields[7])
	}
	if m.Host, err = decode(fields[8]); err != nil {
		return err
	}
	m.Program, err = decode(fields[9])
	return err
}

// parseTime reads Unix time with fractions of a second.
func parseTime(value string) (time.Time, error) {
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil || !(seconds >= 0 && seconds <= math.MaxUint32) { // also refuses NaN
		return time.Time{}, fmt.Errorf("%w: time %q", ErrFormat, value)
	}
	return time.UnixMilli(int64(math.Round(seconds * 1000))), nil
}

// decode reverses url-encode and replaces bytes that are not valid UTF-8 and
// control characters, so that the text can be shown and searched. The raw
// text of a rejected message has not been cleaned by syslog-ng.
func decode(value string) (string, error) {
	text, err := url.PathUnescape(value)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrFormat, err)
	}
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c >= 0x7f && c < 0xa0 {
			return '�'
		}
		return c
	}, strings.ToValidUTF8(text, "�")), nil
}

// Reasons of discarded messages; also i18n keys (reason.<key>).
const (
	ReasonTooLarge    = "too_large"    // above the size limit of the group
	ReasonNoPriority  = "no_priority"  // does not start with <n>
	ReasonFraming     = "framing"      // octet counting on a listener with one message per line
	ReasonBadPriority = "bad_priority" // <n> above 191
	ReasonNotRFC5424  = "not_rfc5424"  // no version 1 after the priority
	ReasonIsRFC3164   = "is_rfc3164"   // RFC 3164 where RFC 5424 is required
	ReasonBadHeader   = "bad_header"   // RFC 5424 with an invalid header or structured data
	ReasonNotRFC3164  = "not_rfc3164"  // timestamp or host name missing
	ReasonIsRFC5424   = "is_rfc5424"   // RFC 5424 where RFC 3164 is required
	ReasonParser      = "parser"       // rejected for another reason
)

// Reasons lists all reasons.
var Reasons = []string{ReasonTooLarge, ReasonFraming, ReasonNoPriority, ReasonBadPriority, ReasonNotRFC5424, ReasonIsRFC3164, ReasonBadHeader,
	ReasonNotRFC3164, ReasonIsRFC5424, ReasonParser}

// FixedByTolerant reports whether the tolerant format accepts messages that
// were discarded for reason.
func FixedByTolerant(reason string) bool {
	switch reason {
	case ReasonNotRFC5424, ReasonIsRFC3164, ReasonBadHeader, ReasonNotRFC3164, ReasonIsRFC5424:
		return true
	}
	return false
}

// unit holds the filter that discarded a message.
type unit struct {
	mode    store.Mode
	maxSize int
}

// parseUnit reads "<key>/<mode>/<max size>".
func parseUnit(tag string) (unit, error) {
	parts := strings.Split(tag, "/")
	if len(parts) != 3 {
		return unit{}, fmt.Errorf("%w: unit %q", ErrFormat, tag)
	}
	size, err := strconv.Atoi(parts[2])
	if err != nil {
		return unit{}, fmt.Errorf("%w: unit %q", ErrFormat, tag)
	}
	return unit{mode: store.Mode(parts[1]), maxSize: size}, nil
}

var (
	// framingPattern matches the length that octet counting (RFC 6587) puts
	// before a message.
	framingPattern  = regexp.MustCompile(`^[1-9][0-9]{0,5} <[0-9]{1,3}>`)
	priorityPattern = regexp.MustCompile(`^<([0-9]{1,3})>`)
	versionPattern  = regexp.MustCompile(`^<[0-9]{1,3}>1 `)
	// legacyPattern matches the start of an RFC 3164 timestamp.
	legacyPattern = regexp.MustCompile(`^<[0-9]{1,3}>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-9][0-9] `)
)

// reason repeats the checks of the generated configuration in their order.
func (u unit) reason(raw string, size int) string {
	if size > u.maxSize {
		return ReasonTooLarge
	}
	priority := priorityPattern.FindStringSubmatch(raw)
	if priority == nil {
		if framingPattern.MatchString(raw) {
			return ReasonFraming
		}
		return ReasonNoPriority
	}
	if value, err := strconv.Atoi(priority[1]); err != nil || value > 191 || len(priority[1]) > 1 && priority[1][0] == '0' {
		return ReasonBadPriority
	}
	current, legacy := versionPattern.MatchString(raw), legacyPattern.MatchString(raw)
	switch {
	case u.mode == store.ModeRFC5424 && current:
		return ReasonBadHeader
	case u.mode == store.ModeRFC5424 && legacy:
		return ReasonIsRFC3164
	case u.mode == store.ModeRFC5424:
		return ReasonNotRFC5424
	case u.mode == store.ModeRFC3164 && current:
		return ReasonIsRFC5424
	case u.mode == store.ModeRFC3164:
		return ReasonNotRFC3164
	}
	return ReasonParser
}
