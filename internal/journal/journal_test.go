package journal

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/store"
)

func line(fields ...string) string { return strings.Join(fields, "\t") }

func TestParseTargets(t *testing.T) {
	fields := []string{"2", "1765620000.250", "s_sg_l3", "192.0.2.7", "accepted", "g1/rfc5424/8192", "4", "6", "h", "p", "1", "x"}
	for value, want := range map[string][]int64{"": {}, "3": {3}, "1,12": {1, 12}} {
		m, err := Parse(line(append(fields, value)...))
		if err != nil || m.Targets == nil || !slices.Equal(m.Targets, want) {
			t.Errorf("%q: %v, %v", value, m.Targets, err)
		}
	}
	if _, err := Parse(line(append(fields, "1,x")...)); !errors.Is(err, ErrFormat) {
		t.Errorf("invalid target: %v", err)
	}
}

func TestParseAcceptedMessage(t *testing.T) {
	m, err := Parse(line("2", "1765620000.250", "s_sg_l3", "::ffff:192.0.2.7", "accepted", "g1/rfc5424/8192", "4", "6", "web%2d01", "sshd", "17", "a%20%c3%a4%ff%1b", ""))
	if err != nil {
		t.Fatal(err)
	}
	want := store.Message{Time: time.UnixMilli(1765620000250), ListenerID: 3, Address: "192.0.2.7", Verdict: store.VerdictAccepted,
		Facility: 4, Severity: 6, Host: "web-01", Program: "sshd", Size: 17, Text: "a ä\uFFFD\uFFFD", Targets: []int64{}}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("message = %+v, want %+v", m, want)
	}
}

func TestParseRejectsOtherLines(t *testing.T) {
	valid := []string{"2", "1765620000.250", "s_sg_l3", "192.0.2.7", "accepted", "g1/rfc5424/8192", "4", "6", "h", "p", "1", "x", ""}
	for index, value := range map[int]string{0: "1", 1: "NaN", 2: "s_other", 3: "host", 4: "ok", 6: "24", 7: "8", 10: "-", 11: "%zz"} {
		fields := append([]string(nil), valid...)
		fields[index] = value
		if _, err := Parse(line(fields...)); !errors.Is(err, ErrFormat) {
			t.Errorf("field %d = %q: %v", index, value, err)
		}
	}
	if _, err := Parse("text"); !errors.Is(err, ErrFormat) {
		t.Errorf("text: %v", err)
	}
}

func TestReason(t *testing.T) {
	const modern, legacy = "<34>1 - - - - - - x", "<34>Oct 11 22:14:15 host app: x"
	for _, test := range []struct {
		mode store.Mode
		raw  string
		want string
	}{
		{store.ModeRFC5424, "text", ReasonNoPriority},
		{store.ModeRFC5424, "27 " + modern, ReasonFraming},
		{store.ModeRFC5424, "<192>1 x", ReasonBadPriority},
		{store.ModeRFC5424, "<034>1 x", ReasonBadPriority},
		{store.ModeRFC5424, modern, ReasonBadHeader},
		{store.ModeRFC5424, legacy, ReasonIsRFC3164},
		{store.ModeRFC5424, "<34>x", ReasonNotRFC5424},
		{store.ModeRFC3164, modern, ReasonIsRFC5424},
		{store.ModeRFC3164, "<34>x", ReasonNotRFC3164},
		{store.ModeTolerant, "<34>x", ReasonParser},
	} {
		if got := (unit{mode: test.mode, maxSize: 100}).reason(test.raw, len(test.raw)); got != test.want {
			t.Errorf("%s %q: %s, want %s", test.mode, test.raw, got, test.want)
		}
	}
	if got := (unit{mode: store.ModeTolerant, maxSize: 100}).reason(modern, 101); got != ReasonTooLarge {
		t.Errorf("size: %s", got)
	}
}
