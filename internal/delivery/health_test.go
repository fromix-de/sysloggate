package delivery

import (
	"testing"
	"time"

	"github.com/fromix-de/sysloggate/internal/store"
)

func TestHealth(t *testing.T) {
	start := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	names := map[int64]string{1: "siem", 2: "archive"}
	var h health
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }

	waiting := map[int64]time.Time{1: start}
	if got := h.update(names, waiting, nil, at(2)); len(got) != 0 {
		t.Errorf("a short delay is reported: %v", got)
	}
	got := h.update(names, waiting, nil, at(6))
	if len(got) != 1 || got[0] != (Problem{"siem", Waiting, start}) {
		t.Fatalf("waiting target: %v", got)
	}
	if got := h.update(names, waiting, nil, at(7)); len(got) != 0 || len(h.problems(at(7))) != 1 {
		t.Errorf("reported twice or not shown: %v, %v", got, h.problems(at(7)))
	}
	if got := h.update(names, waiting, nil, at(6+6*60)); len(got) != 1 {
		t.Errorf("a lasting problem is not reported again: %v", got)
	}
	h.settle()
	if got := h.problems(at(400)); len(got) != 0 {
		t.Errorf("solved problem: %v", got)
	}

	// Every loss is reported at once and shown for a day.
	for minute := 401; minute < 403; minute++ {
		if got := h.update(names, nil, map[int64]bool{2: true}, at(minute)); len(got) != 1 || got[0].State != Uncertain || got[0].Name != "archive" {
			t.Errorf("loss: %v", got)
		}
	}
	h.settle()
	if len(h.problems(at(500))) != 1 || len(h.problems(at(500+24*60))) != 0 {
		t.Error("a loss is shown for one day")
	}

	targets := []store.Target{{ID: 1, Name: "siem", Enabled: true}, {ID: 3, Name: "off"}}
	h.unknown(targets, at(2000))
	if got := h.unknown(targets, at(2006)); len(got) != 1 || got[0].State != Unknown {
		t.Errorf("syslog-ng without an answer: %v", got)
	}
	if state, name := ParseDetail(EventDetail(got[0])); state != Waiting || name != "siem" {
		t.Errorf("detail: %s %s", state, name)
	}
}
