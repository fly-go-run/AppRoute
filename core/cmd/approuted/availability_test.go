package main

import (
	"testing"
	"time"
)

func TestAvailability(t *testing.T) {
	dir := t.TempDir()
	a := newAvailability(dir, ":1053", "")
	start := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	a.record(start.AddDate(0, 0, -7), "dns", false, false)
	a.record(start.Add(-time.Minute), "dns", false, false)
	a.record(start, "dns", true, true)
	a.record(start, "dns", false, true)
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	b := newAvailability(dir, ":1053", "")
	if len(b.days) != 2 || b.days["2026-12-14"]["dns"][23].Total != 1 || b.days["2026-12-15"]["dns"][0] != (hourStats{Total: 2, Failed: 1, Slow: 1}) {
		t.Fatal(b.days)
	}
	if localListener(":1053") != "127.0.0.1:1053" || len(b.probes) != 1 {
		t.Fatal("listener configuration")
	}
}
