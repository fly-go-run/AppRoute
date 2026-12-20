package group

import (
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestCheckPathBounded(t *testing.T) {
	for _, failures := range []int{0, 1, 100} {
		var generation atomic.Uint64
		generation.Store(3)
		var ms []*fm
		for i := range 100 {
			m := newFM(strconv.Itoa(i))
			if i < failures {
				m.probeErr = errors.New("offline")
			}
			ms = append(ms, m)
		}
		g := auto(t, ModeURLTest, AutoOptions{Env: Env{Generation: generation.Load}}, ms...)
		g.CheckPath(2)
		g.CheckPath(3)
		total := int32(0)
		for _, m := range ms {
			total += m.probes.Load()
		}
		t.Logf("100 members, %d failures, %d probes", failures, total)
		if total != int32(min(2, failures+1)) {
			t.Fatal("wrong probe count", total)
		}
		if failures == 1 && g.Now() != "1" {
			t.Fatal("failed to change node")
		}
		g.CheckFresh()
		if ms[99].probes.Load() != 1 {
			t.Fatal("explicit check was limited")
		}
	}
}

func TestCheckPathStopsOnNetworkChange(t *testing.T) {
	var gen atomic.Uint64
	a, b := newFM("a"), newFM("b")
	a.probeHold = make(chan struct{})
	a.probeErr = errors.New("old path")
	g := auto(t, ModeURLTest, AutoOptions{Env: Env{Generation: gen.Load}}, a, b)
	done := make(chan struct{})
	go func() { g.CheckPath(0); close(done) }()
	waitFor(t, "first member", func() bool { return a.inFlight.Load() > 0 })
	gen.Add(1)
	close(a.probeHold)
	<-done
	if b.probes.Load() != 0 {
		t.Fatal("probed a stale path")
	}
}
