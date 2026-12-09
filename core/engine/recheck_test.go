package engine

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// The plan with a fake clock: nothing on the first sighting, one retry per delay, the steady pace after the delays, a
// healthy sighting starts the story over, and a check in flight is not doubled.
func TestRecheckPlanFollowsTheDelays(t *testing.T) {
	p := newRecheckPlan([]time.Duration{5 * time.Second, 15 * time.Second}, time.Minute)
	t0 := time.Unix(1000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }

	if p.due("g", false, at(0)) {
		t.Fatal("a healthy group is due")
	}
	if p.due("g", true, at(0)) {
		t.Fatal("due at the first sighting: the check that found it is still settling")
	}
	if p.due("g", true, at(4)) {
		t.Fatal("due before the first delay")
	}
	if !p.due("g", true, at(5)) {
		t.Fatal("not due after the first delay")
	}
	p.started("g", at(5))
	if p.due("g", true, at(25)) {
		t.Fatal("due while the retry is still in flight")
	}
	p.ended("g")
	if p.due("g", true, at(19)) {
		t.Fatal("due before the second delay (15 s after the first retry)")
	}
	if !p.due("g", true, at(20)) {
		t.Fatal("not due after the second delay")
	}
	p.started("g", at(20))
	p.ended("g")
	if p.due("g", true, at(79)) || !p.due("g", true, at(80)) {
		t.Fatal("after the delays the pace is the steady one (60 s)")
	}
	p.started("g", at(80))
	p.ended("g")
	if p.due("g", true, at(139)) || !p.due("g", true, at(140)) {
		t.Fatal("the steady pace does not speed up or stop")
	}
	if p.due("g", false, at(141)) {
		t.Fatal("a recovered group is due")
	}
	if p.due("g", true, at(142)) || p.due("g", true, at(146)) || !p.due("g", true, at(147)) {
		t.Fatal("a new failure did not start again from the first delay")
	}
}

// A retry that began before a network change and ends after it must not clear the in-flight mark of the retry the
// new plan started for the same group: the next tick would start a second concurrent check.
func TestStaleRetryDoesNotClearTheNewPlansInflightMark(t *testing.T) {
	t0 := time.Unix(1000, 0)
	recheck.mu.Lock()
	recheck.plan = newRecheckPlan([]time.Duration{time.Second}, time.Minute)
	old := recheck.plan
	old.due("g", true, t0)
	old.started("g", t0.Add(time.Second))
	recheck.mu.Unlock()
	t.Cleanup(func() { recheck.mu.Lock(); recheck.plan = nil; recheck.mu.Unlock() })

	resetRecheck() // the network changed while the old retry is still running

	recheck.mu.Lock()
	fresh := recheck.plan
	if fresh == old {
		recheck.mu.Unlock()
		t.Fatal("the plan was not replaced")
	}
	fresh.due("g", true, t0.Add(10*time.Second))
	if !fresh.due("g", true, t0.Add(11*time.Second)) {
		recheck.mu.Unlock()
		t.Fatal("the new plan is not due after its first delay")
	}
	fresh.started("g", t0.Add(11*time.Second))
	recheck.mu.Unlock()

	endRetry(old, "g") // the old retry finishes late

	recheck.mu.Lock()
	defer recheck.mu.Unlock()
	if fresh.due("g", true, t0.Add(time.Hour)) {
		t.Fatal("a stale retry cleared the new plan's in-flight mark: a second concurrent check would start")
	}
	fresh.ended("g")
	if !fresh.due("g", true, t0.Add(time.Hour)) {
		t.Fatal("the new plan's own retry did not end normally")
	}
}

// fastRecheck shortens the retry pace for the test; the values are read when the core starts.
func fastRecheck(t *testing.T) {
	t.Helper()
	oldPoll, oldDelays, oldSteady := recheckPoll, recheckDelays, recheckSteady
	recheckPoll, recheckDelays, recheckSteady = 20*time.Millisecond, []time.Duration{100 * time.Millisecond, 150 * time.Millisecond}, 200*time.Millisecond
	t.Cleanup(func() { recheckPoll, recheckDelays, recheckSteady = oldPoll, oldDelays, oldSteady })
}

// switchableAuto starts a core whose 自动选择 probe is a local server that answers 503 (dead) or 204 (alive) as `up`
// says. The periodic checks are an hour apart, so the only checks are the one at start and the ones under test.
func switchableAuto(t *testing.T, up bool) (isUp *atomic.Bool, checks *atomic.Int32) {
	t.Helper()
	localProbes(t)
	oldAutoI := autoCheckInterval
	autoCheckInterval = 3600
	t.Cleanup(func() { autoCheckInterval = oldAutoI })
	isUp, checks = new(atomic.Bool), new(atomic.Int32)
	isUp.Store(up)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(20 * time.Millisecond)
		if isUp.Load() {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			checks.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	autoTestURL = srv.URL + "/204"
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "N"), "MATCH,DIRECT")
	return isUp, checks
}

func autoAllDead() bool {
	pd, ok := checkedGroups()[AutoGroup]
	return ok && groupAllDead(pd)
}

// The case of the installed build: every member timed out (here: the probe answered the wrong status, the way a
// check on a half-up network fails), the group is lazy and nobody touches it, and no network change comes. The shown
// delay must not stay: the group measures itself again and the nodes are alive.
func TestAllDeadGroupIsMeasuredAgainWithoutTouchOrNetworkChange(t *testing.T) {
	fastRecheck(t)
	up, checks := switchableAuto(t, false)
	waitUntil(t, 3*time.Second, "the start check to find every member dead", autoAllDead)

	up.Store(true)
	before := checks.Load()
	waitUntil(t, 3*time.Second, "the group to be measured again", func() bool { return !autoAllDead() })
	if checks.Load() <= before {
		t.Fatal("recovered without a check reaching the server")
	}
	pd := checkedGroups()[AutoGroup]
	for _, x := range pd.Members() {
		h := x.(V2X.Checked).Health(pd.URL())
		history := x.(V2X.Reporter).Info().History
		if !h.Alive || h.Delay == 0 || h.Delay == 0xffff || len(history) == 0 || history[len(history)-1].Delay == 0 {
			t.Fatalf("member %s is still shown as timed out: health %+v history %+v", x.Name(), h, history)
		}
	}
}

// A group that is still dead after a retry is tried again, at the steady pace, and not given up on.
func TestAllDeadGroupKeepsBeingMeasuredAtTheSteadyPace(t *testing.T) {
	fastRecheck(t)
	_, checks := switchableAuto(t, false)
	waitUntil(t, 3*time.Second, "the start check", autoAllDead)
	before := checks.Load()
	waitUntil(t, 5*time.Second, "four more checks", func() bool { return checks.Load() >= before+4 })
}

// A healthy group is not probed by the retry: lazy groups keep their intent.
func TestHealthyGroupIsNotProbedByTheRecheck(t *testing.T) {
	fastRecheck(t)
	_, checks := switchableAuto(t, true)
	time.Sleep(600 * time.Millisecond) // the start check, mihomo's result reuse
	before := checks.Load()
	time.Sleep(time.Second)
	if n := checks.Load() - before; n != 0 {
		t.Fatalf("%d probes of a healthy, unused group", n)
	}
}

// While the network is offline or its quiet window is open nothing is probed: that check is the window's, and it
// recovers the group.
func TestAllDeadGroupIsNotMeasuredWhileOfflineOrQuiet(t *testing.T) {
	fastRecheck(t)
	shortQuietWindow(t, 900*time.Millisecond)
	useReadinessProbe(t, unreachableProbeURL) // the window runs to its bound
	up, checks := switchableAuto(t, false)
	waitUntil(t, 3*time.Second, "the start check", autoAllDead)

	NetworkChanged(true)
	up.Store(true)
	time.Sleep(100 * time.Millisecond) // a probe already under way
	before := checks.Load()
	time.Sleep(700 * time.Millisecond)
	if n := checks.Load() - before; n != 0 {
		t.Fatalf("%d probes while offline", n)
	}
	NetworkChanged(false)
	time.Sleep(400 * time.Millisecond)
	if n := checks.Load() - before; n != 0 {
		t.Fatalf("%d probes inside the quiet window", n)
	}
	waitUntil(t, 3*time.Second, "the check after the window to recover the group", func() bool { return !autoAllDead() })
}
