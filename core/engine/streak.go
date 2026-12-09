package engine

import (
	"sync"
	"sync/atomic"
	"time"

	log "github.com/fly-go-run/AppRoute/core/internal/corelog"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

// A run of dial failures asks the readiness probe whether the network still works (N4 B).
//
// Why: a degraded access network (a Wi-Fi downlink that drops most frames) makes the flows of every exit time out while
// the link and its addresses stay as they were, so no network event comes. The all-dead recheck sees it only when a
// url-test / fallback group is in the path; a selector hands the dial straight to its node and records no health, so the
// status stayed 在线 through two minutes of timeouts (2026-11-08). A node's failures are not the Internet's, so they never
// set the status themselves: they only start the probe, which decides (a working probe re-checks the groups instead).
//
// streakThreshold network-shaped failures within streakWindow, with no connection established in between, start it; then
// nothing triggers for streakThrottle. Variables so tests can shorten them; they are read when a core starts.
var (
	streakThreshold = 5
	streakWindow    = 10 * time.Second
	streakThrottle  = 30 * time.Second
)

// failureStreak counts the failures of one run. Pure state: tests drive it with a clock.
type failureStreak struct {
	threshold int
	window    time.Duration
	throttle  time.Duration
	times     []time.Time // the counted failures of the current run inside the window, oldest first
	quietTill time.Time   // no trigger before this (the throttle after the last one)
}

func newFailureStreak(threshold int, window, throttle time.Duration) *failureStreak {
	return &failureStreak{threshold: max(threshold, 1), window: window, throttle: throttle}
}

// established ends the run: something got through.
func (s *failureStreak) established() { s.times = s.times[:0] }

// failed records one counted failure at now and reports whether it completes a run, with the run's size and span. A
// trigger clears the run and starts the throttle, during which failures are not recorded at all.
func (s *failureStreak) failed(now time.Time) (fire bool, n int, span time.Duration) {
	if now.Before(s.quietTill) {
		return false, 0, 0
	}
	s.times = append(s.times, now)
	drop := 0
	for drop < len(s.times) && now.Sub(s.times[drop]) > s.window {
		drop++
	}
	s.times = append(s.times[:0], s.times[drop:]...)
	if len(s.times) < s.threshold {
		return false, 0, 0
	}
	n, span = len(s.times), now.Sub(s.times[0])
	s.times = s.times[:0]
	s.quietTill = now.Add(s.throttle)
	return true, n, span
}

// countsAsDialFailure: the core tried an exit (a rule matched) and nothing answered in time, the route was gone or the
// name did not resolve. A refusal means a host answered; REJECT, strict DIRECT and unknown failures say nothing about the
// network, and a flow with no decision was never dialled.
func countsAsDialFailure(e *V2D.Failed) bool {
	if e.Rule == "" && len(e.Chain) == 0 {
		return false
	}
	switch e.Kind {
	case V2D.KindTimeout, V2D.KindOffline, V2D.KindDNS:
		return true
	}
	return false
}

var streak struct {
	mu      sync.Mutex
	s       *failureStreak
	pending atomic.Bool // the run holds a failure: an established flow takes the lock only then
}

// resetFailureStreak gives a starting core a fresh run with the current constants (its own start probe runs anyway).
func resetFailureStreak() {
	streak.mu.Lock()
	defer streak.mu.Unlock()
	streak.s = newFailureStreak(streakThreshold, streakWindow, streakThrottle)
	streak.pending.Store(false)
}

// streakEstablished is the dispatcher observer's Established: every flow passes here, so the common case is one atomic load.
func streakEstablished() {
	if !streak.pending.Load() {
		return
	}
	streak.mu.Lock()
	if streak.s != nil {
		streak.s.established()
	}
	streak.pending.Store(false)
	streak.mu.Unlock()
}

// streakFailed is the dispatcher observer's Failed.
func streakFailed(e *V2D.Failed) {
	if !running.Load() || !countsAsDialFailure(e) {
		return
	}
	streak.mu.Lock()
	s := streak.s
	if s == nil {
		streak.mu.Unlock()
		return
	}
	fire, n, span := s.failed(time.Now())
	streak.pending.Store(len(s.times) > 0)
	streak.mu.Unlock()
	if fire && startProbeAfterFailures() {
		log.Infoln("readiness probe started after %d dial failures in %.1fs", n, span.Seconds())
	}
}

// startProbeAfterFailures starts the late probe and reports whether this call started it: its own guards skip it while
// one runs, a quiet window is open or the network is offline, and then there is nothing to log.
func startProbeAfterFailures() bool {
	network.mu.Lock()
	defer network.mu.Unlock()
	busy := network.cancelProbe != nil
	startLateProbeLocked("dial-failures")
	return !busy && network.cancelProbe != nil
}
