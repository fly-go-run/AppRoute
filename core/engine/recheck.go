package engine

import (
	"context"
	"sync"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// A group whose last check found every member dead is measured again soon, whatever the lazy setting says (UX2c).
//
// Why: a lazy url-test / fallback group only checks while it is "in use" (touched within one interval), and a
// check that ran while the connection to the nodes was not really usable (the first seconds after a network change,
// a DNS outage the path monitor never reported, a stalled machine) records a timeout for every member. Nothing else
// replaces those records until the group is touched and its next interval comes, so the nodes page kept showing 超时
// for nodes that carried traffic. Members that all failed together say more about the moment than about the nodes, so
// that state is re-measured after recheckDelays, then at the pace of recheckSteady, until a member answers.
//
// Not while the network is offline or a quiet window is open (the check after the window is the one that counts), and
// a group that is not all-dead is never probed by this: lazy groups keep their intent.
var (
	recheckPoll   = 2 * time.Second
	recheckDelays = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}
	recheckSteady = 5 * time.Minute // 自动选择's own interval
)

// recheckPlan decides, per group and moment, whether a re-measure is due. Pure state: tests drive it with a clock.
type recheckPlan struct {
	delays []time.Duration
	steady time.Duration
	groups map[string]*recheckState
}

type recheckState struct {
	attempt  int
	next     time.Time
	inflight bool
}

func newRecheckPlan(delays []time.Duration, steady time.Duration) *recheckPlan {
	return &recheckPlan{delays: delays, steady: steady, groups: map[string]*recheckState{}}
}

// due reports whether group should be re-measured now. allDead is what the caller just saw; a group that is not dead
// is forgotten, so its next failure starts again from the first delay. The caller reports the check with started and
// ended.
func (p *recheckPlan) due(group string, allDead bool, now time.Time) bool {
	if !allDead {
		delete(p.groups, group)
		return false
	}
	st := p.groups[group]
	if st == nil {
		// First sighting: the check that found it may still be settling, wait the first delay before looking again.
		p.groups[group] = &recheckState{next: now.Add(p.delay(0))}
		return false
	}
	return !st.inflight && !now.Before(st.next)
}

func (p *recheckPlan) delay(attempt int) time.Duration {
	if attempt < len(p.delays) {
		return p.delays[attempt]
	}
	return p.steady
}

func (p *recheckPlan) started(group string, now time.Time) {
	if st := p.groups[group]; st != nil {
		st.attempt++
		st.inflight = true
		st.next = now.Add(p.delay(st.attempt))
	}
}

func (p *recheckPlan) ended(group string) {
	if st := p.groups[group]; st != nil {
		st.inflight = false
	}
}

var recheck struct {
	mu     sync.Mutex
	plan   *recheckPlan
	cancel context.CancelFunc
	wake   chan struct{}
}

// The signal is a hint. Re-read the latest state after every change so a
// rapid offline/online transition cannot leave the poller parked.
func notifyRecheckWatch() {
	recheck.mu.Lock()
	defer recheck.mu.Unlock()
	select {
	case recheck.wake <- struct{}{}:
	default:
	}
}

// startRecheckWatch begins the polling loop of a running core; stopRecheckWatch (core stop) ends it.
func startRecheckWatch() {
	recheck.mu.Lock()
	defer recheck.mu.Unlock()
	if recheck.cancel != nil {
		recheck.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	recheck.cancel = cancel
	recheck.plan = newRecheckPlan(recheckDelays, recheckSteady)
	recheck.wake = make(chan struct{}, 1)
	go watchDeadGroups(ctx, recheckPoll, recheck.wake, func(now time.Time) {
		recheckTick(ctx, now)
		evaluateChoices(true)
	})
}

func stopRecheckWatch() {
	recheck.mu.Lock()
	defer recheck.mu.Unlock()
	if recheck.cancel != nil {
		recheck.cancel()
		recheck.cancel = nil
		recheck.wake = nil
	}
}

// resetRecheck forgets what the plan knew (a network change starts the story over: its own check follows). The plan
// is replaced, not emptied: a retry that began before the change and ends after it must not clear the in-flight mark
// of a retry the new plan started for the same group (recheckTick compares the plan pointer).
func resetRecheck() {
	recheck.mu.Lock()
	defer recheck.mu.Unlock()
	if recheck.plan != nil {
		recheck.plan = newRecheckPlan(recheck.plan.delays, recheck.plan.steady)
	}
}

func watchDeadGroups(ctx context.Context, poll time.Duration, wake <-chan struct{}, tick func(time.Time)) {
	// Offline, asleep and quiet windows already suppress all checks.
	// Park the timer itself as well, resuming on the next enabled event.
	var ticker *time.Ticker
	var ticks <-chan time.Time
	for {
		if backgroundChecksEnabled() {
			if ticker == nil {
				ticker = time.NewTicker(poll)
				ticks = ticker.C
			}
		} else if ticker != nil {
			ticker.Stop()
			ticker, ticks = nil, nil
		}
		select {
		case <-ctx.Done():
			if ticker != nil {
				ticker.Stop()
			}
			return
		case <-wake:
		case now := <-ticks:
			tick(now)
		}
	}
}

func recheckTick(ctx context.Context, now time.Time) {
	if ctx.Err() != nil || !running.Load() || !networkUsable() {
		return
	}
	groups := checkedGroups()
	for name, pd := range groups {
		recheck.mu.Lock()
		plan := recheck.plan
		due := plan != nil && plan.due(name, groupAllDead(pd), now)
		if due {
			plan.started(name, now)
		}
		recheck.mu.Unlock()
		if !due {
			continue
		}
		// All members dead says as much about the network as about the nodes: ask it (N4). The retry schedule paces the
		// probe, and it does nothing while one is running.
		startLateProbe("all-nodes-failed")
		go func() {
			pd.CheckFresh()
			endRetry(plan, name)
		}()
	}
}

// endRetry marks the retry of group over, unless the plan it belongs to was replaced meanwhile.
func endRetry(plan *recheckPlan, group string) {
	recheck.mu.Lock()
	defer recheck.mu.Unlock()
	if recheck.plan == plan {
		plan.ended(group)
	}
}

// networkUsable is false while the network is offline or its quiet window is open.
func networkUsable() bool {
	network.mu.Lock()
	defer network.mu.Unlock()
	return network.state == NetOnline && !network.pending
}

// groupAllDead reports whether the group's last check, with the group's own probe URL, found every member dead. A
// member that was never checked counts as alive (exit.Health), and a group that can end in REJECT / PASS (a hollow group) never
// counts: it would fail every time.
func groupAllDead(pd V2X.Checker) bool {
	url := pd.URL()
	members := pd.Members()
	if url == "" || len(members) == 0 {
		return false
	}
	for _, m := range members {
		if m.Kind() == V2X.KindReject {
			return false
		}
		node, ok := m.(V2X.Checked)
		if !ok || node.Health(url).Alive {
			return false
		}
	}
	return true
}
