package group

import (
	"context"
	"errors"
	"sort"
	"time"
)

// Fast failover. A node that accepts the TCP connection and never answers would cost the first request the whole dial
// budget, and the group would keep the member until a check marks it dead. So the group dials its choice and, when that
// has not completed within its own allowance, starts the next candidate beside it; the first to complete wins and the
// others are closed.
//
// Each candidate writes the app's first bytes (Dial.First) inside its own attempt, so a node that takes the connection and
// then fails on the first write loses the race as well. Only the winner's attempt is committed: its Consumed, its Entry and
// its connection; every other attempt is cancelled and a connection it still produces is closed.

const (
	raceMinWait     = 800 * time.Millisecond
	raceMaxWait     = 2 * time.Second
	raceMaxInFlight = 3
)

// errRaceTimeout is what a member that lost by not answering in time counts as, towards the group's failure logic.
var errRaceTimeout = errors.New("failover: member did not answer in time")

// raceWait is how long a member may take before the next candidate starts: 1.5 times its last delay within [800 ms, 2 s];
// 2 s when it has none, and for a member that is a group (it may race internally, which takes its own members' time).
func (a *AutoGroup) raceWait(m Checked) time.Duration {
	if m.Kind() == KindGroup {
		return raceMaxWait
	}
	d := m.Health(a.o.URL).Delay
	if d == 0 || d == NoDelay {
		return raceMaxWait
	}
	return min(max(time.Duration(d)*time.Millisecond*3/2, raceMinWait), raceMaxWait)
}

// raceSet says whether a dial is raced and from what. first is the member to try, more the candidates after it, called at
// most once and only when the first has not answered in time or failed. A hand-picked member, a group with one member, or a
// list holding a REJECT is not raced: the "failure" of a REJECT is a policy, not a reason to try something else.
func (a *AutoGroup) raceSet() (first Checked, more func() []Checked, ok bool) {
	if len(a.members) < 2 || !a.o.Env.failover() || a.selectedName() != "" {
		return nil, nil, false
	}
	url := a.o.URL
	var firstIdx int
	if a.o.Mode == ModeFallback {
		firstIdx = -1
		for i, m := range a.members {
			if m.Health(url).Alive {
				firstIdx = i
				break
			}
		}
		if firstIdx < 0 {
			return nil, nil, false
		}
		first = a.members[firstIdx]
		more = func() []Checked {
			var out []Checked
			for _, m := range a.members[firstIdx+1:] {
				if m.Health(url).Alive {
					out = append(out, m)
				}
			}
			return out
		}
		a.chk.touch()
	} else {
		first = a.fastest(true, false)
		more = func() []Checked {
			var out []Checked
			for _, m := range a.members {
				if m != first && m.Health(url).Alive {
					out = append(out, m)
				}
			}
			sort.SliceStable(out, func(i, j int) bool { return out[i].Health(url).Delay < out[j].Health(url).Delay })
			return out
		}
		firstIdx = -1
	}
	if a.rejects {
		// Rare: look at the whole list, as a REJECT among the candidates stops the race.
		rest := more()
		if len(rest) == 0 || first.Kind() == KindReject {
			return nil, nil, false
		}
		for _, m := range rest {
			if m.Kind() == KindReject {
				return nil, nil, false
			}
		}
		return first, func() []Checked { return rest }, true
	}
	// Is there a second candidate at all? Looked for without building the list.
	for i, m := range a.members {
		if m == first || (firstIdx >= 0 && i <= firstIdx) {
			continue
		}
		if m.Health(url).Alive {
			return first, more, true
		}
	}
	return nil, nil, false
}

type raceOutcome struct {
	idx int
	res TCPResult
	err error
}

type raceAttempt struct {
	m         Checked
	cancel    context.CancelFunc
	deadline  time.Time
	live      bool // started, no result yet, not given up on
	abandoned bool // given up on to make room or for DIRECT; whatever it produces is closed
}

// race dials first and, as the allowance of each attempt runs out or an attempt fails, the candidates of more.
func (a *AutoGroup) race(ctx context.Context, d *Dial, first Checked, more func() []Checked) (TCPResult, error) {
	pending := []Checked{first}
	loaded := false
	// next is the next candidate to start without taking it off the queue, loading the rest of the list when the first is gone.
	next := func() Checked {
		if len(pending) == 0 && !loaded {
			loaded = true
			pending = more()
		}
		for len(pending) > 0 && d.Dest.Strict && pending[0].Kind() == KindDirect {
			pending = pending[1:] // a strict flow never leaves DIRECT: the member is not even started
		}
		if len(pending) == 0 {
			return nil
		}
		return pending[0]
	}
	if next() == nil {
		return TCPResult{}, ErrStrictDirect
	}

	results := make(chan raceOutcome)
	quit := make(chan struct{})
	defer close(quit)
	var attempts []*raceAttempt
	live := 0
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()

	start := func() {
		m := pending[0]
		pending = pending[1:]
		i := len(attempts)
		// A node's attempt has the node budget whatever the race's own deadline is (A1: a race that may end at DIRECT runs
		// under the OS's), so a silent node still counts as failed in time.
		var actx context.Context
		var cancel context.CancelFunc
		if d.NodeTimeout > 0 && m.Kind() == KindProxy {
			actx, cancel = context.WithTimeout(ctx, d.NodeTimeout)
		} else {
			actx, cancel = context.WithCancel(ctx)
		}
		wait := a.raceWait(m)
		attempts = append(attempts, &raceAttempt{m: m, cancel: cancel, deadline: time.Now().Add(wait), live: true})
		live++
		timer.Reset(wait)
		dd := *d
		dd.Raced = true
		go func() {
			res, err := m.DialTCP(actx, &dd)
			select {
			case results <- raceOutcome{idx: i, res: res, err: err}:
			case <-quit:
				if err == nil && res.Conn != nil {
					_ = res.Conn.Close() // it finished after the race was decided
				}
			}
		}()
	}
	// leave ends the race for every attempt but the winner: they are cancelled, and the ones past their allowance count as
	// failures of their member. The winner's context is left alone: its connection may live on it.
	leave := func(winner int) {
		now := time.Now()
		for i, at := range attempts {
			if i == winner || !at.live {
				continue
			}
			at.cancel()
			if now.After(at.deadline) {
				a.noteFailure(at.m, errRaceTimeout)
			}
		}
	}
	// abandon gives up on an attempt that is past its allowance, to make room or to let DIRECT start.
	abandon := func(at *raceAttempt, now time.Time) {
		at.cancel()
		at.live, at.abandoned = false, true
		live--
		if now.After(at.deadline) {
			a.noteFailure(at.m, errRaceTimeout)
		}
	}

	start()
	var lastErr error
	for {
		select {
		case r := <-results:
			at := attempts[r.idx]
			if at.abandoned {
				if r.err == nil && r.res.Conn != nil {
					_ = r.res.Conn.Close()
				}
				continue
			}
			at.live = false
			live--
			if r.err == nil {
				leave(r.idx)
				res := r.res
				res.Chain = prepend(a.name, res.Chain)
				if res.Consumed > 0 {
					a.noteSuccess() // the first write is part of the dial: nobody else will report it
				}
				return res, nil
			}
			at.cancel()
			lastErr = r.err
			a.noteFailure(at.m, r.err)
			// A failure starts the next candidate at once; DIRECT only when nothing else is alive.
			if n := next(); n != nil && live < raceMaxInFlight && (live == 0 || n.Kind() != KindDirect) {
				start()
			} else if live == 0 {
				return TCPResult{}, lastErr
			}
		case <-timer.C:
			n := next()
			if n == nil {
				continue
			}
			now := time.Now()
			if n.Kind() == KindDirect {
				// Every member before DIRECT failed or ran out of time: none of them stays alive next to it.
				for _, at := range attempts {
					if at.live {
						abandon(at, now)
					}
				}
				start()
				continue
			}
			if live >= raceMaxInFlight {
				// At the cap: give up on the oldest attempt that is past its allowance, so a few silent members cannot hold
				// the race hostage.
				for _, at := range attempts {
					if at.live && now.After(at.deadline) {
						abandon(at, now)
						break
					}
				}
			}
			if live < raceMaxInFlight {
				start()
			}
		case <-ctx.Done():
			leave(-1)
			if lastErr == nil || ctx.Err() != nil {
				lastErr = ctx.Err()
			}
			return TCPResult{}, lastErr
		}
	}
}
