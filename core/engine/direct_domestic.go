package engine

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// DNS6 (docs/specs/DNS6-domestic-names-direct-dns.md): an Apple name that DIRECT dials is looked up in the domestic
// resolvers and in the system's at once. A network whose DNS forwards abroad answers Apple's GSLB with a far edge (office,
// 2026-11-02: Singapore, 20 % loss); the domestic public resolvers answer with a nearby CDN. Everything else keeps the
// system resolver alone.

// domesticGrace is how long a system answer that came first waits for the domestic one.
const domesticGrace = 300 * time.Millisecond

// lookupAnswer is the outcome of one resolver's lookup.
type lookupAnswer struct {
	ips []netip.Addr
	err error
}

func (a *lookupAnswer) usable() bool { return a != nil && a.err == nil && len(a.ips) > 0 }

// domesticFor says the name of t is looked up in the domestic resolvers too. A TCP flow whose system answer (the hint the
// extension passes) is a local-network address keeps the system's: the name is an office host the public resolvers cannot
// know, or know with another address. The app's own address of a sniffed name (SN1) counts the same way.
func (x *direct) domesticFor(t *V2X.Dest, tcp bool) bool {
	if x.o.domestic == nil || x.o.domesticName == nil {
		return false
	}
	if _, err := netip.ParseAddr(t.Host); err == nil {
		return false
	}
	if tcp && t.SystemAddr.IsValid() && x.o.isLocal(t.SystemAddr) {
		return false
	}
	if a := x.appAddr(t); tcp && a.IsValid() && x.o.isLocal(a) {
		return false
	}
	return x.o.domesticName(t.Host)
}

// resolveName is the name of t through the direct resolver: the system's alone, or for an Apple name the race below. alt is
// set for TCP when the domestic answer was chosen (see systemLater).
func (x *direct) resolveName(ctx context.Context, t *V2X.Dest, tcp bool) ([]netip.Addr, *systemLater, error) {
	if !x.domesticFor(t, tcp) {
		ips, err := x.lookup(ctx, t.Host)
		return ips, nil, err
	}
	return x.lookupApple(ctx, t.Host, tcp)
}

// systemLater is the system lookup of a name whose domestic answer was chosen: its addresses join the dial after the
// head start (dialName), or at once when none of the domestic ones connected. The lookup runs under the context the caller
// closes it with.
type systemLater struct {
	ch     <-chan lookupAnswer
	got    *lookupAnswer // the answer, once the race has taken it
	cancel context.CancelFunc
}

// close ends the lookup if it is still running. Safe on nil.
func (s *systemLater) close() {
	if s != nil {
		s.cancel()
	}
}

// anyLocal: one of ips is a local-network address.
func (x *direct) anyLocal(ips []netip.Addr) bool {
	for _, ip := range ips {
		if x.o.isLocal(ip) {
			return true
		}
	}
	return false
}

// afterLookupsStarted is a test hook between starting the two lookups and waiting for them: a test holds the wait until both
// answers are in, the case select would otherwise pick between at random.
var afterLookupsStarted = func() {}

// lookupApple asks the domestic and the system resolver at once and picks the answer:
//   - a domestic answer with addresses wins, unless the system answer is already in and holds a local-network address;
//   - a domestic failure or empty answer leaves the system's, waited for as a plain lookup would;
//   - a system answer that comes first waits at most the grace period for the domestic one; a system error does not cut
//     the wait short (the domestic answer is the one that can still succeed).
//
// For TCP with the domestic answer chosen, alt carries the system lookup for the late wave of the dial; every other way out
// ends it.
func (x *direct) lookupApple(ctx context.Context, host string, tcp bool) (ips []netip.Addr, alt *systemLater, err error) {
	lctx, cancel := context.WithCancel(ctx)
	answer := func(fn func(context.Context, string) ([]netip.Addr, error)) <-chan lookupAnswer {
		ch := make(chan lookupAnswer, 1)
		go func() {
			var a lookupAnswer
			if fn == nil {
				a.err = V2X.ErrNoAddress
			} else {
				a.ips, a.err = fn(lctx, host)
			}
			ch <- a
		}()
		return ch
	}
	sysCh, domCh := answer(x.o.resolve), answer(x.o.domestic)
	afterLookupsStarted()
	sys := &systemLater{ch: sysCh, cancel: cancel}
	keep := false
	defer func() {
		if !keep {
			cancel()
		}
	}()
	system := func() ([]netip.Addr, *systemLater, error) {
		ips, err := x.answered(sys.got.ips, sys.got.err)
		return ips, nil, err
	}
	domestic := func(a *lookupAnswer) ([]netip.Addr, *systemLater, error) {
		ips, err := x.answered(a.ips, a.err)
		if tcp && err == nil {
			keep = true
			return ips, sys, nil
		}
		return ips, nil, err
	}

	wait := x.o.domesticWait
	if wait <= 0 {
		wait = domesticGrace
	}
	var domAns *lookupAnswer
	var grace <-chan time.Time
	for {
		select {
		case a := <-sysCh:
			sysCh = nil
			sys.got = &a
			switch {
			case a.usable() && (domAns != nil || x.anyLocal(a.ips)):
				// The domestic lookup already failed, or the answer is the local network's: nothing to wait for.
				return system()
			case a.usable():
				t := time.NewTimer(wait)
				defer t.Stop()
				grace = t.C
			case domAns != nil:
				return system() // both failed: the system's error is the one a plain lookup would give
			}
		case a := <-domCh:
			domCh = nil
			domAns = &a
			if a.usable() {
				// Both answers can be ready at once (both cached) and select picks at random: the system's, if it is in and
				// local, still beats this one.
				if sysCh != nil {
					select {
					case s := <-sysCh:
						sysCh = nil
						sys.got = &s
					default:
					}
				}
				if sys.got != nil && sys.got.usable() && x.anyLocal(sys.got.ips) {
					return system()
				}
				return domestic(&a)
			}
			if sys.got != nil {
				return system()
			}
		case <-grace:
			return system()
		case <-ctx.Done():
			return nil, nil, x.fail(fmt.Errorf("dns resolve failed: %w", ctx.Err()), false)
		}
	}
}
