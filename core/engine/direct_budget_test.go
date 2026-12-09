package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2G "github.com/fly-go-run/AppRoute/V2/group"
)

// A1 (docs/specs/A1-direct-dial-budget.md): a DIRECT dial gets the OS's patience, a node attempt keeps the node budget,
// the system's addresses join after a fixed head start, and a dial nobody waits for ends. The budgets are shortened here;
// fake sockets carry the timing, the real socket pair carries the close semantics.

const (
	testNodeBudget = 200 * time.Millisecond
	testCeiling    = 2 * time.Second
	slowConnect    = 600 * time.Millisecond // longer than the node budget, well inside the ceiling
)

var (
	slowAddr = netip.MustParseAddr("203.0.113.7")
	deadAddr = netip.MustParseAddr("203.0.113.9")
)

// timedDial is one dial a timedSockets was asked for: when it started and ended, and how.
type timedDial struct {
	addrs      []netip.AddrPort
	start, end time.Time
	err        error
}

// timedSockets is a fake sockets with a clock: an address in after connects that long after the dial began, one in hang
// never answers, any other connects at once; dialTo, when set, makes the connection (a real one, for the relay tests).
// Every dial is recorded with the moment its attempt ended.
type timedSockets struct {
	mu     sync.Mutex
	after  map[netip.Addr]time.Duration
	hang   map[netip.Addr]bool
	dialTo func() (net.Conn, error)
	dials  []*timedDial
	seen   chan context.Context // when set, every dial's context is sent to it
}

func (s *timedSockets) dial(ctx context.Context, addrs []netip.AddrPort, _ familyPref) (net.Conn, error) {
	rec := &timedDial{addrs: slices.Clone(addrs), start: time.Now()}
	s.mu.Lock()
	s.dials = append(s.dials, rec)
	s.mu.Unlock()
	if s.seen != nil {
		s.seen <- ctx
	}
	finish := func(c net.Conn, err error) (net.Conn, error) {
		s.mu.Lock()
		rec.end, rec.err = time.Now(), err
		s.mu.Unlock()
		return c, err
	}
	a := addrs[0].Addr()
	var wait <-chan time.Time
	switch {
	case s.hang[a]:
	case s.after[a] > 0:
		wait = time.After(s.after[a])
	default:
		wait = closedTimeChan
	}
	select {
	case <-wait:
	case <-ctx.Done():
		return finish(nil, ctx.Err())
	}
	if s.dialTo != nil {
		return finish(s.dialTo())
	}
	c, peer := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	return finish(c, nil)
}

var closedTimeChan = func() <-chan time.Time { c := make(chan time.Time); close(c); return c }()

func (s *timedSockets) listen(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("no UDP here")
}

func (s *timedSockets) snapshot() []timedDial {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]timedDial, len(s.dials))
	for i, d := range s.dials {
		out[i] = *d
	}
	return out
}

// waitEnded waits until every recorded dial has ended, at most within.
func (s *timedSockets) waitEnded(t *testing.T, within time.Duration) []timedDial {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		ds := s.snapshot()
		open := 0
		for _, d := range ds {
			if d.end.IsZero() {
				open++
			}
		}
		if open == 0 {
			return ds
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d dials still pending after %v", open, len(ds), within)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// budgetNode is a node whose attempt connects after delay (0: never, a black hole). It records how long each attempt
// lasted before its context ended it.
type budgetNode struct {
	name  string
	delay time.Duration
	mu    sync.Mutex
	took  []time.Duration
}

func (n *budgetNode) Name() string                                                  { return n.name }
func (n *budgetNode) Kind() V2X.Kind                                                { return V2X.KindProxy }
func (n *budgetNode) SupportsUDP() bool                                             { return false }
func (n *budgetNode) Unwrap(V2X.Network, bool) V2X.Exit                             { return nil }
func (n *budgetNode) ResetSession()                                                 {}
func (n *budgetNode) Close() error                                                  { return nil }
func (n *budgetNode) Health(string) V2X.Health                                      { return V2X.Health{Alive: true, Delay: 0xffff} }
func (n *budgetNode) Probe(context.Context, string, string, uint64) (uint16, error) { return 0, nil }
func (n *budgetNode) ListenUDP(context.Context, *V2X.Dial) (V2X.UDPResult, error) {
	return V2X.UDPResult{}, V2X.ErrNoUDP
}
func (n *budgetNode) DialTCP(ctx context.Context, _ *V2X.Dial) (V2X.TCPResult, error) {
	start := time.Now()
	var wait <-chan time.Time
	if n.delay > 0 {
		wait = time.After(n.delay)
	}
	select {
	case <-wait:
		c, peer := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, peer) }()
		return V2X.TCPResult{Conn: c, Chain: []string{n.name}}, nil
	case <-ctx.Done():
		n.mu.Lock()
		n.took = append(n.took, time.Since(start))
		n.mu.Unlock()
		return V2X.TCPResult{}, ctx.Err()
	}
}

func (n *budgetNode) attempts() []time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.took)
}

// outcome is how one served flow ended: established with a chain, or failed.
type outcome struct {
	at     time.Duration // since Serve began
	chain  []string
	failed *V2D.Failed
}

type outcomeObserver struct {
	start time.Time
	ch    chan outcome
}

func (o *outcomeObserver) Established(_ *V2D.Flow, e *V2D.Established) V2D.Tracker {
	o.ch <- outcome{at: time.Since(o.start), chain: slices.Clone(e.Chain)}
	return nopTrack{}
}

func (o *outcomeObserver) Failed(_ *V2D.Flow, e *V2D.Failed) {
	f := *e
	o.ch <- outcome{at: time.Since(o.start), failed: &f}
}

// budgetDispatcher serves through x with the test budgets and the engine's own hooks.
func budgetDispatcher(x V2X.Exit, obs V2D.Observer) *V2D.Dispatcher {
	return V2D.New(V2D.Options{
		Source: fixedConfig{x: x}, Observer: obs, IsLocal: localNetwork,
		DialTimeout: testNodeBudget, DirectTimeout: testCeiling, Hangup: watchHangup,
		Classify: func(_ V2X.Network, _ *V2D.Flow, x V2X.Exit, err error) error { return classifyFailure(err, x.Kind()) },
	})
}

// serveTimed serves one flow to meta through x on a pipe and returns how it ended; the app hangs up once it knows.
func serveTimed(t *testing.T, x V2X.Exit, meta V2D.Meta) outcome {
	t.Helper()
	obs := &outcomeObserver{start: time.Now(), ch: make(chan outcome, 1)}
	disp := budgetDispatcher(x, obs)
	app, peer := net.Pipe()
	done := make(chan struct{})
	go func() { disp.Serve(&V2D.Flow{Conn: app, Meta: meta}); close(done) }()
	var o outcome
	select {
	case o = <-obs.ch:
	case <-time.After(testCeiling + 2*time.Second):
		t.Fatal("the flow neither connected nor failed")
	}
	_ = peer.Close()
	<-done
	return o
}

func directWith(socks sockets) *direct {
	return newDirect("DIRECT", directOptions{socks: socks, hintOK: func(h netip.Addr) bool { return !syntheticAddr(h) }})
}

// --- 1 and 3: the budget follows what is attempted ---

func TestDirectAttemptGetsTheCeilingAndANodeTheNodeBudget(t *testing.T) {
	socks := &timedSockets{after: map[netip.Addr]time.Duration{slowAddr: slowConnect}}
	o := serveTimed(t, directWith(socks), V2D.Meta{IP: slowAddr, Port: 443})
	if o.failed != nil || o.at < slowConnect {
		t.Errorf("DIRECT that connects after %v: %+v at %v, want connected", slowConnect, o.failed, o.at)
	}

	node := &budgetNode{name: "Slow", delay: slowConnect}
	o = serveTimed(t, node, V2D.Meta{IP: slowAddr, Port: 443})
	if o.failed == nil || o.failed.Kind != V2X.FailTimeout {
		t.Fatalf("a node that connects after %v: %+v, want a timeout", slowConnect, o)
	}
	if o.at < testNodeBudget || o.at > testNodeBudget+250*time.Millisecond {
		t.Errorf("the node failed after %v, want the node budget %v", o.at, testNodeBudget)
	}
}

func TestProxyOnlyExitFailsAtTheNodeBudget(t *testing.T) {
	for _, tc := range []struct {
		what string
		x    func() V2X.Exit
	}{
		{"a node", func() V2X.Exit { return &budgetNode{name: "Hole"} }},
		{"a url-test group of nodes", func() V2X.Exit {
			g, err := V2G.NewAuto("Auto", []V2G.Checked{&budgetNode{name: "A"}, &budgetNode{name: "B"}},
				V2G.AutoOptions{Mode: V2G.ModeURLTest, Env: V2G.Env{ChecksEnabled: func() bool { return false }}})
			if err != nil {
				t.Fatal(err)
			}
			return g
		}},
	} {
		o := serveTimed(t, tc.x(), V2D.Meta{IP: deadAddr, Port: 443})
		if o.failed == nil || o.failed.Kind != V2X.FailTimeout {
			t.Errorf("%s: %+v, want a timeout", tc.what, o)
			continue
		}
		if o.at > testNodeBudget+250*time.Millisecond {
			t.Errorf("%s: failed after %v, want the node budget %v, not the ceiling %v", tc.what, o.at, testNodeBudget, testCeiling)
		}
	}
}

// --- 2: groups ---

func TestFallbackToDirectGivesTheNodeItsBudgetAndDirectTheCeiling(t *testing.T) {
	node := &budgetNode{name: "Target"}
	socks := &timedSockets{after: map[netip.Addr]time.Duration{slowAddr: slowConnect}}
	g, err := V2G.NewAuto("Target-fallback", []V2G.Checked{node, directWith(socks)},
		V2G.AutoOptions{Mode: V2G.ModeFallback, Env: V2G.Env{ChecksEnabled: func() bool { return false }}})
	if err != nil {
		t.Fatal(err)
	}
	o := serveTimed(t, g, V2D.Meta{IP: slowAddr, Port: 443})
	if o.failed != nil {
		t.Fatalf("failed %+v, want DIRECT to connect", o.failed)
	}
	if want := []string{"Target-fallback", "DIRECT"}; !slices.Equal(o.chain, want) {
		t.Errorf("chain %v, want %v", o.chain, want)
	}
	took := node.attempts()
	if len(took) != 1 || took[0] < testNodeBudget || took[0] > testNodeBudget+150*time.Millisecond {
		t.Errorf("node attempts %v, want one that ended at the node budget %v", took, testNodeBudget)
	}
	if min, max := testNodeBudget+slowConnect, testNodeBudget+slowConnect+400*time.Millisecond; o.at < min || o.at > max {
		t.Errorf("connected after %v, want the node budget and DIRECT's connect time (%v..%v)", o.at, min, max)
	}

	// Both members black holes: the flow ends at the ceiling, and the failure says how long it took.
	hole := &timedSockets{hang: map[netip.Addr]bool{deadAddr: true}}
	g, _ = V2G.NewAuto("Both-dead", []V2G.Checked{&budgetNode{name: "Target"}, directWith(hole)},
		V2G.AutoOptions{Mode: V2G.ModeFallback, Env: V2G.Env{ChecksEnabled: func() bool { return false }}})
	o = serveTimed(t, g, V2D.Meta{IP: deadAddr, Port: 443})
	if o.failed == nil || o.failed.Kind != V2X.FailTimeout {
		t.Fatalf("%+v, want a timeout", o)
	}
	if o.failed.Elapsed < testCeiling || o.failed.Elapsed > testCeiling+300*time.Millisecond {
		t.Errorf("elapsed %v, want the ceiling %v", o.failed.Elapsed, testCeiling)
	}
}

func TestSelectGroupBudgetFollowsItsPick(t *testing.T) {
	socks := &timedSockets{after: map[netip.Addr]time.Duration{slowAddr: slowConnect}}
	s, err := V2G.NewSelect("节点选择", []V2G.Member{directWith(socks), &budgetNode{name: "Hole"}}, V2G.SelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o := serveTimed(t, s, V2D.Meta{IP: slowAddr, Port: 443})
	if o.failed != nil || !slices.Equal(o.chain, []string{"节点选择", "DIRECT"}) {
		t.Errorf("select at DIRECT: %+v chain %v, want DIRECT connected after %v", o.failed, o.chain, slowConnect)
	}

	s.ForceSet("Hole")
	o = serveTimed(t, s, V2D.Meta{IP: slowAddr, Port: 443})
	if o.failed == nil || o.failed.Kind != V2X.FailTimeout || o.at > testNodeBudget+250*time.Millisecond {
		t.Errorf("select at a dead node: %+v after %v, want a timeout at the node budget %v", o.failed, o.at, testNodeBudget)
	}
}

func TestMayEndDirectWalksPicksAndCandidates(t *testing.T) {
	node := &budgetNode{name: "N"}
	auto, err := nativeGroup(groupSpec{Name: "自动选择", Kind: kindURLTest}, []V2X.Exit{node})
	if err != nil {
		t.Fatal(err)
	}
	fb, err := nativeGroup(groupSpec{Name: "fb", Kind: kindFallback}, []V2X.Exit{node, auto, theDirect})
	if err != nil {
		t.Fatal(err)
	}
	sel, _ := V2G.NewSelect("sel", []V2G.Member{auto, theDirect}, V2G.SelectOptions{})
	outer, _ := V2G.NewSelect("outer", []V2G.Member{fb}, V2G.SelectOptions{})
	for _, tc := range []struct {
		x    V2X.Exit
		want bool
	}{
		{theDirect, true}, {node, false}, {theReject, false}, {auto, false}, {fb, true}, {sel, false}, {outer, true},
	} {
		if got := V2X.MayEndDirect(tc.x, V2X.TCP); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.x.Name(), got, tc.want)
		}
	}
	sel.ForceSet("DIRECT")
	if !V2X.MayEndDirect(sel, V2X.TCP) {
		t.Error("a select group pointing at DIRECT: want true")
	}
}

// A strict flow never ends at DIRECT, so it keeps the node budget even behind a group that may.
func TestStrictFlowKeepsTheNodeBudgetBehindAGroupThatMayEndDirect(t *testing.T) {
	socks := &timedSockets{}
	g, _ := V2G.NewAuto("fb", []V2G.Checked{&budgetNode{name: "Hole"}, directWith(socks)},
		V2G.AutoOptions{Mode: V2G.ModeFallback, Env: V2G.Env{ChecksEnabled: func() bool { return false }}})
	o := serveTimed(t, g, V2D.Meta{Host: "example.com", Port: 443, Strict: true})
	if o.failed == nil || o.at > testNodeBudget+250*time.Millisecond {
		t.Errorf("%+v after %v, want a failure within the node budget", o.failed, o.at)
	}
	if n := len(socks.snapshot()); n != 0 {
		t.Errorf("DIRECT dialled %d times for a strict flow, want 0", n)
	}
}

// --- 4: the system's addresses join after the head start ---

func shortHeadStart(t *testing.T, d time.Duration) {
	t.Helper()
	old := systemHeadStart
	systemHeadStart = d
	t.Cleanup(func() { systemHeadStart = old })
}

func TestSystemAddressesJoinAfterTheHeadStartNotHalfTheDeadline(t *testing.T) {
	shortHeadStart(t, 100*time.Millisecond)
	socks := &timedSockets{hang: map[netip.Addr]bool{domAddr: true}}
	x := newDirect("DIRECT", directOptions{
		socks:        socks,
		resolve:      func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{sysAddr}, nil },
		domestic:     func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{domAddr}, nil },
		domesticName: func(h string) bool { return h == appleHost },
		domesticWait: time.Second, // the domestic answer always wins the lookup race
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second) // half of it would be 2 s
	defer cancel()
	start := time.Now()
	res, err := x.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: appleHost, Port: 443}})
	took := time.Since(start)
	if err != nil {
		t.Fatalf("failed after %v: %v", took, err)
	}
	res.Conn.Close()
	if took < 100*time.Millisecond || took > 400*time.Millisecond {
		t.Errorf("connected after %v, want shortly after the head start (100ms)", took)
	}
	ds := socks.waitEnded(t, 200*time.Millisecond) // the domestic dial that lost is cancelled: its socket is closed
	if len(ds) != 2 || ds[0].addrs[0].Addr() != domAddr || ds[1].addrs[0].Addr() != sysAddr || !errors.Is(ds[0].err, context.Canceled) {
		t.Errorf("dials %+v, want the domestic one cancelled and the system one connected", ds)
	}
}

func TestSystemHintJoinsTheCoresAnswerAfterTheHeadStart(t *testing.T) {
	shortHeadStart(t, 100*time.Millisecond)
	hint := netip.MustParseAddr("93.184.216.99")
	socks := &timedSockets{hang: map[netip.Addr]bool{deadAddr: true}}
	x := directWith(socks)
	x.o.resolve = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{deadAddr}, nil }
	start := time.Now()
	res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}})
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()
	if took := time.Since(start); took < 100*time.Millisecond || took > 400*time.Millisecond {
		t.Errorf("connected after %v, want shortly after the head start", took)
	}
	ds := socks.waitEnded(t, 200*time.Millisecond)
	if len(ds) != 2 || ds[1].addrs[0] != netip.AddrPortFrom(hint, 443) || ds[1].err != nil {
		t.Errorf("dials %+v, want the core's answer, then the hint connected", ds)
	}

	// The hint that is one of the core's addresses is not dialled again once the core's answer connected.
	socks = &timedSockets{}
	x = directWith(socks)
	x.o.resolve = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{hint}, nil }
	if res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}}); err != nil {
		t.Fatal(err)
	} else {
		res.Conn.Close()
	}
	time.Sleep(150 * time.Millisecond)
	if n := len(socks.snapshot()); n != 1 {
		t.Errorf("%d dials, want 1", n)
	}
}

// The hint gets an attempt of its own after the head start whether or not the core's answer has it: an answer longer
// than raceDial's window may hold it in the queue behind attempts that hang, so its being in the answer is no attempt.
// The fake sockets judge a batch by its first address, the worst case of a hint that never left the queue.
func TestSystemHintIsDialledEvenWhenTheCoresAnswerHasIt(t *testing.T) {
	shortHeadStart(t, 100*time.Millisecond)
	hint, other := netip.MustParseAddr("93.184.216.99"), netip.MustParseAddr("203.0.113.30")
	hang := map[netip.Addr]bool{other: true}
	var answer []netip.Addr
	for i := range 7 {
		a := netip.AddrFrom4([4]byte{203, 0, 113, byte(20 + i)})
		hang[a] = true
		answer = append(answer, a)
	}
	for _, tc := range []struct {
		name   string
		answer []netip.Addr
	}{
		{"hint eighth in the answer", append(slices.Clone(answer), hint)},
		{"hint not in the answer", append(slices.Clone(answer), other)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socks := &timedSockets{hang: hang}
			x := directWith(socks)
			x.o.resolve = func(context.Context, string) ([]netip.Addr, error) { return tc.answer, nil }
			ctx, cancel := context.WithTimeout(context.Background(), testCeiling)
			defer cancel()
			start := time.Now()
			res, err := x.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}})
			took := time.Since(start)
			if err != nil {
				t.Fatalf("failed after %v: %v", took, err)
			}
			res.Conn.Close()
			if took < 100*time.Millisecond || took > 400*time.Millisecond {
				t.Errorf("connected after %v, want shortly after the head start (100ms), not at the ceiling", took)
			}
			ds := socks.waitEnded(t, 200*time.Millisecond)
			if len(ds) != 2 || len(ds[0].addrs) != 8 || !errors.Is(ds[0].err, context.Canceled) ||
				!slices.Equal(ds[1].addrs, []netip.AddrPort{netip.AddrPortFrom(hint, 443)}) || ds[1].err != nil {
				t.Errorf("dials %+v, want the core's eight cancelled, then the hint alone connected", ds)
			}
		})
	}
}

// --- 5: the hint when the core's lookup fails ---

func TestSystemHintIsDialledWhenTheCoresLookupFails(t *testing.T) {
	shortHeadStart(t, time.Second)
	hint := netip.MustParseAddr("93.184.216.99")
	dnsErr := &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}

	// The lookup fails: the hint is dialled at once, alone.
	p := newProbe()
	p.x.o.hintOK = func(h netip.Addr) bool { return !syntheticAddr(h) }
	p.resolveErr = dnsErr
	start := time.Now()
	res, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}})
	if err != nil {
		t.Fatalf("lookup failed, hint given: %v", err)
	}
	res.Conn.Close()
	if took := time.Since(start); took > 300*time.Millisecond {
		t.Errorf("took %v: a failed lookup must not wait for the head start", took)
	}
	if len(p.socks.dialed) != 1 || !slices.Equal(p.socks.dialed[0], []netip.AddrPort{netip.AddrPortFrom(hint, 443)}) {
		t.Errorf("dialled %v, want the hint alone", p.socks.dialed)
	}

	// A name with no address at all (the lookup's final answer) still dials the system's.
	p = newProbe()
	p.answer = nil
	if res, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}}); err != nil {
		t.Errorf("no address, hint given: %v", err)
	} else {
		res.Conn.Close()
	}

	// The lookup hangs: the hint is dialled at the head start and connects.
	shortHeadStart(t, 100*time.Millisecond)
	socks := &timedSockets{}
	x := directWith(socks)
	x.o.resolve = func(ctx context.Context, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start = time.Now()
	res, err = x.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}})
	if err != nil {
		t.Fatalf("lookup hangs, hint given: %v", err)
	}
	res.Conn.Close()
	if took := time.Since(start); took > 400*time.Millisecond {
		t.Errorf("connected after %v, want at the head start", took)
	}

	// A synthetic hint is never dialled: the lookup's error stands.
	for _, fake := range []string{"198.18.0.5", "0.0.0.0"} {
		p = newProbe()
		p.x.o.hintOK = func(h netip.Addr) bool { return !syntheticAddr(h) }
		p.resolveErr = dnsErr
		_, err = p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: netip.MustParseAddr(fake)}})
		var de *V2X.DialError
		if !errors.As(err, &de) || de.Kind != V2X.FailDNS || p.socks.dials.Load() != 0 {
			t.Errorf("hint %s: err %v after %d dials, want the DNS failure and no dial", fake, err, p.socks.dials.Load())
		}
	}
}

func TestIntranetHintStaysFinalAndStrictIsRefusedFirst(t *testing.T) {
	hint := netip.MustParseAddr("10.1.2.3")
	socks := &timedSockets{}
	x := newDirect("DIRECT", directOptions{socks: socks, systemAddr: intranetDialAddr, hintOK: func(h netip.Addr) bool { return !syntheticAddr(h) },
		resolve: func(context.Context, string) ([]netip.Addr, error) {
			t.Error("an intranet name with a hint was resolved")
			return nil, errors.New("no")
		}})
	res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "nas.corp", Port: 445, SystemAddr: hint}})
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()
	if ds := socks.snapshot(); len(ds) != 1 || !slices.Equal(ds[0].addrs, []netip.AddrPort{netip.AddrPortFrom(hint, 445)}) {
		t.Errorf("dials %+v, want the hint only", ds)
	}

	p := newProbe()
	p.resolveErr = errors.New("resolver down")
	_, err = p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: netip.MustParseAddr("93.184.216.99"), Strict: true}})
	strictRefused(t, "strict with a hint", err)
	p.nothingHappened(t, "strict with a hint")
}

// --- 6: the app closes the flow ---

// TestHangupSemanticsOfTheSocketPair is the macOS fact the watch relies on: on the core's end of a Unix stream pair, the
// peer's half-close leaves it writable and its close does not (POLLHUP on a write-side poll). A read-side poll reports
// POLLHUP for both, which is why it is not used.
func TestHangupSemanticsOfTheSocketPair(t *testing.T) {
	pair := func() (app, core int) {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		return fds[0], fds[1]
	}
	app, core := pair()
	defer syscall.Close(core)
	if peerClosed(core) {
		t.Fatal("a fresh pair reads as closed")
	}
	if _, err := syscall.Write(app, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if peerClosed(core) {
		t.Error("bytes from the app read as a close")
	}
	if err := syscall.Shutdown(app, syscall.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	if peerClosed(core) {
		t.Error("a half-close reads as a close")
	}
	_ = syscall.Close(app)
	if !peerClosed(core) {
		t.Error("a closed peer does not read as closed")
	}
}

func TestWatchHangupFiresOnCloseOnly(t *testing.T) {
	for _, half := range []bool{false, true} {
		fd, conn, err := socketPair()
		if err != nil {
			t.Fatal(err)
		}
		fired := make(chan time.Time, 1)
		stop := watchHangup(conn, func() { fired <- time.Now() })
		time.Sleep(20 * time.Millisecond) // the watch is waiting
		if _, err := syscall.Write(fd, []byte("GET / HTTP/1.1\r\n")); err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		if half {
			_ = syscall.Shutdown(fd, syscall.SHUT_WR)
		} else {
			_ = syscall.Close(fd)
		}
		select {
		case when := <-fired:
			if half {
				t.Error("a half-close ended the watch")
			} else if d := when.Sub(at); d > 100*time.Millisecond {
				t.Errorf("the close was seen after %v, want within 100ms", d)
			}
		case <-time.After(300 * time.Millisecond):
			if !half {
				t.Error("the close was not seen")
			}
		}
		stopped := make(chan struct{})
		go func() { stop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(time.Second):
			t.Fatal("stop did not return")
		}
		if half {
			// The watch left the connection as it found it: the relay can write the answer.
			if _, err := conn.Write([]byte("pong")); err != nil {
				t.Errorf("write after the watch: %v", err)
			}
			buf := make([]byte, 4)
			if n, err := syscall.Read(fd, buf); err != nil || string(buf[:n]) != "pong" {
				t.Errorf("app read %q, %v", buf[:n], err)
			}
			_ = syscall.Close(fd)
		}
		_ = conn.Close()
	}
}

func TestAppCloseEndsAPendingDirectDial(t *testing.T) {
	socks := &timedSockets{hang: map[netip.Addr]bool{deadAddr: true}, seen: make(chan context.Context, 1)}
	obs := &outcomeObserver{start: time.Now(), ch: make(chan outcome, 1)}
	disp := budgetDispatcher(directWith(socks), obs)
	fd, conn, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { disp.Serve(&V2D.Flow{Conn: conn, Meta: V2D.Meta{IP: deadAddr, Port: 443}}); close(done) }()
	ctx := <-socks.seen
	time.Sleep(50 * time.Millisecond)
	at := time.Now()
	_ = syscall.Close(fd)
	select {
	case <-ctx.Done():
		if d := time.Since(at); d > 100*time.Millisecond {
			t.Errorf("the dial ended %v after the app closed, want within 100ms", d)
		}
	case <-time.After(time.Second):
		t.Fatal("the dial went on after the app closed the flow")
	}
	ds := socks.waitEnded(t, 100*time.Millisecond)
	if len(ds) != 1 || !errors.Is(ds[0].err, context.Canceled) {
		t.Errorf("dials %+v, want one, cancelled", ds)
	}
	<-done
	if o := <-obs.ch; o.failed == nil || o.failed.Kind == V2X.FailTimeout {
		t.Errorf("outcome %+v, want a failure that is not a timeout (nobody waited; nothing timed out)", o)
	}
}

func TestHalfCloseDuringAPendingDialStillGetsTheAnswer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, _ := io.ReadAll(c) // the request, up to the app's half-close
		_, _ = c.Write(append([]byte("answer to "), req...))
	}()
	socks := &timedSockets{
		after:  map[netip.Addr]time.Duration{slowAddr: 400 * time.Millisecond},
		dialTo: func() (net.Conn, error) { return net.Dial("tcp", l.Addr().String()) },
	}
	obs := &outcomeObserver{start: time.Now(), ch: make(chan outcome, 1)}
	disp := budgetDispatcher(directWith(socks), obs)
	fd, conn, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	done := make(chan struct{})
	go func() { disp.Serve(&V2D.Flow{Conn: conn, Meta: V2D.Meta{IP: slowAddr, Port: 80}}); close(done) }()
	if _, err := syscall.Write(fd, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Shutdown(fd, syscall.SHUT_WR) // the app has sent everything and waits, while the dial is pending
	var got []byte
	buf := make([]byte, 64)
	for {
		n, err := syscall.Read(fd, buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil || n == 0 {
			break
		}
	}
	if string(got) != "answer to ping" {
		t.Errorf("app got %q, want the answer", got)
	}
	if o := <-obs.ch; o.failed != nil {
		t.Errorf("failed %+v, want connected", o.failed)
	}
	<-done
}

// --- 7: the core stops ---

func TestStopEndsEveryPendingDial(t *testing.T) {
	Stop()
	socks := &timedSockets{hang: map[netip.Addr]bool{deadAddr: true, slowAddr: true}, seen: make(chan context.Context, 3)}
	publishNative(&snapshot{exits: map[string]V2X.Exit{"DIRECT": directWith(socks)}})
	running.Store(true)
	var fds []int
	defer func() {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
	}()
	for i, host := range []string{"203.0.113.9", "203.0.113.7", "203.0.113.9"} {
		fd, err := OpenTCPWithFlags(host, 443, Identity{}, uint16(49101+i), uint64(49101+i), FlagDirect)
		if err != nil {
			t.Fatal(err)
		}
		fds = append(fds, fd)
	}
	var ctxs []context.Context
	for range fds {
		select {
		case c := <-socks.seen:
			ctxs = append(ctxs, c)
		case <-time.After(2 * time.Second):
			t.Fatal("the flows did not reach their dials")
		}
	}
	at := time.Now()
	Stop()
	for i, c := range ctxs {
		select {
		case <-c.Done():
		case <-time.After(200 * time.Millisecond):
			t.Fatalf("dial %d still pending %v after Stop", i, time.Since(at))
		}
	}
	socks.waitEnded(t, 200*time.Millisecond)
	if d := time.Since(at); d > 200*time.Millisecond {
		t.Errorf("the dials ended %v after Stop", d)
	}

	// A flow of the next run is not born cancelled.
	if err := currentRun().Err(); err != nil {
		t.Errorf("the next run's context is already done: %v", err)
	}
}

// A flow admitted in one run whose goroutine only gets to serve after that run's Stop and the next Start still dials under
// the run that admitted it, which Stop ended: the dial ends at once instead of living on in the new run.
func TestFlowAdmittedBeforeStopDoesNotDialUnderTheNextRun(t *testing.T) {
	Stop()
	socks := &timedSockets{hang: map[netip.Addr]bool{deadAddr: true}, seen: make(chan context.Context, 1)}
	publishNative(&snapshot{exits: map[string]V2X.Exit{"DIRECT": directWith(socks)}})
	running.Store(true)
	entered, gate := make(chan struct{}), make(chan struct{})
	beforeServeHook = func() { close(entered); <-gate }
	t.Cleanup(func() { beforeServeHook = nil; Stop() })

	fd, err := OpenTCPWithFlags(deadAddr.String(), 443, Identity{}, 49111, 49111, FlagDirect)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	<-entered

	// Stop, and the next run starts (as a Start leaves it: a configuration published, running set).
	Stop()
	publishNative(&snapshot{exits: map[string]V2X.Exit{"DIRECT": directWith(socks)}})
	running.Store(true)
	beforeServeHook = nil
	close(gate)

	// The sniffer waits for the app's first bytes (about a second) before the dial starts.
	select {
	case ctx := <-socks.seen:
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
			t.Fatal("the flow of the stopped run dials under the next run")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the held flow never reached its dial")
	}
	socks.waitEnded(t, 200*time.Millisecond)
	if err := currentRun().Err(); err != nil {
		t.Errorf("the next run's context is done: %v", err)
	}
}
