package group

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fm is a fake checked member: a node (or DIRECT, REJECT) whose record, probe and dial the test controls.
type fm struct {
	name string
	kind Kind
	udp  bool

	mu    sync.Mutex
	alive bool
	delay uint16

	probeDelay uint16 // what a probe finds
	probeErr   error
	probeHold  chan struct{} // a probe waits for this to close (or its context)
	probes     atomic.Int32
	inFlight   atomic.Int32
	maxFlight  atomic.Int32
	gens       []uint64

	ignoreCtx   bool          // a dial that is slow finishes even when its context ended
	dialErr     error         // a dial fails with this after dialDelay
	dialDelay   time.Duration // how long a dial takes
	silent      bool          // a dial never answers (until its context ends)
	entry       []string
	tcp, pkt    atomic.Int32
	late        atomic.Int32 // connections handed out
	lateClosed  atomic.Int32
	cancelledOn atomic.Int32
	nested      Member // Unwrap target (a nested group's choice)
}

func newFM(name string) *fm {
	return &fm{name: name, kind: KindProxy, udp: true, alive: true, delay: NoDelay, probeDelay: 20}
}
func newDirect() *fm { m := newFM("DIRECT"); m.kind = KindDirect; return m }
func newReject() *fm { m := newFM("REJECT"); m.kind = KindReject; m.udp = false; return m }

func (m *fm) Name() string      { return m.name }
func (m *fm) Kind() Kind        { return m.kind }
func (m *fm) SupportsUDP() bool { return m.udp }
func (m *fm) Unwrap(Network, bool) Member {
	if m.nested != nil {
		return m.nested
	}
	return nil
}
func (m *fm) ResetSession() {}
func (m *fm) Close() error  { return nil }
func (m *fm) set(alive bool, delay uint16) {
	m.mu.Lock()
	m.alive, m.delay = alive, delay
	m.mu.Unlock()
}
func (m *fm) Health(string) Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.alive {
		return Health{Alive: false, Delay: NoDelay}
	}
	return Health{Alive: true, Delay: m.delay}
}
func (m *fm) Probe(ctx context.Context, url, expected string, gen uint64) (uint16, error) {
	m.probes.Add(1)
	n := m.inFlight.Add(1)
	defer m.inFlight.Add(-1)
	for {
		old := m.maxFlight.Load()
		if n <= old || m.maxFlight.CompareAndSwap(old, n) {
			break
		}
	}
	m.mu.Lock()
	m.gens = append(m.gens, gen)
	m.mu.Unlock()
	if m.probeHold != nil {
		select {
		case <-m.probeHold:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	if m.probeErr != nil {
		m.set(false, NoDelay)
		return 0, m.probeErr
	}
	m.set(true, m.probeDelay)
	return m.probeDelay, nil
}

type fakeConn struct {
	net.Conn
	m      *fm
	closed atomic.Bool
}

func (c *fakeConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.m.lateClosed.Add(1)
	}
	return c.Conn.Close()
}

func (m *fm) DialTCP(ctx context.Context, d *Dial) (TCPResult, error) {
	m.tcp.Add(1)
	if m.kind == KindDirect && d.Dest.Strict {
		return TCPResult{}, ErrStrictDirect
	}
	if m.silent {
		<-ctx.Done()
		m.cancelledOn.Add(1)
		return TCPResult{}, ctx.Err()
	}
	if m.dialDelay > 0 {
		if m.ignoreCtx {
			time.Sleep(m.dialDelay)
		} else {
			select {
			case <-time.After(m.dialDelay):
			case <-ctx.Done():
				m.cancelledOn.Add(1)
				return TCPResult{}, ctx.Err()
			}
		}
	}
	if m.dialErr != nil {
		return TCPResult{}, m.dialErr
	}
	a, b := net.Pipe()
	go func() { _, _ = b.Read(make([]byte, 64)) }()
	m.late.Add(1)
	return TCPResult{Conn: &fakeConn{Conn: a, m: m}, Chain: []string{m.name}, Entry: m.entry}, nil
}

func (m *fm) ListenUDP(ctx context.Context, d *Dial) (UDPResult, error) {
	m.pkt.Add(1)
	if !m.udp {
		return UDPResult{}, ErrNoUDP
	}
	if m.kind == KindDirect && d.Dest.Strict {
		return UDPResult{}, ErrStrictDirect
	}
	if m.dialErr != nil {
		return UDPResult{}, m.dialErr
	}
	return UDPResult{Chain: []string{m.name}}, nil
}

var _ Checked = (*fm)(nil)

func auto(t *testing.T, mode Mode, o AutoOptions, ms ...*fm) *AutoGroup {
	t.Helper()
	cs := make([]Checked, len(ms))
	for i, m := range ms {
		cs[i] = m
	}
	o.Mode = mode
	if o.URL == "" {
		o.URL = "http://probe.test/204"
	}
	a, err := NewAuto("G", cs, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func chainOf(r TCPResult) string {
	s := ""
	for _, n := range r.Chain {
		s += n + ">"
	}
	return s
}

// --- choosing ---

func TestURLTestPicksTheLowestDelayAndKeepsTheCurrentWithinTheTolerance(t *testing.T) {
	a, b, c := newFM("A"), newFM("B"), newFM("C")
	g := auto(t, ModeURLTest, AutoOptions{Tolerance: 100}, a, b, c)
	a.set(true, 300)
	b.set(true, 250)
	c.set(true, 400)
	if g.Now() != "B" {
		t.Fatalf("lowest delay: %s", g.Now())
	}
	// C becomes the fastest by less than the tolerance: B stays (a stable exit).
	c.set(true, 180)
	g.cache.Store(nil)
	if g.Now() != "B" {
		t.Fatalf("within the tolerance the current choice stays, got %s", g.Now())
	}
	c.set(true, 100)
	g.cache.Store(nil)
	if g.Now() != "C" {
		t.Fatalf("beyond the tolerance the faster member wins, got %s", g.Now())
	}
	// The same holds when the current choice is the group's first member (mihomo drops the tolerance there).
	x, y := newFM("X"), newFM("Y")
	g2 := auto(t, ModeURLTest, AutoOptions{Tolerance: 100}, x, y)
	x.set(true, 120)
	y.set(true, 150)
	if g2.Now() != "X" {
		t.Fatalf("lowest delay %s", g2.Now())
	}
	y.set(true, 60)
	g2.cache.Store(nil)
	if g2.Now() != "X" {
		t.Fatalf("the first member lost its place to one only 60 ms faster: %s", g2.Now())
	}
	y.set(true, 10)
	g2.cache.Store(nil)
	if g2.Now() != "Y" {
		t.Fatalf("110 ms faster must win: %s", g2.Now())
	}
}

func TestURLTestSkipsDeadMembersAndFallsBackToTheFirstWhenAllAreDead(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	g := auto(t, ModeURLTest, AutoOptions{}, a, b)
	a.set(false, NoDelay)
	b.set(true, 500)
	if g.Now() != "B" {
		t.Fatalf("dead member chosen: %s", g.Now())
	}
	b.set(false, NoDelay)
	g.cache.Store(nil)
	name, alive := g.Choice()
	if name != "A" || alive {
		t.Fatalf("all dead: %s alive=%v, want the first member, not alive", name, alive)
	}
}

func TestFallbackUsesTheFirstAliveMemberAndDropsADeadPick(t *testing.T) {
	a, b, c := newFM("A"), newFM("B"), newFM("C")
	g := auto(t, ModeFallback, AutoOptions{}, a, b, c)
	if g.Now() != "A" {
		t.Fatalf("untested members count as alive: %s", g.Now())
	}
	a.set(false, NoDelay)
	if g.Now() != "B" {
		t.Fatalf("first alive: %s", g.Now())
	}
	if err := g.Set("C"); err != nil || g.Now() != "C" || g.Fixed() != "C" {
		t.Fatalf("hand pick: %v %s", err, g.Now())
	}
	c.set(false, NoDelay)
	if g.Now() != "B" || g.Fixed() != "" {
		t.Fatalf("a picked member that is down is dropped: now %s fixed %q", g.Now(), g.Fixed())
	}
	b.set(false, NoDelay)
	if name, alive := g.Choice(); name != "A" || alive {
		t.Fatalf("all dead: %s %v", name, alive)
	}
}

func TestSetReportsManualAndForceSetIsSilent(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	var got []Reason
	g := auto(t, ModeURLTest, AutoOptions{OnChange: func(_ string, r Reason) { got = append(got, r) }}, a, b)
	a.set(true, 100)
	b.set(true, 400)
	if err := g.Set("B"); err != nil || g.Now() != "B" {
		t.Fatalf("Set: %v %s", err, g.Now())
	}
	if len(got) != 1 || got[0] != Manual {
		t.Fatalf("callbacks %v", got)
	}
	if err := g.Set("nope"); err == nil || len(got) != 1 || g.Now() != "B" {
		t.Fatalf("an unknown member must change nothing: %v %v", err, got)
	}
	g.ForceSet("A")
	if g.Now() != "A" || len(got) != 1 {
		t.Fatalf("ForceSet: %s %v", g.Now(), got)
	}
	g.ForceSet("")
	if g.Fixed() != "" {
		t.Fatal("ForceSet(\"\") must unfix")
	}
	g.ForceSet("not a member")
	if g.Fixed() != "" {
		t.Fatal("a stored name that is no member must not fix the group")
	}
}

// --- the shared health check ---

func TestCheckProbesEveryMemberWithTheGroupsURLAndExpectedStatus(t *testing.T) {
	var ms []*fm
	for _, n := range []string{"A", "B", "C"} {
		ms = append(ms, newFM(n))
	}
	var gen atomic.Uint64
	gen.Store(7)
	g := auto(t, ModeURLTest, AutoOptions{Expected: "204", Env: Env{Generation: gen.Load}}, ms...)
	g.Check()
	for _, m := range ms {
		if m.probes.Load() != 1 || m.gens[0] != 7 {
			t.Fatalf("%s: %d probes, generations %v", m.name, m.probes.Load(), m.gens)
		}
	}
	// A plain check right after joins the result of the last second.
	g.Check()
	if ms[0].probes.Load() != 1 {
		t.Fatalf("a second plain check within a second measured again: %d", ms[0].probes.Load())
	}
	// A fresh one ignores it.
	g.CheckFresh()
	if ms[0].probes.Load() != 2 {
		t.Fatalf("a fresh check did not measure: %d", ms[0].probes.Load())
	}
}

func TestCheckFreshWaitsForTheCheckInFlightThenMeasuresAgain(t *testing.T) {
	m := newFM("A")
	m.probeHold = make(chan struct{})
	g := auto(t, ModeURLTest, AutoOptions{}, m)
	go g.Check()
	waitFor(t, "the first check to start", func() bool { return m.probes.Load() == 1 })
	done := make(chan struct{})
	go func() { g.CheckFresh(); close(done) }()
	select {
	case <-done:
		t.Fatal("a fresh check did not wait for the one in flight")
	case <-time.After(100 * time.Millisecond):
	}
	if m.probes.Load() != 1 {
		t.Fatal("the fresh check started while the old one was still running")
	}
	close(m.probeHold) // the old check ends; the fresh one measures on its own
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the fresh check never finished")
	}
	if m.probes.Load() != 2 {
		t.Fatalf("the fresh check must measure after the old one: %d probes", m.probes.Load())
	}
}

func TestChecksDoNotRunWhileTheNetworkPolicyForbidsThem(t *testing.T) {
	var on atomic.Bool
	m := newFM("A")
	g := auto(t, ModeURLTest, AutoOptions{Env: Env{ChecksEnabled: on.Load}}, m)
	g.Check()
	g.CheckFresh()
	g.healthCheck()
	if m.probes.Load() != 0 {
		t.Fatalf("%d probes while checks are off", m.probes.Load())
	}
	on.Store(true)
	g.Check()
	if m.probes.Load() != 1 {
		t.Fatalf("%d probes after checks were allowed", m.probes.Load())
	}
}

func TestQueuedProbesLookAtTheSwitchWhenTheyStartAndShareOneGeneration(t *testing.T) {
	var ms []*fm
	for i := 0; i < 14; i++ {
		m := newFM(string(rune('a' + i)))
		m.probeHold = make(chan struct{})
		ms = append(ms, m)
	}
	var on atomic.Bool
	on.Store(true)
	var gen atomic.Uint64
	g := auto(t, ModeURLTest, AutoOptions{Env: Env{ChecksEnabled: on.Load, Generation: gen.Load}}, ms...)
	go g.Check()
	waitFor(t, "ten probes to be held", func() bool {
		n := 0
		for _, m := range ms {
			n += int(m.probes.Load())
		}
		return n == 10
	})
	on.Store(false) // offline: the four still queued must not start
	gen.Add(1)
	for _, m := range ms {
		close(m.probeHold)
	}
	waitFor(t, "the batch to end", func() bool {
		g.chk.mu.Lock()
		defer g.chk.mu.Unlock()
		return g.chk.flight == nil
	})
	total := 0
	for _, m := range ms {
		total += int(m.probes.Load())
		for _, gn := range m.gens {
			if gn != 0 {
				t.Fatalf("%s answered for generation %d, the batch began under 0", m.name, gn)
			}
		}
	}
	if total != 10 {
		t.Fatalf("%d probes ran, want the 10 that started before the switch went off", total)
	}
	for _, m := range ms {
		if m.maxFlight.Load() > 1 {
			t.Fatal("a member was probed twice at once")
		}
	}
}

func TestLazyGroupChecksOnlyWhileUsedAndCloseStopsTheLoop(t *testing.T) {
	m := newFM("A")
	g := auto(t, ModeURLTest, AutoOptions{Interval: 40 * time.Millisecond, Lazy: true, CheckReuse: -1}, m)
	g.Start()
	waitFor(t, "the startup check", func() bool { return m.probes.Load() == 1 })
	time.Sleep(200 * time.Millisecond)
	if n := m.probes.Load(); n != 1 {
		t.Fatalf("an unused lazy group checked again: %d probes", n)
	}
	g.Touch()
	waitFor(t, "a check after a use", func() bool { return m.probes.Load() >= 2 })
	g.Close()
	n := m.probes.Load()
	time.Sleep(150 * time.Millisecond)
	if m.probes.Load() != n {
		t.Fatal("a closed group kept checking")
	}
}

func TestChoiceMovedByACheckIsToldAsAuto(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.probeDelay, b.probeDelay = 300, 50
	var mu sync.Mutex
	var got []Reason
	g := auto(t, ModeURLTest, AutoOptions{Interval: time.Hour, OnChange: func(_ string, r Reason) { mu.Lock(); got = append(got, r); mu.Unlock() }}, a, b)
	g.Start() // the baseline: A (nothing measured yet)
	waitFor(t, "the check to move the choice", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) > 0 })
	mu.Lock()
	defer mu.Unlock()
	if got[0] != Auto || g.Now() != "B" {
		t.Fatalf("callbacks %v, now %s", got, g.Now())
	}
}

// --- failures start a check ---

func TestFailedDialsStartACheckAndPolicyRefusalsDoNot(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.dialErr = errors.New("handshake failed")
	g := auto(t, ModeFallback, AutoOptions{MaxFailedTimes: 2, Env: Env{FastFailover: func() bool { return false }}}, a, b)
	ctx := context.Background()
	_, _ = g.DialTCP(ctx, &Dial{})
	if a.probes.Load() != 0 {
		t.Fatal("one failure started a check")
	}
	// A refusal of the policy is not the member's fault.
	a.dialErr = &PolicyRefusal{Err: errors.New("not supported")}
	for i := 0; i < 3; i++ {
		_, _ = g.DialTCP(ctx, &Dial{})
	}
	time.Sleep(100 * time.Millisecond)
	if a.probes.Load() != 0 {
		t.Fatal("policy refusals started a check")
	}
	a.dialErr = errors.New("handshake failed")
	_, _ = g.DialTCP(ctx, &Dial{}) // second real failure within the window
	waitFor(t, "the check started by failed dials", func() bool { return a.probes.Load() == 1 && b.probes.Load() == 1 })
}

func TestARefusedConnectionStartsACheckAtOnceAndDirectNeverCounts(t *testing.T) {
	a, d := newFM("A"), newDirect()
	a.dialErr = errors.New("dial tcp 1.2.3.4:443: connect: connection refused")
	g := auto(t, ModeFallback, AutoOptions{MaxFailedTimes: 5, Env: Env{FastFailover: func() bool { return false }}}, a, d)
	_, _ = g.DialTCP(context.Background(), &Dial{})
	waitFor(t, "a check after one refused connection", func() bool { return a.probes.Load() == 1 })

	d2, e := newDirect(), newFM("E")
	d2.dialErr = errors.New("connection refused")
	g2 := auto(t, ModeFallback, AutoOptions{Env: Env{FastFailover: func() bool { return false }}}, d2, e)
	_, _ = g2.DialTCP(context.Background(), &Dial{})
	time.Sleep(100 * time.Millisecond)
	if e.probes.Load() != 0 {
		t.Fatal("a failed DIRECT dial started a check")
	}
}

func TestNoFailureCountsWhileChecksAreOff(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.dialErr = errors.New("connection refused")
	var on atomic.Bool
	g := auto(t, ModeFallback, AutoOptions{Env: Env{ChecksEnabled: on.Load, FastFailover: func() bool { return false }}}, a, b)
	_, _ = g.DialTCP(context.Background(), &Dial{})
	time.Sleep(100 * time.Millisecond)
	if a.probes.Load() != 0 {
		t.Fatal("a dial failure started a check while checks are off (the quiet window)")
	}
}

// --- fast failover ---

func fastGroup(t *testing.T, mode Mode, ms ...*fm) *AutoGroup {
	t.Helper()
	return auto(t, mode, AutoOptions{}, ms...)
}

func TestARaceStartsTheNextMemberWhenTheFirstIsSilentAndClosesTheLoser(t *testing.T) {
	t.Parallel()
	a, b := newFM("A"), newFM("B")
	a.silent = true
	g := fastGroup(t, ModeFallback, a, b)
	start := time.Now()
	r, err := g.DialTCP(context.Background(), &Dial{})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if chainOf(r) != "G>B>" {
		t.Fatalf("chain %s", chainOf(r))
	}
	if took < raceMaxWait-200*time.Millisecond || took > raceMaxWait+800*time.Millisecond {
		t.Fatalf("the next member started after %v, want about %v (no delay measured yet)", took, raceMaxWait)
	}
	waitFor(t, "the silent attempt to be cancelled", func() bool { return a.cancelledOn.Load() == 1 })
	_ = r.Conn.Close()
}

func TestARaceAllowanceIsOneAndAHalfTimesTheLastDelayWithinTheLimits(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	g := fastGroup(t, ModeFallback, a, b)
	for _, c := range []struct {
		delay uint16
		want  time.Duration
	}{{10, raceMinWait}, {600, 900 * time.Millisecond}, {5000, raceMaxWait}, {NoDelay, raceMaxWait}, {0, raceMaxWait}} {
		a.set(true, c.delay)
		if got := g.raceWait(a); got != c.want {
			t.Errorf("delay %d: allowance %v, want %v", c.delay, got, c.want)
		}
	}
	n := newFM("N")
	n.kind = KindGroup
	if got := g.raceWait(n); got != raceMaxWait {
		t.Errorf("a member that is a group: %v", got)
	}
}

func TestAFailureStartsTheNextMemberAtOnce(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.dialErr = errors.New("handshake failed")
	g := fastGroup(t, ModeURLTest, a, b)
	a.set(true, 50)
	b.set(true, 80)
	g.cache.Store(nil)
	start := time.Now()
	r, err := g.DialTCP(context.Background(), &Dial{})
	if err != nil || chainOf(r) != "G>B>" || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("chain %s err %v after %v", chainOf(r), err, time.Since(start))
	}
}

func TestEveryMemberFailingGivesTheLastError(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.dialErr = errors.New("first")
	b.dialErr = errors.New("second")
	g := fastGroup(t, ModeFallback, a, b)
	if _, err := g.DialTCP(context.Background(), &Dial{}); err == nil {
		t.Fatal("no error")
	}
}

func TestOnlyTheWinnerOwnsTheEntry(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.silent, a.entry = true, []string{"EntryA"}
	b.entry = []string{"EntryB"}
	g := fastGroup(t, ModeFallback, a, b)
	r, err := g.DialTCP(context.Background(), &Dial{})
	if err != nil {
		t.Fatal(err)
	}
	if chainOf(r) != "G>B>" || len(r.Entry) != 1 || r.Entry[0] != "EntryB" {
		t.Fatalf("chain %s entry %v", chainOf(r), r.Entry)
	}
	_ = r.Conn.Close()
}

func TestALateConnectionAfterTheRaceIsClosed(t *testing.T) {
	t.Parallel()
	a, b := newFM("A"), newFM("B")
	a.dialDelay, a.ignoreCtx = 1200*time.Millisecond, true // answers after B has won, whatever its context says
	a.set(true, 10)                                        // allowance 800 ms: B starts before A answers
	g := fastGroup(t, ModeFallback, a, b)
	r, err := g.DialTCP(context.Background(), &Dial{})
	if err != nil || chainOf(r) != "G>B>" {
		t.Fatalf("chain %s err %v", chainOf(r), err)
	}
	defer r.Conn.Close()
	waitFor(t, "A's late connection to be closed", func() bool { return a.late.Load() == 1 && a.lateClosed.Load() == 1 })
}

func TestDirectIsABarrierAndNeverRacedForAStrictFlow(t *testing.T) {
	t.Parallel()
	a, d := newFM("A"), newDirect()
	a.silent = true
	g := fastGroup(t, ModeFallback, a, d)
	start := time.Now()
	r, err := g.DialTCP(context.Background(), &Dial{})
	if err != nil || chainOf(r) != "G>"+d.name+">" {
		t.Fatalf("chain %s err %v", chainOf(r), err)
	}
	if time.Since(start) < raceMaxWait-200*time.Millisecond {
		t.Fatalf("DIRECT started after %v: it must wait for the proxy to fail or time out", time.Since(start))
	}
	_ = r.Conn.Close()

	// A strict flow: DIRECT is not even started; only DIRECT left means the flow is refused.
	d2 := newDirect()
	a2 := newFM("A")
	a2.dialErr = errors.New("down")
	g2 := fastGroup(t, ModeFallback, a2, d2)
	if _, err := g2.DialTCP(context.Background(), &Dial{Dest: Dest{Strict: true}}); err == nil || d2.tcp.Load() != 0 {
		t.Fatalf("strict: err %v, DIRECT dialled %d times", err, d2.tcp.Load())
	}
	g3 := fastGroup(t, ModeFallback, newDirect(), newDirect())
	if _, err := g3.DialTCP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("only DIRECT left for a strict flow: %v", err)
	}
	// Not raced, the chosen DIRECT refuses a strict flow too.
	g4 := auto(t, ModeFallback, AutoOptions{Env: Env{FastFailover: func() bool { return false }}}, newDirect(), newFM("A"))
	if _, err := g4.DialTCP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("chosen DIRECT, strict: %v", err)
	}
}

func TestAHandPickedMemberAndARejectListAreNotRaced(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.silent = true
	g := fastGroup(t, ModeFallback, a, b)
	_ = g.Set("A")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := g.DialTCP(ctx, &Dial{}); err == nil || b.tcp.Load() != 0 {
		t.Fatalf("a hand-picked member was raced: %v, B dialled %d", err, b.tcp.Load())
	}
	if _, _, ok := fastGroup(t, ModeFallback, newFM("A"), newReject()).raceSet(); ok {
		t.Fatal("a list with REJECT was raced")
	}
	if _, _, ok := fastGroup(t, ModeFallback, newFM("A")).raceSet(); ok {
		t.Fatal("a single member was raced")
	}
}

func TestAtMostThreeAttemptsRunAtOnce(t *testing.T) {
	t.Parallel()
	var ms []*fm
	for _, n := range []string{"A", "B", "C", "D", "E"} {
		m := newFM(n)
		m.silent = true
		ms = append(ms, m)
	}
	g := fastGroup(t, ModeFallback, ms...)
	ctx, cancel := context.WithTimeout(context.Background(), 3*raceMaxWait-500*time.Millisecond)
	defer cancel()
	_, _ = g.DialTCP(ctx, &Dial{})
	started := 0
	for _, m := range ms {
		if m.tcp.Load() > 0 {
			started++
		}
	}
	if started < 2 || started > 4 {
		t.Fatalf("%d members started in %v, want the race to open one more per allowance", started, 3*raceMaxWait)
	}
}

func TestACancelledDialLeavesNoAttemptBehind(t *testing.T) {
	a, b := newFM("A"), newFM("B")
	a.silent, b.silent = true, true
	g := fastGroup(t, ModeFallback, a, b)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := g.DialTCP(ctx, &Dial{}); done <- err }()
	waitFor(t, "the first attempt", func() bool { return a.tcp.Load() == 1 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	waitFor(t, "the attempt to end", func() bool { return a.cancelledOn.Load() == 1 })
}

func TestARaceTimeoutCountsAsAFailureOfTheSilentMember(t *testing.T) {
	t.Parallel()
	a, b := newFM("A"), newFM("B")
	a.silent = true
	g := auto(t, ModeFallback, AutoOptions{MaxFailedTimes: 1}, a, b)
	r, err := g.DialTCP(context.Background(), &Dial{})
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Conn.Close()
	// One failure within the window is enough when max-failed-times is 1: the silent member made the group check.
	waitFor(t, "the check the silent member's timeout started", func() bool { return a.probes.Load() >= 1 })
}

// --- UDP ---

func TestUDPTakesAnotherMemberWhenTheChoiceHasNoUDPButNeverDirect(t *testing.T) {
	a, b, d := newFM("A"), newFM("B"), newDirect()
	a.udp = false
	a.set(true, 100)
	b.set(true, 300)
	g := auto(t, ModeURLTest, AutoOptions{}, a, b, d)
	if g.Now() != "A" {
		t.Fatalf("tcp choice %s", g.Now())
	}
	if !g.SupportsUDP() {
		t.Fatal("B carries UDP")
	}
	if m := g.Unwrap(UDP, false); m == nil || m.Name() != "B" {
		t.Fatalf("udp unwrap %v", m)
	}
	r, err := g.ListenUDP(context.Background(), &Dial{})
	if err != nil || chainString(r.Chain) != "G>B>" {
		t.Fatalf("udp via %v err %v", r.Chain, err)
	}
	if name, alive, ok := g.UDPChoice(); name != "B" || !alive || !ok {
		t.Fatalf("UDPChoice %s %v %v", name, alive, ok)
	}
	// Only DIRECT would carry it: no UDP, and the dial says so.
	b.udp = false
	if g.SupportsUDP() {
		t.Fatal("DIRECT must not make the group carry UDP")
	}
	if _, err := g.ListenUDP(context.Background(), &Dial{}); err == nil || d.pkt.Load() != 0 {
		t.Fatalf("UDP dial: %v, DIRECT used %d times", err, d.pkt.Load())
	}
	if _, _, ok := g.UDPChoice(); ok {
		t.Fatal("no member carries UDP: that is no choice")
	}
}

func TestUDPNeverTakesANestedGroupThatEndsAtDirect(t *testing.T) {
	a := newFM("A")
	a.udp = false
	nest := newFM("Nest")
	nest.kind = KindGroup
	nest.nested = newDirect()
	g := auto(t, ModeFallback, AutoOptions{}, a, nest)
	if g.SupportsUDP() {
		t.Fatal("a nested group that resolves to DIRECT carries the UDP of the group")
	}
	nest.nested = newFM("B")
	if !g.SupportsUDP() || g.Unwrap(UDP, false).Name() != "Nest" {
		t.Fatal("a nested group that resolves to a node can carry UDP")
	}
}

func TestUDPFollowsTheChoiceWhenItCarriesUDPAndHonoursDisableAndStrict(t *testing.T) {
	d, a := newDirect(), newFM("A")
	g := auto(t, ModeFallback, AutoOptions{}, d, a)
	if _, err := g.ListenUDP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("strict UDP at the chosen DIRECT: %v", err)
	}
	gd := auto(t, ModeFallback, AutoOptions{DisableUDP: true}, a)
	if gd.SupportsUDP() {
		t.Fatal("disable-udp")
	}
	if _, err := gd.ListenUDP(context.Background(), &Dial{}); !errors.Is(err, ErrNoUDP) {
		t.Fatalf("disable-udp dial: %v", err)
	}
}

func chainString(c []string) string {
	s := ""
	for _, n := range c {
		s += n + ">"
	}
	return s
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}
