package dispatch

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// --- fakes ---

type udpWrite struct {
	to   netip.AddrPort
	data string
}

// fakeUDPConn is an exit's packet connection: it records what is written and returns what the test feeds it.
type fakeUDPConn struct {
	mu       sync.Mutex
	writes   []udpWrite
	in       chan fakeDatagram
	closed   chan struct{}
	once     sync.Once
	deadline atomic.Int64
	resolve  func(d *Dest) (netip.AddrPort, error)
	// gate, when set, holds every WriteTo until it is closed (a write stalled on a dead path); entered is told when one waits.
	gate    chan struct{}
	entered chan struct{}
}

type fakeDatagram struct {
	data string
	from netip.AddrPort
}

func newFakeUDPConn() *fakeUDPConn {
	return &fakeUDPConn{in: make(chan fakeDatagram, 16), closed: make(chan struct{})}
}

func (c *fakeUDPConn) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	if c.gate != nil {
		select {
		case c.entered <- struct{}{}:
		default:
		}
		<-c.gate
	}
	select {
	case <-c.closed:
		return 0, errors.New("closed")
	default:
	}
	c.mu.Lock()
	c.writes = append(c.writes, udpWrite{to, string(p)})
	c.mu.Unlock()
	return len(p), nil
}

func (c *fakeUDPConn) sent() []udpWrite {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]udpWrite(nil), c.writes...)
}

func (c *fakeUDPConn) ReadFrom() ([]byte, func(), netip.AddrPort, error) {
	var timeout <-chan time.Time
	if dl := c.deadline.Load(); dl != 0 {
		d := time.Until(time.Unix(0, dl))
		if d <= 0 {
			return nil, nil, netip.AddrPort{}, os.ErrDeadlineExceeded
		}
		tm := time.NewTimer(d)
		defer tm.Stop()
		timeout = tm.C
	}
	select {
	case d := <-c.in:
		return []byte(d.data), nil, d.from, nil
	case <-c.closed:
		return nil, nil, netip.AddrPort{}, errors.New("closed")
	case <-timeout:
		return nil, nil, netip.AddrPort{}, os.ErrDeadlineExceeded
	}
}

func (c *fakeUDPConn) SetReadDeadline(t time.Time) error {
	c.deadline.Store(t.UnixNano())
	return nil
}

func (c *fakeUDPConn) Resolve(ctx context.Context, d *Dest) (netip.AddrPort, error) {
	if c.resolve != nil {
		return c.resolve(d)
	}
	return netip.AddrPort{}, errors.New("no resolver")
}

func (c *fakeUDPConn) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

func (c *fakeUDPConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// fakeUDPExit is an exit that carries UDP through fake connections.
type fakeUDPExit struct {
	name   string
	kind   LeafKind
	noUDP  bool
	leaf   func() string // where a dial would end now (default: name)
	delay  time.Duration // how long a dial takes
	listen func(ctx context.Context, d *Dial) (UDPDialResult, error)

	calls atomic.Int32
	mu    sync.Mutex
	conns []*fakeUDPConn
}

func (x *fakeUDPExit) Name() string      { return x.name }
func (x *fakeUDPExit) SupportsUDP() bool { return !x.noUDP }
func (x *fakeUDPExit) Kind() exit.Kind {
	switch {
	case x.leaf != nil:
		return exit.KindGroup
	case x.kind == LeafDirect:
		return exit.KindDirect
	case x.kind == LeafReject:
		return exit.KindReject
	}
	return exit.KindProxy
}

// Unwrap: an exit with a leaf function is a group that currently ends at the exit of that name.
func (x *fakeUDPExit) Unwrap(exit.Network, bool) Exit {
	if x.leaf == nil {
		return nil
	}
	return &fakeUDPExit{name: x.leaf(), kind: x.kind}
}
func (x *fakeUDPExit) ResetSession() {}
func (x *fakeUDPExit) Close() error  { return nil }
func (x *fakeUDPExit) DialTCP(context.Context, *Dial) (DialResult, error) {
	return DialResult{}, errors.New("tcp")
}

func (x *fakeUDPExit) ListenUDP(ctx context.Context, d *Dial) (UDPDialResult, error) {
	x.calls.Add(1)
	time.Sleep(x.delay)
	if x.listen != nil {
		return x.listen(ctx, d)
	}
	c := newFakeUDPConn()
	x.mu.Lock()
	x.conns = append(x.conns, c)
	x.mu.Unlock()
	return UDPDialResult{Conn: c, Chain: []string{x.name}, Direct: x.kind == LeafDirect}, nil
}

func (x *fakeUDPExit) conn(i int) *fakeUDPConn {
	x.mu.Lock()
	defer x.mu.Unlock()
	if i >= len(x.conns) {
		return nil
	}
	return x.conns[i]
}

type failedUDP struct {
	dest         string
	kind, reason string
	rule         string
	hasExit      bool
}

// recUDPObserver records what the session reports.
type recUDPObserver struct {
	mu       sync.Mutex
	failed   []failedUDP
	quic     []string
	assoc    []*UDPAssoc
	trackers []*recTracker
	hijack   func(addr UDPAddr) UDPQueryHandler
	events   chan struct{}
}

func (o *recUDPObserver) note() {
	select {
	case o.events <- struct{}{}:
	default:
	}
}

func (o *recUDPObserver) RouteFailed(f *Flow, addr UDPAddr, r UDPRouteInfo, kind, reason string) {
	o.mu.Lock()
	o.failed = append(o.failed, failedUDP{dest: addr.Key(), kind: kind, reason: reason, rule: r.Rule.Type, hasExit: r.HasExit})
	o.mu.Unlock()
	o.note()
}

func (o *recUDPObserver) QUICBlocked(f *Flow, addr UDPAddr, r UDPRouteInfo) {
	o.mu.Lock()
	o.quic = append(o.quic, addr.Key())
	o.mu.Unlock()
	o.note()
}

func (o *recUDPObserver) Hijack(f *Flow, addr UDPAddr, r UDPRouteInfo, x Exit) UDPQueryHandler {
	if o.hijack != nil {
		return o.hijack(addr)
	}
	return nil
}

func (o *recUDPObserver) Associated(f *Flow, addr UDPAddr, a *UDPAssoc) Tracker {
	tr := &recTracker{closed: make(chan struct{})}
	o.mu.Lock()
	o.assoc = append(o.assoc, a)
	o.trackers = append(o.trackers, tr)
	o.mu.Unlock()
	o.note()
	return tr
}

func (o *recUDPObserver) failures() []failedUDP {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]failedUDP(nil), o.failed...)
}

func (o *recUDPObserver) associations() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.assoc)
}

type udpRig struct {
	t      *testing.T
	s      *UDPSession
	obs    *recUDPObserver
	got    chan udpReplyMsg
	drops  [8]atomic.Int64
	params UDPParams
	pmu    sync.Mutex
}

type udpReplyMsg struct {
	src  netip.AddrPort
	data string
}

type udpRigOptions struct {
	exits  map[string]Exit
	rules  []fakeRule
	meta   UDPMeta
	names  Names
	isDNS  func(UDPAddr) bool
	params func(*UDPParams)
}

// newUDPRig is one dispatcher with the given rules and exits and one UDP session. Rules default to "everything to exit A".
func newUDPRig(t *testing.T, o udpRigOptions) *udpRig {
	t.Helper()
	cfg := &fakeConfig{exits: o.exits, rules: o.rules}
	if cfg.rules == nil {
		cfg.rules = []fakeRule{{info: RuleInfo{Type: "Match", Policy: "A"}, match: func(*rule.Meta) bool { return true }}}
	}
	src := &fakeSource{}
	src.cfg.Store(cfg)
	r := &udpRig{t: t, obs: &recUDPObserver{events: make(chan struct{}, 64)}, got: make(chan udpReplyMsg, 64)}
	r.params = UDPParams{AssocTimeout: time.Minute, FailedTTL: 5 * time.Second, DialTimeout: 2 * time.Second, ResolveTimeout: time.Second, QUICPort: 443}
	if o.params != nil {
		o.params(&r.params)
	}
	d := New(Options{
		Source: src, Names: o.names, IsLocal: local,
		UDP: UDPConfig{
			Params: func() UDPParams { r.pmu.Lock(); defer r.pmu.Unlock(); return r.params },
			IsDNS:  o.isDNS,
		},
	})
	meta := o.meta
	if !meta.SrcIP.IsValid() {
		meta.SrcIP = netip.MustParseAddr("127.0.0.1")
	}
	r.s = d.NewUDPSession(UDPSessionOptions{
		Base: meta, Observer: r.obs,
		Deliver: func(src netip.AddrPort, data []byte) { r.got <- udpReplyMsg{src, string(data)} },
		Count:   func(k DropKind, n int64) { r.drops[k].Add(n) },
	})
	t.Cleanup(func() { r.s.Close() })
	return r
}

func ipAddr(s string, port uint16) UDPAddr { return UDPAddr{IP: netip.MustParseAddr(s), Port: port} }

func (r *udpRig) waitFor(what string, cond func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting for %s", what)
		}
		select {
		case <-r.obs.events:
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (r *udpRig) reply() udpReplyMsg {
	r.t.Helper()
	select {
	case m := <-r.got:
		return m
	case <-time.After(5 * time.Second):
		r.t.Fatal("no reply")
		return udpReplyMsg{}
	}
}

func (r *udpRig) noReply() {
	r.t.Helper()
	select {
	case m := <-r.got:
		r.t.Fatalf("unexpected reply %+v", m)
	case <-time.After(100 * time.Millisecond):
	}
}

func matchPort(port uint16, policy string) fakeRule {
	return fakeRule{info: RuleInfo{Type: "DstPort", Payload: "p", Policy: policy}, match: func(m *rule.Meta) bool { return m.DstPort == port }}
}

func matchAll(policy string) fakeRule {
	return fakeRule{info: RuleInfo{Type: "Match", Policy: policy}, match: func(*rule.Meta) bool { return true }}
}

// --- tests ---

// A datagram goes out through the exit its destination's rule names; destinations of the same exit share one
// association, a different exit gets its own, and a reply comes back from where it was sent.
func TestUDPEveryDestinationIsMatchedAndSharesItsExit(t *testing.T) {
	a, b := &fakeUDPExit{name: "A"}, &fakeUDPExit{name: "B"}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a, "B": b}, rules: []fakeRule{matchPort(9000, "B"), matchAll("A")}})
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("a1"))
	r.s.Send(ipAddr("203.0.113.2", 5000), []byte("a2"))
	r.s.Send(ipAddr("203.0.113.3", 9000), []byte("b1"))
	r.waitFor("both exits to carry data", func() bool {
		return a.conn(0) != nil && len(a.conn(0).sent()) == 2 && b.conn(0) != nil && len(b.conn(0).sent()) == 1
	})
	if a.calls.Load() != 1 || b.calls.Load() != 1 {
		t.Errorf("dials A %d B %d, want one each", a.calls.Load(), b.calls.Load())
	}
	seen := map[netip.AddrPort]string{}
	for _, w := range a.conn(0).sent() { // destinations resolve concurrently: no order between them
		seen[w.to] = w.data
	}
	if seen[netip.MustParseAddrPort("203.0.113.1:5000")] != "a1" || seen[netip.MustParseAddrPort("203.0.113.2:5000")] != "a2" {
		t.Errorf("A carried %+v", a.conn(0).sent())
	}
	b.conn(0).in <- fakeDatagram{"back", netip.MustParseAddrPort("203.0.113.3:9000")}
	if m := r.reply(); m.src != netip.MustParseAddrPort("203.0.113.3:9000") || m.data != "back" {
		t.Errorf("reply %+v", m)
	}
}

// The first datagrams wait for the route and leave in order.
func TestUDPQueuedDatagramsKeepTheirOrder(t *testing.T) {
	a := &fakeUDPExit{name: "A", delay: 50 * time.Millisecond}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	for _, p := range []string{"1", "2", "3"} {
		r.s.Send(ipAddr("203.0.113.1", 5000), []byte(p))
	}
	r.waitFor("three datagrams", func() bool { return a.conn(0) != nil && len(a.conn(0).sent()) == 3 })
	for i, w := range a.conn(0).sent() {
		if w.data != string(rune('1'+i)) {
			t.Errorf("order %+v", a.conn(0).sent())
		}
	}
}

// A node without UDP is reported as such and nothing goes DIRECT; UDP/443 to it ends the flow as a QUIC block.
func TestUDPNodeWithoutUDPNeverFallsThrough(t *testing.T) {
	node := &fakeUDPExit{name: "A", noUDP: true}
	direct := &fakeUDPExit{name: "DIRECT", kind: LeafDirect}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": node, "DIRECT": direct}, rules: []fakeRule{matchAll("A")}})
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("x"))
	r.waitFor("the failure", func() bool { return len(r.obs.failures()) == 1 })
	f := r.obs.failures()[0]
	if f.kind != KindUDPUnsupported || f.rule != "Match" || !f.hasExit {
		t.Errorf("failure %+v", f)
	}
	if direct.calls.Load() != 0 || node.calls.Load() != 0 {
		t.Error("something was dialled")
	}
	// QUIC: a node without UDP closes the flow so the client retries over TCP.
	r.s.Send(ipAddr("203.0.113.1", 443), []byte("q"))
	r.waitFor("the QUIC block", func() bool { r.obs.mu.Lock(); defer r.obs.mu.Unlock(); return len(r.obs.quic) == 1 })
	// Drops are counted: one datagram refused above.
	if r.drops[DropRejected].Load() == 0 || r.drops[DropQUIC].Load() != 1 {
		t.Errorf("drops %d rejected %d quic", r.drops[DropRejected].Load(), r.drops[DropQUIC].Load())
	}
}

// After a failure the destination drops its datagrams until the TTL passes, then the rules are matched again (a changed
// selection takes effect without a new flow).
func TestUDPFailedDestinationIsRetriedAfterTheTTL(t *testing.T) {
	var allow atomic.Bool
	a := &fakeUDPExit{name: "A"}
	a.listen = func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		if !allow.Load() {
			return UDPDialResult{}, &DialError{Kind: KindRefused, Final: true, Err: errors.New("no")}
		}
		return UDPDialResult{Conn: newFakeUDPConn(), Chain: []string{"A"}}, nil
	}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}, params: func(p *UDPParams) { p.FailedTTL = 150 * time.Millisecond }})
	dst := ipAddr("203.0.113.1", 5000)
	r.s.Send(dst, []byte("1"))
	r.waitFor("the failure", func() bool { return len(r.obs.failures()) == 1 })
	if f := r.obs.failures()[0]; f.kind != KindRefused {
		t.Errorf("failure %+v", f)
	}
	r.s.Send(dst, []byte("2")) // inside the TTL: dropped, not dialled again
	time.Sleep(20 * time.Millisecond)
	if a.calls.Load() != 1 {
		t.Fatalf("%d dials inside the TTL", a.calls.Load())
	}
	allow.Store(true)
	time.Sleep(200 * time.Millisecond)
	r.s.Send(dst, []byte("3"))
	r.waitFor("a new association", func() bool { return r.obs.associations() == 1 })
}

// A retryable dial error is tried again within the deadline; a final one is not.
func TestUDPDialRetriesWhatIsWorthRetrying(t *testing.T) {
	var n atomic.Int32
	a := &fakeUDPExit{name: "A"}
	a.listen = func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		if n.Add(1) < 3 {
			return UDPDialResult{}, &DialError{Kind: KindTimeout, Err: errors.New("slow")}
		}
		return UDPDialResult{Conn: newFakeUDPConn(), Chain: []string{"A"}}, nil
	}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("x"))
	r.waitFor("the association", func() bool { return r.obs.associations() == 1 })
	if n.Load() != 3 {
		t.Errorf("%d attempts, want 3", n.Load())
	}
	final := &fakeUDPExit{name: "F", listen: func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		return UDPDialResult{}, &DialError{Kind: KindStrictDirect, Final: true, Err: errors.New("strict")}
	}}
	r2 := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": final}})
	r2.s.Send(ipAddr("203.0.113.1", 5000), []byte("x"))
	r2.waitFor("the failure", func() bool { return len(r2.obs.failures()) == 1 })
	if final.calls.Load() != 1 || r2.obs.failures()[0].kind != KindStrictDirect {
		t.Errorf("final error: %d attempts, %+v", final.calls.Load(), r2.obs.failures())
	}
}

// An association with no traffic in either direction for AssocTimeout is closed; the next datagram dials a new one.
// Traffic in either direction keeps it alive.
func TestUDPAssociationIsRebuiltAfterTheIdleTime(t *testing.T) {
	a := &fakeUDPExit{name: "A"}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}, params: func(p *UDPParams) { p.AssocTimeout = 200 * time.Millisecond }})
	dst := ipAddr("203.0.113.1", 5000)
	r.s.Send(dst, []byte("1"))
	r.waitFor("the first association", func() bool { return a.conn(0) != nil && len(a.conn(0).sent()) == 1 })
	// Replies keep it alive well past the timeout.
	for i := 0; i < 5; i++ {
		time.Sleep(80 * time.Millisecond)
		a.conn(0).in <- fakeDatagram{"r", netip.MustParseAddrPort("203.0.113.1:5000")}
		r.reply()
	}
	if a.calls.Load() != 1 || a.conn(0).isClosed() {
		t.Fatalf("closed while replies flowed (%d dials)", a.calls.Load())
	}
	r.waitFor("the idle close", func() bool { return a.conn(0).isClosed() })
	<-r.obs.trackers[0].closed
	r.s.Send(dst, []byte("2"))
	r.waitFor("the rebuilt association", func() bool { return a.conn(1) != nil && len(a.conn(1).sent()) == 1 })
}

// A strict flow never rides a DIRECT association to a destination outside the local network, even when the association
// exists for a local one.
func TestUDPStrictFlowDoesNotReuseADirectAssociation(t *testing.T) {
	direct := &fakeUDPExit{name: "DIRECT", kind: LeafDirect}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": direct}, meta: UDPMeta{Strict: true}})
	r.s.Send(ipAddr("192.168.1.9", 4000), []byte("lan"))
	r.waitFor("the local datagram", func() bool { return direct.conn(0) != nil && len(direct.conn(0).sent()) == 1 })
	for _, ip := range []string{"203.0.113.9", "8.8.8.8", "100.64.1.1"} { // 100.64/10 (a tailnet) is not the local network
		r.s.Send(ipAddr(ip, 4000), []byte("internet"))
	}
	r.waitFor("three refusals", func() bool { return len(r.obs.failures()) == 3 })
	for _, f := range r.obs.failures() {
		if f.kind != KindStrictDirect {
			t.Errorf("failure %+v", f)
		}
	}
	if n := len(direct.conn(0).sent()); n != 1 || direct.calls.Load() != 1 {
		t.Errorf("DIRECT carried %d datagrams in %d dials", n, direct.calls.Load())
	}
	// Another local destination still rides it.
	r.s.Send(ipAddr("192.168.1.10", 4000), []byte("lan2"))
	r.waitFor("the second local datagram", func() bool { return len(direct.conn(0).sent()) == 2 })
}

// UDP/443 whose exit is a proxy ends the flow; DIRECT passes; REJECT drops.
func TestUDPQUICAndRejectByExitKind(t *testing.T) {
	node := &fakeUDPExit{name: "A"}
	direct := &fakeUDPExit{name: "D", kind: LeafDirect}
	rej := &fakeUDPExit{name: "R", kind: LeafReject}
	r := newUDPRig(t, udpRigOptions{
		exits: map[string]Exit{"A": node, "D": direct, "R": rej},
		rules: []fakeRule{matchPort(8443, "R"), {info: RuleInfo{Type: "Match", Policy: "A"}, match: func(m *rule.Meta) bool { return m.DstIP == netip.MustParseAddr("203.0.113.1") }}, matchAll("D")},
	})
	r.s.Send(ipAddr("203.0.113.2", 443), []byte("direct quic"))
	r.waitFor("direct QUIC", func() bool { return direct.conn(0) != nil && len(direct.conn(0).sent()) == 1 })
	r.s.Send(ipAddr("203.0.113.3", 8443), []byte("rejected"))
	r.waitFor("the reject", func() bool { return len(r.obs.failures()) == 1 })
	if f := r.obs.failures()[0]; f.kind != KindRejected {
		t.Errorf("failure %+v", f)
	}
	r.s.Send(ipAddr("203.0.113.1", 443), []byte("proxy quic"))
	r.waitFor("the QUIC block", func() bool { r.obs.mu.Lock(); defer r.obs.mu.Unlock(); return len(r.obs.quic) == 1 })
	if node.calls.Load() != 0 {
		t.Error("a blocked QUIC datagram dialled the node")
	}
}

// A destination that was a fake IP is judged and resolved by its name, keeps its own association, and its replies are
// reported as coming from the fake address the app used. One that has no name is refused before any dial.
func TestUDPFakeIPIsRestoredAndRepliesAreMappedBack(t *testing.T) {
	fakeA, fakeB := netip.MustParseAddr("198.18.0.5"), netip.MustParseAddr("198.18.0.6")
	names := &fakeNames{mapping: true, byIP: map[netip.Addr]string{fakeA: "a.example", fakeB: "a.example"}, fake: func(ip netip.Addr) bool { return ip.As4()[0] == 198 && ip.As4()[1] == 18 }}
	real := netip.MustParseAddrPort("203.0.113.7:3478")
	node := &fakeUDPExit{name: "A"}
	node.listen = func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		if d.Dest.Host != "a.example" || d.Dest.IP.IsValid() {
			t.Errorf("the dial saw %+v", d.Dest)
		}
		c := newFakeUDPConn()
		c.resolve = func(*Dest) (netip.AddrPort, error) { return real, nil }
		node.mu.Lock()
		node.conns = append(node.conns, c)
		node.mu.Unlock()
		return UDPDialResult{Conn: c, Chain: []string{"A"}}, nil
	}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": node}, names: names})
	r.s.Send(UDPAddr{IP: fakeA, Port: 3478}, []byte("one"))
	r.s.Send(UDPAddr{IP: fakeB, Port: 3478}, []byte("two"))
	r.waitFor("both datagrams", func() bool {
		return node.conn(0) != nil && node.conn(1) != nil && len(node.conn(0).sent()) == 1 && len(node.conn(1).sent()) == 1
	})
	if w := node.conn(0).sent()[0]; w.to != real {
		t.Errorf("sent to %v", w.to)
	}
	// Each association answers as the fake address its own destination used (which one dialled first does not matter).
	node.conn(0).in <- fakeDatagram{"back", real}
	node.conn(1).in <- fakeDatagram{"back", real}
	srcs := map[netip.AddrPort]bool{r.reply().src: true, r.reply().src: true}
	if !srcs[netip.AddrPortFrom(fakeA, 3478)] || !srcs[netip.AddrPortFrom(fakeB, 3478)] {
		t.Errorf("replies from %v, want both fake IPs", srcs)
	}
	// No name: refused, nothing dialled.
	r.s.Send(UDPAddr{IP: netip.MustParseAddr("198.18.0.99"), Port: 3478}, []byte("x"))
	r.waitFor("the refusal", func() bool { return len(r.obs.failures()) == 1 })
	if f := r.obs.failures()[0]; f.kind != KindDNS || f.reason != ReasonFakeIPMissing || f.hasExit {
		t.Errorf("failure %+v", f)
	}
	if node.calls.Load() != 2 {
		t.Errorf("%d dials", node.calls.Load())
	}
}

// A group switched while an association was dialling: the association is filed under the node that really dialled, and
// the next destination of that node shares it.
func TestUDPAssociationBelongsToTheExitThatDialled(t *testing.T) {
	var current atomic.Value
	current.Store("N1")
	g := &fakeUDPExit{name: "G"}
	g.leaf = func() string { return current.Load().(string) }
	g.listen = func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		current.Store("N2") // the group switched after the key was chosen
		return UDPDialResult{Conn: newFakeUDPConn(), Chain: []string{"G", "N2"}}, nil
	}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": g}})
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("1"))
	r.waitFor("the association", func() bool { return r.obs.associations() == 1 })
	r.s.Send(ipAddr("203.0.113.2", 5000), []byte("2"))
	time.Sleep(100 * time.Millisecond)
	if g.calls.Load() != 1 {
		t.Errorf("the second destination dialled again (%d dials)", g.calls.Load())
	}
}

// A DNS server address is handed to the answerer, with the datagrams that waited, and gets no association.
func TestUDPDNSDestinationIsHijacked(t *testing.T) {
	node := &fakeUDPExit{name: "A"}
	var mu sync.Mutex
	var queries []string
	r := newUDPRig(t, udpRigOptions{
		exits: map[string]Exit{"A": node},
		isDNS: func(a UDPAddr) bool { return a.Port == 53 && a.IP.IsValid() },
	})
	r.obs.hijack = func(addr UDPAddr) UDPQueryHandler {
		return func(dst UDPAddr, payload []byte) {
			mu.Lock()
			queries = append(queries, string(payload))
			mu.Unlock()
		}
	}
	dns := ipAddr("192.0.2.53", 53)
	r.s.Send(dns, []byte("q1"))
	r.s.Send(dns, []byte("q2"))
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(queries)
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the queries were not answered")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.s.Send(dns, []byte("q3"))
	mu.Lock()
	if len(queries) != 3 || queries[0] != "q1" {
		t.Errorf("queries %v", queries)
	}
	mu.Unlock()
	if node.calls.Load() != 0 {
		t.Error("a hijacked destination was dialled")
	}
}

// Closing the session closes every association and its tracker and returns the bytes moved; a dial still running when
// it closes is closed by its own check.
func TestUDPCloseClosesAssociationsAndCountsBytes(t *testing.T) {
	a := &fakeUDPExit{name: "A"}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("12345"))
	r.waitFor("the datagram", func() bool { return a.conn(0) != nil && len(a.conn(0).sent()) == 1 })
	a.conn(0).in <- fakeDatagram{"abc", netip.MustParseAddrPort("203.0.113.1:5000")}
	r.reply()
	up, down := r.s.Close()
	if up != 5 || down != 3 {
		t.Errorf("bytes %d up %d down", up, down)
	}
	if !a.conn(0).isClosed() {
		t.Error("the association stayed open")
	}
	select {
	case <-r.obs.trackers[0].closed:
	case <-time.After(2 * time.Second):
		t.Error("the tracker was not closed")
	}
	if tr := r.obs.trackers[0]; tr.up.Load() != 5 || tr.down.Load() != 3 {
		t.Errorf("tracker counted %d up %d down", tr.up.Load(), tr.down.Load())
	}
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("late")) // a closed session ignores it
	if up2, down2 := r.s.Close(); up2 != up || down2 != down {
		t.Error("a second Close changed the totals")
	}

	// A dial that is still running when the session closes does not leak its connection.
	started, release := make(chan struct{}), make(chan struct{})
	var late atomic.Pointer[fakeUDPConn]
	slow := &fakeUDPExit{name: "A", listen: func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		close(started)
		<-release
		c := newFakeUDPConn()
		late.Store(c)
		return UDPDialResult{Conn: c, Chain: []string{"A"}}, nil
	}}
	r2 := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": slow}})
	r2.s.Send(ipAddr("203.0.113.1", 5000), []byte("x"))
	<-started
	r2.s.Close()
	close(release)
	r2.waitFor("the late connection to close", func() bool { c := late.Load(); return c != nil && c.isClosed() })
	if r2.obs.associations() != 0 {
		t.Error("an association was announced after Close")
	}
}

// A killed association (what a group switch or a network change does through the tracker) dies at once and the next
// datagram dials a new one.
func TestUDPKilledAssociationIsRebuilt(t *testing.T) {
	a := &fakeUDPExit{name: "A"}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	dst := ipAddr("203.0.113.1", 5000)
	r.s.Send(dst, []byte("1"))
	r.waitFor("the association", func() bool { return r.obs.associations() == 1 && len(a.conn(0).sent()) == 1 })
	r.obs.assoc[0].Kill()
	r.obs.assoc[0].Kill() // any number of times
	if !a.conn(0).isClosed() {
		t.Fatal("Kill left the connection open")
	}
	if n := r.s.CloseAssociations(); n != 0 {
		t.Errorf("%d associations closed again", n)
	}
	r.s.Send(dst, []byte("2"))
	r.waitFor("the rebuilt association", func() bool { return a.conn(1) != nil && len(a.conn(1).sent()) == 1 })
}

// gatedExit is an exit whose connection holds its writes until gate is closed.
func gatedExit(name string, gate chan struct{}) (*fakeUDPExit, *fakeUDPConn) {
	c := newFakeUDPConn()
	c.gate, c.entered = gate, make(chan struct{}, 1)
	x := &fakeUDPExit{name: name}
	x.listen = func(context.Context, *Dial) (UDPDialResult, error) {
		return UDPDialResult{Conn: c, Chain: []string{name}}, nil
	}
	return x, c
}

// A write that stalls while the queued datagrams are flushed must not hold the session lock: ending the associations
// (a network change) returns at once.
func TestUDPFlushDoesNotHoldTheLockWhileAWriteStalls(t *testing.T) {
	gate := make(chan struct{})
	a, c := gatedExit("A", gate)
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("1"))
	select {
	case <-c.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the flush never wrote")
	}
	done := make(chan int, 1)
	go func() { done <- r.s.CloseAssociations() }()
	select {
	case n := <-done:
		if n != 1 {
			t.Errorf("closed %d associations, want 1", n)
		}
	case <-time.After(time.Second):
		t.Fatal("CloseAssociations waited for the stalled write")
	}
	close(gate)
}

// Datagrams that arrive while the queue is being flushed leave after the queued ones, in order.
func TestUDPDatagramsDuringTheFlushKeepTheirOrder(t *testing.T) {
	gate := make(chan struct{})
	a, c := gatedExit("A", gate)
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	dst := ipAddr("203.0.113.1", 5000)
	r.s.Send(dst, []byte("1"))
	r.s.Send(dst, []byte("2"))
	select {
	case <-c.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the flush never wrote")
	}
	r.s.Send(dst, []byte("3"))
	r.s.Send(dst, []byte("4"))
	close(gate)
	r.waitFor("four datagrams", func() bool { return len(c.sent()) == 4 })
	// A datagram after the flush goes straight out, behind the rest.
	r.s.Send(dst, []byte("5"))
	r.waitFor("five datagrams", func() bool { return len(c.sent()) == 5 })
	for i, w := range c.sent() {
		if w.data != string(rune('1'+i)) {
			t.Fatalf("order %+v", c.sent())
		}
	}
}

// A strict flow's local destination that the mapping table restored to a name is judged as the address (as its first
// dial was), so a second port of it rides the same DIRECT association; a public address and DNS stay refused.
func TestUDPStrictMappedLocalAddressReusesTheDirectAssociation(t *testing.T) {
	nas := netip.MustParseAddr("192.168.1.9")
	names := &fakeNames{mapping: true, byIP: map[netip.Addr]string{nas: "nas.corp", netip.MustParseAddr("203.0.113.9"): "pub.example"}}
	direct := &fakeUDPExit{name: "DIRECT", kind: LeafDirect}
	direct.listen = func(context.Context, *Dial) (UDPDialResult, error) {
		c := newFakeUDPConn()
		c.resolve = func(d *Dest) (netip.AddrPort, error) { return netip.AddrPortFrom(d.IP, d.Port), nil }
		direct.mu.Lock()
		direct.conns = append(direct.conns, c)
		direct.mu.Unlock()
		return UDPDialResult{Conn: c, Chain: []string{"DIRECT"}, Direct: true}, nil
	}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": direct}, names: names, meta: UDPMeta{Strict: true}})
	r.s.Send(ipAddr("192.168.1.9", 5000), []byte("one"))
	r.waitFor("the first datagram", func() bool { return direct.conn(0) != nil && len(direct.conn(0).sent()) == 1 })
	r.s.Send(ipAddr("192.168.1.9", 5001), []byte("two"))
	r.waitFor("the second port", func() bool { return len(direct.conn(0).sent()) == 2 })
	if direct.calls.Load() != 1 || len(r.obs.failures()) != 0 {
		t.Fatalf("%d dials, failures %+v", direct.calls.Load(), r.obs.failures())
	}
	r.s.Send(ipAddr("203.0.113.9", 5000), []byte("public"))
	r.s.Send(ipAddr("192.168.1.9", 53), []byte("dns"))
	r.waitFor("two refusals", func() bool { return len(r.obs.failures()) == 2 })
	for _, f := range r.obs.failures() {
		if f.kind != KindStrictDirect {
			t.Errorf("failure %+v", f)
		}
	}
	if n := len(direct.conn(0).sent()); n != 2 {
		t.Errorf("DIRECT carried %d datagrams, want 2", n)
	}
}

// Associations closed while a flush is blocked (a network change): the datagrams still queued, and those that arrive
// meanwhile, go out on a new association instead of being dropped on the dead one.
func TestUDPFlushInterruptedByCloseRoutesTheRestAgain(t *testing.T) {
	gate := make(chan struct{})
	a, first := gatedExit("A", gate)
	second := newFakeUDPConn()
	gated := a.listen
	a.listen = func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		if a.calls.Load() == 1 {
			return gated(ctx, d)
		}
		return UDPDialResult{Conn: second, Chain: []string{"A"}}, nil
	}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": a}})
	dst := ipAddr("203.0.113.1", 5000)
	r.s.Send(dst, []byte("1"))
	r.s.Send(dst, []byte("2"))
	select {
	case <-first.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the flush never wrote")
	}
	if n := r.s.CloseAssociations(); n != 1 {
		t.Fatalf("closed %d associations", n)
	}
	r.s.Send(dst, []byte("3"))
	close(gate)
	r.waitFor("the queue on a new association", func() bool { return len(second.sent()) == 2 })
	for i, w := range second.sent() {
		if w.data != string(rune('2'+i)) {
			t.Fatalf("new association carried %+v", second.sent())
		}
	}
	if a.calls.Load() != 2 {
		t.Errorf("%d dials, want 2", a.calls.Load())
	}
	if n := r.drops[DropNoRoute].Load(); n != 0 {
		t.Errorf("%d datagrams dropped as no route", n)
	}
}

// One client UDP session talking to multiple destinations must re-evaluate destination-based Strict and Direct
// per destination via PrepareFlow instead of inheriting the first destination's flags.
func TestUDPPrepareFlowPerDestinationStrictAndDirect(t *testing.T) {
	direct := &fakeUDPExit{name: "DIRECT", kind: LeafDirect}
	direct.listen = func(ctx context.Context, d *Dial) (UDPDialResult, error) {
		if d.Dest.Strict {
			return UDPDialResult{}, &DialError{Kind: KindStrictDirect, Final: true, Err: errors.New("strict")}
		}
		c := newFakeUDPConn()
		direct.mu.Lock()
		direct.conns = append(direct.conns, c)
		direct.mu.Unlock()
		return UDPDialResult{Conn: c, Chain: []string{"DIRECT"}, Direct: true}, nil
	}
	proxy := &fakeUDPExit{name: "PROXY"}
	names := &fakeNames{
		mapping: true,
		byIP:    map[netip.Addr]string{netip.MustParseAddr("203.0.113.50"): "strict.example.com"},
		fake:    func(netip.Addr) bool { return false },
	}
	strictCIDR := netip.MustParsePrefix("160.79.104.0/23")
	nodeBypassIP := netip.MustParseAddr("198.51.100.77")

	rules := []fakeRule{
		{info: RuleInfo{Type: "IPCIDR", Payload: "160.79.104.0/23", Policy: "DIRECT"}, match: func(m *rule.Meta) bool {
			return m.DstIP.IsValid() && strictCIDR.Contains(m.DstIP)
		}},
		{info: RuleInfo{Type: "Domain", Payload: "strict.example.com", Policy: "DIRECT"}, match: func(m *rule.Meta) bool {
			return m.Domain == "strict.example.com"
		}},
		{info: RuleInfo{Type: "IPCIDR", Payload: "203.0.113.10/32", Policy: "DIRECT"}, match: func(m *rule.Meta) bool {
			return m.DstIP == netip.MustParseAddr("203.0.113.10")
		}},
		{info: RuleInfo{Type: "Match", Policy: "PROXY"}, match: func(*rule.Meta) bool { return true }},
	}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"DIRECT": direct, "PROXY": proxy}, rules: rules})
	obs := &recUDPObserver{}
	d := New(Options{
		Source:  src,
		Names:   names,
		IsLocal: local,
		PrepareFlow: func(m *Meta) {
			if m.Direct {
				return
			}
			if (m.OpenIP.IsValid() && strictCIDR.Contains(m.OpenIP)) || m.RuleHost() == "strict.example.com" {
				m.Strict = true
			}
			if !m.Strict && m.OpenIP == nodeBypassIP {
				m.Direct = true
			}
		},
		UDP: UDPConfig{Params: func() UDPParams {
			return UDPParams{AssocTimeout: time.Second, FailedTTL: 100 * time.Millisecond, DialTimeout: time.Second, ResolveTimeout: time.Second, QUICPort: 443}
		}},
	})
	sess := d.NewUDPSession(UDPSessionOptions{
		Base:     UDPMeta{SrcIP: netip.MustParseAddr("192.168.100.20"), SrcPort: 54321},
		Observer: obs,
		Deliver:  func(netip.AddrPort, []byte) {},
	})
	t.Cleanup(func() { _, _ = sess.Close() })

	wait := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// 1. First packet to normal DIRECT destination establishes a shared DIRECT association.
	sess.Send(ipAddr("203.0.113.10", 5000), []byte("normal"))
	wait("normal direct datagram", func() bool { return direct.conn(0) != nil && len(direct.conn(0).sent()) == 1 })

	// 2. Same session sends to strict CIDR -> must NOT reuse DIRECT association; fails closed with KindStrictDirect.
	sess.Send(ipAddr("160.79.104.10", 5000), []byte("strict-cidr"))
	// 3. Same session sends to IP reverse-mapped to strict domain -> also fails closed with KindStrictDirect.
	sess.Send(ipAddr("203.0.113.50", 5000), []byte("strict-domain"))
	wait("two strict refusals", func() bool { return len(obs.failures()) == 2 })
	for _, f := range obs.failures() {
		if f.kind != KindStrictDirect {
			t.Fatalf("expected KindStrictDirect, got %+v", f)
		}
	}

	// 4. Same session sends to node-bypass IP -> goes DIRECT, without poisoning subsequent proxy destinations.
	sess.Send(ipAddr("198.51.100.77", 5000), []byte("bypass"))
	wait("node-bypass direct datagram", func() bool { return len(direct.conn(0).sent()) == 2 })

	// 5. Subsequent normal destination still matches PROXY rule (not stuck on Direct=true).
	sess.Send(ipAddr("1.1.1.1", 5000), []byte("proxied"))
	wait("proxied datagram", func() bool { return proxy.conn(0) != nil && len(proxy.conn(0).sent()) == 1 })
}

// A long-lived UDP socket (e.g. P2P / BT / gaming) talking to more than udpMaxDest (256) distinct
// peers must evict old/LRU destinations rather than permanently dropping every new destination.
func TestUDPSessionEvictsLRUDestsPastLimit(t *testing.T) {
	direct := &fakeUDPExit{name: "DIRECT", kind: LeafDirect}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": direct}})

	const total = 300
	for i := 0; i < total; i++ {
		dst := ipAddr("203.0.113."+strconv.Itoa(1+(i%200)), uint16(10000+i))
		r.s.Send(dst, []byte("p"))
		// Wait briefly every few destinations so resolves complete and become eligible for LRU eviction.
		if (i+1)%64 == 0 {
			want := i + 1
			r.waitFor("batch sent", func() bool { return direct.conn(0) != nil && len(direct.conn(0).sent()) >= want })
		}
	}
	r.waitFor("all 300 peers sent", func() bool { return direct.conn(0) != nil && len(direct.conn(0).sent()) == total })
	if dropped := r.drops[DropQueueFull].Load(); dropped != 0 {
		t.Fatalf("DropQueueFull = %d, want 0", dropped)
	}
}
