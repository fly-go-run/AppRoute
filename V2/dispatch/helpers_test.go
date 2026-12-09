package dispatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

func mustAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func mustAddrPortN(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 443)
}

// tcpPair returns two connected loopback TCP connections: TCP, because the relay's half-close is a real one.
func tcpPair(t testing.TB) (a, b net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	a, err = net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b = <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// fakeConfig is a published configuration made of Go functions.
type fakeConfig struct {
	rules []fakeRule
	exits map[string]Exit
}

type fakeRule struct {
	info  RuleInfo
	match func(*rule.Meta) bool
}

func (c *fakeConfig) Next(m *rule.Meta, from int) int {
	for i := from; i < len(c.rules); i++ {
		if c.rules[i].match(m) {
			return i
		}
	}
	return -1
}
func (c *fakeConfig) Rule(i int) RuleInfo        { return c.rules[i].info }
func (c *fakeConfig) Exit(p string) (Exit, bool) { x, ok := c.exits[p]; return x, ok }

type fakeSource struct{ cfg atomic.Pointer[fakeConfig] }

func (s *fakeSource) Current() Config {
	if c := s.cfg.Load(); c != nil {
		return c
	}
	return nil
}

// fakeExit dials through a function; calls counts attempts.
type fakeExit struct {
	name   string
	direct bool
	next   Exit // a group: what it picks now
	dial   func(ctx context.Context, d *Dial) (DialResult, error)
	calls  atomic.Int32
}

func (x *fakeExit) Name() string { return x.name }
func (x *fakeExit) Kind() exit.Kind {
	switch {
	case x.direct:
		return exit.KindDirect
	case x.next != nil:
		return exit.KindGroup
	}
	return exit.KindProxy
}
func (x *fakeExit) SupportsUDP() bool { return false }
func (x *fakeExit) Unwrap(exit.Network, bool) Exit {
	return x.next
}
func (x *fakeExit) DialTCP(ctx context.Context, d *Dial) (DialResult, error) {
	x.calls.Add(1)
	return x.dial(ctx, d)
}
func (x *fakeExit) ListenUDP(context.Context, *Dial) (UDPDialResult, error) {
	return UDPDialResult{}, errors.New("udp")
}
func (x *fakeExit) ResetSession() {}
func (x *fakeExit) Close() error  { return nil }

// recObserver records what the dispatcher reports.
type recObserver struct {
	mu      sync.Mutex
	est     []*Established
	failed  []*Failed
	tracker *recTracker
	estCh   chan struct{}
}

func newRecObserver() *recObserver {
	return &recObserver{tracker: &recTracker{closed: make(chan struct{})}, estCh: make(chan struct{}, 8)}
}

func (o *recObserver) Established(f *Flow, e *Established) Tracker {
	o.mu.Lock()
	o.est = append(o.est, e)
	o.mu.Unlock()
	o.tracker.initial.Store(e.Initial)
	o.estCh <- struct{}{}
	return o.tracker
}

func (o *recObserver) Failed(f *Flow, e *Failed) {
	o.mu.Lock()
	o.failed = append(o.failed, e)
	o.mu.Unlock()
}

func (o *recObserver) established() []*Established {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]*Established(nil), o.est...)
}

func (o *recObserver) failures() []*Failed {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]*Failed(nil), o.failed...)
}

type recTracker struct {
	up, down, initial atomic.Int64
	closes            atomic.Int32
	closed            chan struct{}
	once              sync.Once
}

func (r *recTracker) AddUp(n int64)   { r.up.Add(n) }
func (r *recTracker) AddDown(n int64) { r.down.Add(n) }
func (r *recTracker) Close() error {
	r.closes.Add(1)
	r.once.Do(func() { close(r.closed) })
	return nil
}

// fakeNames is a name table of maps.
type fakeNames struct {
	mapping bool
	byIP    map[netip.Addr]string
	fake    func(netip.Addr) bool
	addr    map[string]netip.Addr
}

func (n *fakeNames) Mapping() bool { return n.mapping }
func (n *fakeNames) HostByIP(ip netip.Addr) (string, bool) {
	h, ok := n.byIP[ip]
	return h, ok
}
func (n *fakeNames) IsFake(ip netip.Addr) bool {
	return n.fake != nil && n.fake(ip)
}
func (n *fakeNames) HostAddr(h string) (netip.Addr, bool) {
	a, ok := n.addr[h]
	return a, ok
}

type fakeResolver struct {
	ips   map[string]netip.Addr
	calls atomic.Int32
}

func (r *fakeResolver) Lookup(ctx context.Context, host string) (netip.Addr, error) {
	r.calls.Add(1)
	if ip, ok := r.ips[host]; ok {
		return ip, nil
	}
	return netip.Addr{}, fmt.Errorf("no such host")
}

// rig is one dispatcher with a single catch-all rule to an exit, an app connection pair and a goroutine in Serve.
type rig struct {
	t    *testing.T
	d    *Dispatcher
	src  *fakeSource
	obs  *recObserver
	app  net.Conn // the app's end
	flow *Flow
	done chan struct{}
}

type rigOptions struct {
	exit    *fakeExit
	meta    Meta
	names   Names
	sniff   bool
	skip    func(netip.Addr) bool
	resolve Resolver
	timeout time.Duration
	rules   []fakeRule
	exits   map[string]Exit
}

func local(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func newRig(t *testing.T, o rigOptions) *rig {
	t.Helper()
	src := &fakeSource{}
	cfg := &fakeConfig{exits: map[string]Exit{}}
	if o.exit != nil {
		cfg.exits[o.exit.name] = o.exit
		cfg.rules = []fakeRule{{info: RuleInfo{Type: "Match", Policy: o.exit.name}, match: func(*rule.Meta) bool { return true }}}
	}
	if o.rules != nil {
		cfg.rules = o.rules
	}
	for k, v := range o.exits {
		cfg.exits[k] = v
	}
	src.cfg.Store(cfg)
	obs := newRecObserver()
	d := New(Options{
		Source: src, Observer: obs, Names: o.names, Resolver: o.resolve,
		Sniff:   Sniffing{Active: func() bool { return o.sniff }, Skip: o.skip},
		IsLocal: local, DialTimeout: o.timeout,
	})
	app, core := tcpPair(t)
	r := &rig{t: t, d: d, src: src, obs: obs, app: app, flow: &Flow{Conn: core, Meta: o.meta}, done: make(chan struct{})}
	go func() { d.Serve(r.flow); close(r.done) }()
	return r
}

// wait fails the test if the flow does not end in time.
func (r *rig) wait() {
	r.t.Helper()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		r.t.Fatal("Serve did not return")
	}
}

// echoPair is a destination that returns what it reads: the exit side of a dial.
func echoConn(t testing.TB) net.Conn {
	a, b := tcpPair(t)
	go func() { _, _ = io.Copy(b, b); b.Close() }() // a server closes after the client's FIN
	return a
}

func readN(t testing.TB, c net.Conn, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %d: %v", n, err)
	}
	return buf
}

func defaultMeta(host string, port uint16) Meta {
	return Meta{OpenHost: host, Host: host, Port: port, SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 40000}
}

func ipMeta(ip string, port uint16) Meta {
	a := netip.MustParseAddr(ip)
	return Meta{OpenIP: a, IP: a, Port: port, SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 40000}
}
