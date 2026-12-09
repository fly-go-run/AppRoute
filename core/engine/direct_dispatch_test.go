package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// The strict-refusal tests of direct_test.go drive the exit directly; these drive it the way a flow does, through the
// dispatcher and its retry loop, behind an exit that does not say it is DIRECT (so the dispatcher's own early refusal does
// not apply and the exit's is what is tested).

// disguised is an exit that forwards to another and reports itself as a group; it counts the attempts it was given.
type disguised struct {
	V2X.Exit
	attempts atomic.Int32
}

func (d *disguised) Kind() V2X.Kind { return V2X.KindGroup }
func (d *disguised) Name() string   { return "disguised" }
func (d *disguised) DialTCP(ctx context.Context, in *V2X.Dial) (V2X.TCPResult, error) {
	d.attempts.Add(1)
	return d.Exit.DialTCP(ctx, in)
}

type fixedConfig struct{ x V2X.Exit }

func (c fixedConfig) Current() V2D.Config          { return c }
func (c fixedConfig) Next(*V2R.Meta, int) int      { return -1 }
func (c fixedConfig) Rule(int) V2D.RuleInfo        { return V2D.RuleInfo{} }
func (c fixedConfig) Exit(string) (V2X.Exit, bool) { return c.x, true }

type recorder struct {
	mu          sync.Mutex
	failed      []V2D.Failed
	established int
}

func (r *recorder) Established(*V2D.Flow, *V2D.Established) V2D.Tracker {
	r.mu.Lock()
	r.established++
	r.mu.Unlock()
	return nopTrack{}
}
func (r *recorder) Failed(_ *V2D.Flow, e *V2D.Failed) {
	r.mu.Lock()
	r.failed = append(r.failed, *e)
	r.mu.Unlock()
}

type nopTrack struct{}

func (nopTrack) AddUp(int64)   {}
func (nopTrack) AddDown(int64) {}
func (nopTrack) Close() error  { return nil }

type hostsTable map[string]string

func (hostsTable) Mapping() bool                      { return false }
func (hostsTable) HostByIP(netip.Addr) (string, bool) { return "", false }
func (hostsTable) IsFake(ip netip.Addr) bool {
	return ip.Is4() && ip.As4()[0] == 198 && ip.As4()[1] == 18
}
func (h hostsTable) HostAddr(host string) (netip.Addr, bool) {
	if s, ok := h[host]; ok {
		return netip.MustParseAddr(s), true
	}
	return netip.Addr{}, false
}

func serveOne(t *testing.T, p *probe, meta V2D.Meta, hosts V2D.Names) (*recorder, *disguised) {
	t.Helper()
	d := &disguised{Exit: p.x}
	rec := &recorder{}
	disp := V2D.New(V2D.Options{
		Source:      fixedConfig{x: d},
		Observer:    rec,
		Names:       hosts,
		IsLocal:     localNetwork,
		DialTimeout: 400 * time.Millisecond,
		Classify: func(_ V2X.Network, _ *V2D.Flow, x V2X.Exit, err error) error {
			return classifyFailure(err, x.Kind())
		},
	})
	app, peer := net.Pipe()
	defer peer.Close()
	time.AfterFunc(200*time.Millisecond, func() { _ = peer.Close() }) // a flow that was dialled ends when its app hangs up
	done := make(chan struct{})
	go func() { disp.Serve(&V2D.Flow{Conn: app, Meta: meta}); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = peer.Close()
		t.Fatal("the flow did not end")
	}
	return rec, d
}

func TestStrictFlowIsRefusedOnceBehindAnExitThatHidesDirect(t *testing.T) {
	for _, tc := range []struct {
		what  string
		meta  V2D.Meta
		hosts hostsTable
	}{
		{"a public address", V2D.Meta{IP: netip.MustParseAddr("8.8.8.8"), Port: 443}, nil},
		{"a name", V2D.Meta{Host: "example.com", Port: 443}, nil},
		{"port 53 on the router", V2D.Meta{IP: netip.MustParseAddr("192.168.1.1"), Port: 53}, nil},
		{"a name the hosts table gives a public address", V2D.Meta{Host: "pinned.test", Port: 443}, hostsTable{"pinned.test": "8.8.8.8"}},
		{"a name the hosts table gives a fake IP", V2D.Meta{Host: "pinned.test", Port: 443}, hostsTable{"pinned.test": "198.18.0.9"}},
	} {
		p := newProbe()
		tc.meta.Strict = true
		rec, d := serveOne(t, p, tc.meta, tc.hosts)
		if len(rec.failed) != 1 || rec.failed[0].Kind != V2X.FailStrictDirect || rec.established != 0 {
			t.Errorf("%s: failed %+v established %d, want one strict-direct failure", tc.what, rec.failed, rec.established)
		}
		if d.attempts.Load() != 1 {
			t.Errorf("%s: %d attempts, want 1: the refusal is final, the dispatcher must not retry it", tc.what, d.attempts.Load())
		}
		p.nothingHappened(t, tc.what)
	}
}

func TestStrictFlowToTheLocalNetworkIsDialled(t *testing.T) {
	for _, tc := range []struct {
		what  string
		meta  V2D.Meta
		hosts hostsTable
		want  string
	}{
		{"a private address", V2D.Meta{IP: netip.MustParseAddr("192.168.1.9"), Port: 445}, nil, "192.168.1.9:445"},
		{"a name the hosts table gives a private address", V2D.Meta{Host: "nas.test", Port: 445}, hostsTable{"nas.test": "10.0.0.7"}, "10.0.0.7:445"},
	} {
		p := newProbe()
		tc.meta.Strict = true
		rec, _ := serveOne(t, p, tc.meta, tc.hosts)
		if rec.established != 1 || len(rec.failed) != 0 {
			t.Errorf("%s: established %d failed %+v", tc.what, rec.established, rec.failed)
		}
		if len(p.socks.dialed) != 1 || p.socks.dialed[0][0] != netip.MustParseAddrPort(tc.want) {
			t.Errorf("%s: dialled %v, want %s", tc.what, p.socks.dialed, tc.want)
		}
		if p.resolves.Load() != 0 {
			t.Errorf("%s: the name was resolved although the hosts table answered", tc.what)
		}
	}
}

func TestNonStrictFlowIsRetriedAndHostsAddressIsNotResolved(t *testing.T) {
	p := newProbe()
	p.socks.fail = syscallRefused()
	rec, d := serveOne(t, p, V2D.Meta{IP: netip.MustParseAddr("8.8.8.8"), Port: 443}, nil)
	if d.attempts.Load() < 2 {
		t.Errorf("%d attempts: a refused connection is retried until the deadline", d.attempts.Load())
	}
	if len(rec.failed) != 1 || rec.failed[0].Kind != V2X.FailRefused {
		t.Errorf("failed %+v, want one refused", rec.failed)
	}
}

// --- UDP through the dispatcher's session ---

type udpObs struct{}

func (udpObs) RouteFailed(*V2D.Flow, V2D.UDPAddr, V2D.UDPRouteInfo, string, string) {}
func (udpObs) QUICBlocked(*V2D.Flow, V2D.UDPAddr, V2D.UDPRouteInfo)                 {}
func (udpObs) Hijack(*V2D.Flow, V2D.UDPAddr, V2D.UDPRouteInfo, V2X.Exit) V2D.UDPQueryHandler {
	return nil
}
func (udpObs) Associated(*V2D.Flow, V2D.UDPAddr, *V2D.UDPAssoc) V2D.Tracker { return nopTrack{} }

// mappedNames is the enhanced mode's tables: the real address ip stands for the name host (the ten-second mapping), and the
// hosts table gives that name the addresses in hosts, of which HostAddr names the first one that is on the local network.
type mappedNames struct {
	ip    netip.Addr
	host  string
	hosts []netip.Addr
}

func (mappedNames) Mapping() bool { return true }
func (n mappedNames) HostByIP(ip netip.Addr) (string, bool) {
	if ip == n.ip {
		return n.host, true
	}
	return "", false
}
func (mappedNames) IsFake(netip.Addr) bool { return false }
func (n mappedNames) HostAddr(host string) (netip.Addr, bool) {
	if host != n.host {
		return netip.Addr{}, false
	}
	for _, ip := range n.hosts {
		if localNetwork(ip) {
			return ip, true
		}
	}
	return n.hosts[0], true
}

// writeLog is a packet connection that remembers where datagrams were sent.
type writeLog struct {
	net.PacketConn
	mu   sync.Mutex
	sent []string
}

func (w *writeLog) WriteTo(p []byte, a net.Addr) (int, error) {
	w.mu.Lock()
	w.sent = append(w.sent, a.String())
	w.mu.Unlock()
	return len(p), nil // nothing leaves this machine
}

type logSockets struct {
	countingSockets
	log writeLog
}

func (s *logSockets) listen(ctx context.Context, network string) (net.PacketConn, error) {
	pc, err := s.countingSockets.listen(ctx, network)
	s.log.PacketConn = pc
	return &s.log, err
}

// A strict UDP flow to an address that stands for a name whose hosts entry holds a public and a private address: the private
// one is what was judged, so it is what is sent to, and the name is never looked up again (which could answer the public one).
func TestStrictUDPToAMappedNameSendsOnlyToTheAddressThatWasJudged(t *testing.T) {
	public, private := netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("192.168.1.9")
	stand := netip.MustParseAddr("10.9.9.9") // what the app dialled; it stands for the name
	for _, strict := range []bool{true, false} {
		socks := &logSockets{}
		var resolves atomic.Int32
		x := newDirect("DIRECT", directOptions{
			socks: socks,
			resolve: func(context.Context, string) ([]netip.Addr, error) {
				resolves.Add(1)
				return []netip.Addr{public, private}, nil // the public address first
			},
		})
		disp := V2D.New(V2D.Options{
			Source:  fixedConfig{x: x},
			Names:   mappedNames{ip: stand, host: "pinned.test", hosts: []netip.Addr{public, private}},
			IsLocal: localNetwork,
			Classify: func(_ V2X.Network, _ *V2D.Flow, e V2X.Exit, err error) error {
				return classifyFailure(err, e.Kind())
			},
		})
		delivered := make(chan struct{}, 1)
		sess := disp.NewUDPSession(V2D.UDPSessionOptions{
			Base:     V2D.UDPMeta{SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 50000, Strict: strict},
			Observer: udpObs{},
			Deliver:  func(netip.AddrPort, []byte) { delivered <- struct{}{} },
		})
		sess.Send(V2D.UDPAddr{IP: stand, Port: 3478}, []byte("hello"))
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			socks.log.mu.Lock()
			n := len(socks.log.sent)
			socks.log.mu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		sess.Close()
		socks.log.mu.Lock()
		sent := append([]string(nil), socks.log.sent...)
		socks.log.mu.Unlock()
		if len(sent) != 1 || sent[0] != "192.168.1.9:3478" {
			t.Errorf("strict=%v: datagrams went to %v, want only 192.168.1.9:3478 (the judged address)", strict, sent)
		}
		if resolves.Load() != 0 {
			t.Errorf("strict=%v: the name was resolved %d times; the mapped address is the destination", strict, resolves.Load())
		}
	}
}

// The twin for TCP: the hosts table gives the name a private address next to a public one, the flow is strict; the dial
// goes to the private address and the name is not resolved.
func TestStrictTCPToANameTheHostsTableGivesTwoAddressesDialsOnlyTheJudgedOne(t *testing.T) {
	p := newProbe()
	p.answer = []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("192.168.1.9")}
	hosts := mappedNames{host: "pinned.test", hosts: p.answer}
	rec, _ := serveOne(t, p, V2D.Meta{Host: "pinned.test", Port: 443, Strict: true}, hosts)
	if rec.established != 1 || len(p.socks.dialed) != 1 || p.socks.dialed[0][0] != netip.MustParseAddrPort("192.168.1.9:443") {
		t.Errorf("established %d, dialled %v, want one dial to 192.168.1.9:443", rec.established, p.socks.dialed)
	}
	if p.resolves.Load() != 0 {
		t.Error("the name was resolved")
	}
}

// DIRECT itself holds an exempted destination to a literal, whatever the caller did with the name.
func TestDirectRefusesAnExemptDestinationThatStillHasAName(t *testing.T) {
	p := newProbe()
	d := V2X.Dest{Host: "pinned.test", IP: netip.MustParseAddr("192.168.1.9"), Port: 3478, Exempt: true}
	_, err := p.x.ListenUDP(context.Background(), &V2X.Dial{Dest: d})
	strictRefused(t, "ListenUDP", err)
	_, err = p.x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
	strictRefused(t, "DialTCP", err)
	res, err := p.x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("192.168.1.9"), Port: 1, Exempt: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	_, err = res.Conn.Resolve(context.Background(), &d)
	strictRefused(t, "Resolve", err)
	if p.resolves.Load() != 0 {
		t.Error("looked the name up")
	}
}

// One flow sends to an IPv4 and an IPv6 server through the one DIRECT association; both answer.
func TestOneUDPFlowReachesIPv4AndIPv6ThroughDirect(t *testing.T) {
	v4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()
	v6, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer v6.Close()
	for _, l := range []net.PacketConn{v4, v6} {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := l.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = l.WriteTo(append([]byte("echo:"), buf[:n]...), from)
			}
		}()
	}
	x := realDirect()
	disp := V2D.New(V2D.Options{Source: fixedConfig{x: x}, IsLocal: localNetwork})
	var mu sync.Mutex
	got := map[netip.AddrPort]string{}
	sess := disp.NewUDPSession(V2D.UDPSessionOptions{
		Base:     V2D.UDPMeta{SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 50001},
		Observer: udpObs{},
		Deliver: func(src netip.AddrPort, data []byte) {
			mu.Lock()
			got[src] = string(data)
			mu.Unlock()
		},
	})
	defer sess.Close()
	a4 := v4.LocalAddr().(*net.UDPAddr).AddrPort()
	a6 := v6.LocalAddr().(*net.UDPAddr).AddrPort()
	sess.Send(V2D.UDPAddr{IP: a4.Addr(), Port: a4.Port()}, []byte("v4"))
	sess.Send(V2D.UDPAddr{IP: a6.Addr(), Port: a6.Port()}, []byte("v6"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if got[a4] != "echo:v4" || got[a6] != "echo:v6" {
		t.Errorf("replies %v, want echo:v4 from %v and echo:v6 from %v", got, a4, a6)
	}
}
