package router

import (
	"bytes"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeUDPSession struct {
	sent   atomic.Int64
	closed atomic.Int64
}

func (f *fakeUDPSession) Send(netip.AddrPort, []byte) { f.sent.Add(1) }
func (f *fakeUDPSession) Close()                      { f.closed.Add(1) }

func TestUDPSessionPoolLocalAndGlobalCaps(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)

	localIP := netip.MustParseAddr("192.168.1.2")
	lanIP := netip.MustParseAddr("192.168.100.153")

	pool := newUDPSessionPool(udpSessionPoolOptions{
		maxTotal:    4,
		maxLocal:    2,
		idleTimeout: 2 * time.Minute,
		logInterval: 10 * time.Second,
		logger:      logger,
		now:         func() time.Time { return now },
		isLocalIP:   func(ip netip.Addr) bool { return ip == localIP },
	})

	admit := func(ip netip.Addr, port uint16) (*fakeUDPSession, bool) {
		src := netip.AddrPortFrom(ip, port)
		isLocal := pool.isLocalSrc(ip)
		ok, exp := pool.canAdmit(src, isLocal, now)
		for _, cs := range exp {
			cs.close()
		}
		if !ok {
			return nil, false
		}
		fake := &fakeUDPSession{}
		cs := newUDPClientSession(isLocal, now.UnixNano())
		cs.sess = fake
		active, accepted, exp2 := pool.commit(src, cs, now)
		for _, e := range exp2 {
			e.close()
		}
		if !accepted || active != cs {
			cs.close()
			return nil, false
		}
		return fake, true
	}

	// Router-local sessions hit maxLocal (2); 3rd local session is rejected while LAN slots remain open.
	sL1, ok := admit(localIP, 30001)
	if !ok {
		t.Fatal("expected local session 1 to be admitted")
	}
	sL2, ok := admit(localIP, 30002)
	if !ok {
		t.Fatal("expected local session 2 to be admitted")
	}
	if _, ok := admit(localIP, 30003); ok {
		t.Fatal("expected local session 3 to be rejected by local cap")
	}
	if _, ok := admit(localIP, 30004); ok {
		t.Fatal("expected local session 4 to be rejected by local cap")
	}

	// Existing local sessions remain intact and reachable via fast path.
	if got := pool.get(netip.AddrPortFrom(localIP, 30001), now.UnixNano()); got == nil {
		t.Fatal("existing local session 1 should remain active")
	}
	if sL1.closed.Load() != 0 || sL2.closed.Load() != 0 {
		t.Fatal("existing local sessions must not be closed on rejection")
	}

	// LAN clients can still consume the remaining global slots (2..4).
	if _, ok := admit(lanIP, 40001); !ok {
		t.Fatal("expected LAN session 1 to be admitted despite local cap hit")
	}
	if _, ok := admit(lanIP, 40002); !ok {
		t.Fatal("expected LAN session 2 to be admitted")
	}
	if _, ok := admit(lanIP, 40003); ok {
		t.Fatal("expected LAN session 3 to be rejected by global cap")
	}

	st := pool.stats()
	if st.Active != 4 || st.LocalActive != 2 || st.Peak != 4 || st.LocalPeak != 2 {
		t.Fatalf("unexpected active/peak stats: %+v", st)
	}
	if st.Rejected != 3 || st.RejectedLocal != 2 || st.RejectedGlobal != 1 {
		t.Fatalf("unexpected rejection stats: %+v", st)
	}

	// Rate-limited logging: all 3 rejections occurred at the same timestamp -> only 1 log line emitted.
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "udp session cap reached (local)") {
		t.Fatalf("expected 1 rate-limited log line, got %d: %q", len(lines), logBuf.String())
	}

	// After logInterval passes, next rejection emits a second log line reporting suppressed=2.
	now = now.Add(11 * time.Second)
	if _, ok := admit(lanIP, 40004); ok {
		t.Fatal("expected LAN session 4 to still be rejected before idle expiry")
	}
	lines = strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "suppressed=2") {
		t.Fatalf("expected 2nd log line with suppressed=2, got: %q", logBuf.String())
	}

	// Touch LAN session 2 so only older sessions expire, then advance past idleTimeout.
	pool.get(netip.AddrPortFrom(lanIP, 40002), now.UnixNano())
	now = now.Add(2*time.Minute + time.Second)

	// Immediate idle reaping on cap pressure frees expired local & LAN slots and admits new local session.
	if _, ok := admit(localIP, 30005); !ok {
		t.Fatal("expected expired sessions to be reaped immediately and new local session admitted")
	}
	if sL1.closed.Load() != 1 || sL2.closed.Load() != 1 {
		t.Fatalf("expected expired local sessions to be closed once, got %d and %d", sL1.closed.Load(), sL2.closed.Load())
	}
	st = pool.stats()
	if st.Active != 1 || st.LocalActive != 1 {
		t.Fatalf("unexpected stats after reap+admit: %+v", st)
	}

	for _, cs := range pool.closeAll() {
		cs.close()
	}
	st = pool.stats()
	if st.Active != 0 || st.LocalActive != 0 {
		t.Fatalf("expected 0 active after closeAll, got %+v", st)
	}
}

func TestLocalHostIPCache(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var listCalls int
	cache := newLocalHostIPCache(func() time.Time { return now })
	cache.list = func() ([]net.Addr, error) {
		listCalls++
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.1.2"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("192.168.100.1"), Mask: net.CIDRMask(24, 32)},
		}, nil
	}

	// Loopback short-circuits without calling InterfaceAddrs.
	if !cache.contains(netip.MustParseAddr("127.0.0.1")) || !cache.contains(netip.MustParseAddr("::1")) {
		t.Fatal("loopback addresses must always be classified as local")
	}
	if listCalls != 0 {
		t.Fatalf("expected 0 InterfaceAddrs calls for loopback, got %d", listCalls)
	}

	// WAN and LAN router IPs (including IPv4-in-IPv6) are local; LAN client IP is not.
	if !cache.contains(netip.MustParseAddr("192.168.1.2")) {
		t.Fatal("router WAN IP must be local")
	}
	if !cache.contains(netip.MustParseAddr("::ffff:192.168.100.1")) {
		t.Fatal("mapped router LAN IP must be local")
	}
	if cache.contains(netip.MustParseAddr("192.168.100.153")) {
		t.Fatal("LAN client IP must not be local")
	}
	if listCalls != 1 {
		t.Fatalf("expected cached InterfaceAddrs (1 call), got %d", listCalls)
	}

	// Advancing past TTL triggers refresh.
	now = now.Add(udpLocalAddrCacheTTL + time.Second)
	_ = cache.contains(netip.MustParseAddr("192.168.1.2"))
	if listCalls != 2 {
		t.Fatalf("expected cache refresh after TTL (2 calls), got %d", listCalls)
	}
}

func TestUDPSessionPoolLoopbackAndEmergencyLocalCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var logBuf bytes.Buffer
	localIP := netip.MustParseAddr("192.168.1.2")
	lanIP := netip.MustParseAddr("192.168.100.153")
	dst := netip.MustParseAddrPort("198.18.4.31:9681")

	pool := newUDPSessionPool(udpSessionPoolOptions{
		maxTotal:          16,
		maxLocal:          8,
		idleTimeout:       2 * time.Minute,
		logInterval:       10 * time.Second,
		logger:            log.New(&logBuf, "", 0),
		now:               func() time.Time { return now },
		isLocalIP:         func(ip netip.Addr) bool { return ip == localIP },
		isOwnOutboundPort: func(port uint16) bool { return port == 55871 },
	})

	// Router-local source using approuted's own DIRECT outbound port is dropped as loopback.
	if !pool.checkLoopback(netip.AddrPortFrom(localIP, 55871), dst, true, now) {
		t.Fatal("expected router-local packet matching own outbound port to be dropped as loopback")
	}
	// Second loopback within logInterval is suppressed.
	if !pool.checkLoopback(netip.AddrPortFrom(localIP, 55871), dst, true, now) {
		t.Fatal("expected repeated loopback packet to be dropped")
	}
	// LAN client that happens to use the same ephemeral port MUST NOT be flagged as loopback.
	if pool.checkLoopback(netip.AddrPortFrom(lanIP, 55871), dst, false, now) {
		t.Fatal("LAN client using same numeric port must not be treated as loopback")
	}
	// Router-local source on a different port (e.g. tailscaled) is not loopback.
	if pool.checkLoopback(netip.AddrPortFrom(localIP, 41641), dst, true, now) {
		t.Fatal("router-local packet on unrelated port must not be treated as loopback")
	}

	if st := pool.stats(); st.LoopbackDropped != 2 {
		t.Fatalf("LoopbackDropped = %d, want 2", st.LoopbackDropped)
	}
	if lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n"); len(lines) != 1 || !strings.Contains(lines[0], "dropped loopback udp packet") {
		t.Fatalf("expected 1 rate-limited loopback log line, got: %q", logBuf.String())
	}

	// Emergency local cap tightens maxLocal dynamically and restores on 0.
	pool.setEmergencyLocalCap(1)
	if st := pool.stats(); st.MaxLocal != 1 {
		t.Fatalf("emergency MaxLocal = %d, want 1", st.MaxLocal)
	}
	cs := newUDPClientSession(true, now.UnixNano())
	cs.sess = &fakeUDPSession{}
	if _, accepted, _ := pool.commit(netip.AddrPortFrom(localIP, 40001), cs, now); !accepted {
		t.Fatal("first local session should fit under emergency cap 1")
	}
	if ok, _ := pool.canAdmit(netip.AddrPortFrom(localIP, 40002), true, now); ok {
		t.Fatal("second local session should be rejected while emergency cap is 1")
	}
	pool.setEmergencyLocalCap(0)
	if st := pool.stats(); st.MaxLocal != 8 {
		t.Fatalf("restored MaxLocal = %d, want 8", st.MaxLocal)
	}
	if ok, _ := pool.canAdmit(netip.AddrPortFrom(localIP, 40002), true, now); !ok {
		t.Fatal("second local session should be admitted once emergency cap is cleared")
	}
	for _, s := range pool.closeAll() {
		s.close()
	}
}

func TestUDPSessionPoolPressureSweep(t *testing.T) {
	now := time.Now()
	p := newUDPSessionPool(udpSessionPoolOptions{maxTotal: 1})
	src := netip.MustParseAddrPort("192.168.1.2:5001")
	old := newUDPClientSession(false, now.Add(-udpSessionIdle+time.Millisecond).UnixNano())
	p.sessions[netip.MustParseAddrPort("192.168.1.3:5002")] = old
	if ok, _ := p.canAdmit(src, false, now); ok {
		t.Fatal("admitted at cap")
	}
	// A concurrent commit must share the same sweep budget as admission.
	next := newUDPClientSession(false, now.UnixNano())
	defer next.close()
	if _, ok, _ := p.commit(src, next, now.Add(10*time.Millisecond)); ok {
		t.Fatal("commit repeated the sweep")
	}
	if ok, _ := p.canAdmit(src, false, now.Add(500*time.Millisecond)); ok {
		t.Fatal("repeated the sweep within a second")
	}
	if ok, expired := p.canAdmit(src, false, now.Add(time.Second)); !ok || len(expired) != 1 || expired[0] != old {
		t.Fatal("missed next sweep")
	}
}

func BenchmarkUDPSessionPoolFull(b *testing.B) {
	p := newUDPSessionPool(udpSessionPoolOptions{})
	now := time.Now()
	ip := netip.MustParseAddr("192.168.1.10")
	for i := 1; i <= p.maxTotal; i++ {
		p.sessions[netip.AddrPortFrom(ip, uint16(i))] = newUDPClientSession(false, now.UnixNano())
	}
	src := netip.AddrPortFrom(ip, 54321)
	for b.Loop() {
		p.canAdmit(src, false, now)
	}
}
