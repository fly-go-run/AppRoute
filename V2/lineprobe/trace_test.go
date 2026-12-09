package lineprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// fakeNet answers the probes of a trace the way a path would: script maps a TTL to the router that answers it with Time
// Exceeded; every TTL from server on gets an echo reply from the server.
type fakeNet struct {
	mu      sync.Mutex
	ttl     int
	script  map[int]string
	server  string // "" : the server never answers
	at      int    // the server answers the probes of this TTL and higher
	foreign bool   // also deliver a reply that belongs to another trace
	queue   chan reply
	closed  chan struct{}
	writes  int
	failAll bool
}

type reply struct {
	b    []byte
	from net.Addr
}

func newFake(server string, at int, script map[int]string) *fakeNet {
	return &fakeNet{script: script, server: server, at: at, queue: make(chan reply, 256), closed: make(chan struct{})}
}

func (f *fakeNet) SetTTL(ttl int) error { f.ttl = ttl; return nil }

func (f *fakeNet) WriteTo(b []byte, to net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.failAll {
		return 0, errors.New("network is unreachable")
	}
	m, err := icmp.ParseMessage(1, b)
	if err != nil {
		return 0, err
	}
	echo := m.Body.(*icmp.Echo)
	udp := func(s string) net.Addr { return &net.UDPAddr{IP: net.ParseIP(s)} }
	if f.foreign && f.ttl == 1 {
		// Another trace's reply (a different high bits of the sequence) from a router that must never show up.
		f.queue <- reply{timeExceeded(f.ttl, uint16(echo.Seq)^0x4000), udp("9.9.9.9")}
	}
	if router, ok := f.script[f.ttl]; ok && (f.server == "" || f.ttl < f.at) {
		f.queue <- reply{timeExceeded(f.ttl, uint16(echo.Seq)), udp(router)}
		return len(b), nil
	}
	if f.server != "" && f.ttl >= f.at {
		rep := icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: echo.ID, Seq: echo.Seq, Data: echo.Data}}
		raw, _ := rep.Marshal(nil)
		f.queue <- reply{raw, udp(f.server)}
	}
	return len(b), nil
}

// timeExceeded is a router's answer: the start of the probe it dropped, an IPv4 header and the first 8 bytes of the echo.
func timeExceeded(ttl int, seq uint16) []byte {
	inner := make([]byte, 28)
	inner[0] = 0x45
	inner[8] = 1
	inner[9] = 1 // ICMP
	inner[20] = byte(ipv4.ICMPTypeEcho)
	inner[26], inner[27] = byte(seq>>8), byte(seq)
	m := icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: inner}}
	raw, _ := m.Marshal(nil)
	return raw
}

func (f *fakeNet) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case r := <-f.queue:
		return copy(b, r.b), r.from, nil
	case <-time.After(60 * time.Millisecond):
		return 0, nil, errors.New("i/o timeout")
	}
}

func (f *fakeNet) SetReadDeadline(time.Time) error { return nil }
func (f *fakeNet) Close() error                    { close(f.closed); return nil }

func withFake(t *testing.T, f *fakeNet) {
	t.Helper()
	old := open
	open = func() (packetConn, error) { return f, nil }
	t.Cleanup(func() { open = old })
}

func TestTraceReadsHopsAndEndsAtTheServer(t *testing.T) {
	f := newFake("198.51.100.28", 12, map[int]string{1: "192.168.100.1", 2: "192.168.1.1", 3: "100.84.0.1", 7: "59.43.46.82", 11: "59.43.88.88"})
	f.foreign = true
	withFake(t, f)
	p, err := Trace(context.Background(), netip.MustParseAddr("198.51.100.28"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Reached || p.RTT() <= 0 {
		t.Fatalf("path = %+v", p)
	}
	var got []string
	var ttls []int
	for _, h := range p.Hops {
		got = append(got, h.Addr.String())
		ttls = append(ttls, h.TTL)
	}
	// Hops 4-6 and 8-10 are missing; the server answers from TTL 12 on, and only the first of those is kept.
	want := []string{"192.168.100.1", "192.168.1.1", "100.84.0.1", "59.43.46.82", "59.43.88.88", "198.51.100.28"}
	wantTTL := []int{1, 2, 3, 7, 11, 12}
	if len(got) != len(want) {
		t.Fatalf("hops = %v (ttl %v), want %v", got, ttls, want)
	}
	for i := range want {
		if got[i] != want[i] || ttls[i] != wantTTL[i] {
			t.Fatalf("hops = %v (ttl %v), want %v (ttl %v)", got, ttls, want, wantTTL)
		}
	}
	if f.writes != MaxTTL {
		t.Fatalf("%d probes sent, want %d", f.writes, MaxTTL)
	}
	select {
	case <-f.closed:
	default:
		t.Fatal("socket not closed")
	}
}

func TestTraceServerSilent(t *testing.T) {
	f := newFake("", 0, map[int]string{1: "192.168.1.1", 2: "59.43.1.1"})
	withFake(t, f)
	p, err := Trace(context.Background(), netip.MustParseAddr("198.51.100.28"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Reached || p.RTT() != 0 || len(p.Hops) != 2 {
		t.Fatalf("path = %+v", p)
	}
}

func TestTraceIPv6Unsupported(t *testing.T) {
	if _, err := Trace(context.Background(), netip.MustParseAddr("2001:db8::1")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v", err)
	}
}

func TestTraceSocketErrors(t *testing.T) {
	old := open
	open = func() (packetConn, error) { return nil, errors.New("operation not permitted") }
	defer func() { open = old }()
	var se *SocketError
	if _, err := Trace(context.Background(), netip.MustParseAddr("1.2.3.4")); !errors.As(err, &se) {
		t.Fatalf("err = %v", err)
	}
	if se.Reason == "" || containsAddr(se.Error()) {
		t.Fatalf("reason %q", se.Error())
	}

	f := newFake("1.2.3.4", 1, nil)
	f.failAll = true
	withFake(t, f)
	if _, err := Trace(context.Background(), netip.MustParseAddr("1.2.3.4")); !errors.As(err, &se) {
		t.Fatalf("err = %v", err)
	}
}

func containsAddr(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' && s[i+1] == '.' {
			return true
		}
	}
	return false
}

func TestTraceCancelled(t *testing.T) {
	f := newFake("", 0, nil)
	withFake(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Trace(ctx, netip.MustParseAddr("1.2.3.4")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseReplyIgnoresOtherTracesAndOtherMessages(t *testing.T) {
	seq := sequence(5, 7)
	if ttl, echo, ok := parseReply(timeExceeded(7, seq), 5); !ok || echo || ttl != 7 {
		t.Fatalf("time exceeded: %d %v %v", ttl, echo, ok)
	}
	if _, _, ok := parseReply(timeExceeded(7, seq), 6); ok {
		t.Fatal("another trace's reply was taken")
	}
	// Truncated inner packet, an echo request and a TTL out of range are not replies.
	if _, _, ok := parseReply(timeExceeded(7, seq)[:10], 5); ok {
		t.Fatal("truncated message was taken")
	}
	req := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 1, Seq: int(seq)}}
	raw, _ := req.Marshal(nil)
	if _, _, ok := parseReply(raw, 5); ok {
		t.Fatal("echo request was taken")
	}
	if _, _, ok := parseReply(timeExceeded(0, sequence(5, 31)), 5); ok {
		t.Fatal("TTL 31 was taken")
	}
}

// A real unprivileged socket to this Mac: the loopback answers the first probe itself. Skipped where the system gives no
// ICMP datagram socket (a live trace of the Internet stays out of the tests).
func TestTraceLoopback(t *testing.T) {
	c, err := open()
	if err != nil {
		t.Skipf("no ICMP datagram socket: %v", err)
	}
	c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := Trace(ctx, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Skipf("loopback trace: %v", err)
	}
	if !p.Reached || len(p.Hops) != 1 || p.Hops[0].TTL != 1 || p.Hops[0].Addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("path = %+v", p)
	}
	if l := Classify(p, false); l.Name != LineUnknown || l.RTT <= 0 {
		t.Fatalf("line = %+v", l)
	}
}
