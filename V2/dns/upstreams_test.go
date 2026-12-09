package dns

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// DoT checks the certificate unless told not to.
func TestDoTVerifiesTheCertificate(t *testing.T) {
	s := startTCP(t, "127.0.0.1:0", true)
	strict := newTestResolver(Options{Servers: []Server{{Kind: TLS, Addr: s.addr}}})
	defer strict.Close()
	if _, err := strict.Exchange(context.Background(), query1("a.test", dns.TypeA, 1)); err == nil {
		t.Error("a self-signed certificate was accepted")
	}
	if s.count() != 0 {
		t.Error("a query was sent over an unverified connection")
	}
	lax := newTestResolver(Options{Servers: []Server{{Kind: TLS, Addr: s.addr, SkipVerify: true}}})
	defer lax.Close()
	ask(t, lax, "a.test", dns.TypeA)
}

func TestDoH(t *testing.T) {
	d := startDoH(t)
	r := newTestResolver(Options{Servers: []Server{{Kind: HTTPS, Addr: d.url, SkipVerify: true}}, CacheSize: 1})
	defer r.Close()
	m := ask(t, r, "one.test", dns.TypeA)
	if m.Id != 0x1234 || firstA(t, m) != "192.0.2.1" {
		t.Fatalf("reply %v", m)
	}
	ask(t, r, "two.test", dns.TypeA)
	ask(t, r, "three.test", dns.TypeAAAA)
	if d.conn.Load() != 1 {
		t.Errorf("%d connections for 3 queries, want 1 (HTTP/2 reuse)", d.conn.Load())
	}
	r.Reset()
	ask(t, r, "four.test", dns.TypeA)
	if d.conn.Load() != 2 {
		t.Errorf("%d connections after Reset, want 2", d.conn.Load())
	}

	d.code.Store(503)
	if _, err := r.Exchange(context.Background(), query1("bad.test", dns.TypeA, 1)); err == nil {
		t.Error("an HTTP error was taken as an answer")
	}
	d.code.Store(0)

	// Certificate checks apply to DoH too.
	strict := newTestResolver(Options{Servers: []Server{{Kind: HTTPS, Addr: d.url}}})
	defer strict.Close()
	if _, err := strict.Exchange(context.Background(), query1("a.test", dns.TypeA, 1)); err == nil {
		t.Error("a self-signed DoH certificate was accepted")
	}
}

// Every socket is made by Dial, and a Dial that refuses leaves no way around it.
func TestDialIsTheOnlyWayOut(t *testing.T) {
	s := startTCP(t, "127.0.0.1:0", false)
	var dials atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		if network != "tcp" {
			return nil, errors.New("tcp only")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	r := newTestResolver(Options{Servers: []Server{{Kind: TCP, Addr: s.addr}}, Dial: dial})
	defer r.Close()
	ask(t, r, "a.test", dns.TypeA)
	if dials.Load() != 1 {
		t.Errorf("%d dials", dials.Load())
	}

	// UDP and System servers cannot be reached through a Dial that carries no UDP: they fail, they do not go direct.
	u := startUDP(t)
	ru := newTestResolver(Options{Servers: udpOf(u), Dial: dial})
	defer ru.Close()
	if _, err := ru.Exchange(context.Background(), query1("a.test", dns.TypeA, 1)); err == nil || u.count() != 0 {
		t.Errorf("UDP through a TCP-only Dial: err %v, server asked %d times", err, u.count())
	}

	refuse := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no exit") }
	rr := newTestResolver(Options{Servers: []Server{{Kind: TCP, Addr: s.addr}}, Dial: refuse})
	defer rr.Close()
	if _, err := rr.Exchange(context.Background(), query1("b.test", dns.TypeA, 1)); err == nil {
		t.Error("a refused dial still produced an answer")
	}
}

// A server given by name is resolved by the bootstrap servers only; without any it is an error and nothing is looked up.
func TestBootstrap(t *testing.T) {
	d := startDoH(t)
	boot := startUDP(t)
	boot.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		if req.Question[0].Qtype == dns.TypeA && req.Question[0].Name == "doh.test." {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "doh.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1").To4()}}
		}
		return m
	})
	url := "https://doh.test:" + strconv.Itoa(d.port) + "/dns-query"
	r := newTestResolver(Options{Servers: []Server{{Kind: HTTPS, Addr: url, SkipVerify: true}}, Bootstrap: udpOf(boot)})
	defer r.Close()
	if firstA(t, ask(t, r, "x.test", dns.TypeA)) != "192.0.2.1" || d.reqs.Load() != 1 {
		t.Fatal("DoH by name through the bootstrap server failed")
	}
	// Only the DoH host was asked of the bootstrap server, never the application's name.
	for _, m := range boot.questions() {
		if m.Question[0].Name != "doh.test." {
			t.Errorf("the bootstrap server was asked %q", m.Question[0].Name)
		}
	}

	no := newTestResolver(Options{Servers: []Server{{Kind: HTTPS, Addr: url, SkipVerify: true}}})
	defer no.Close()
	if _, err := no.Exchange(context.Background(), query1("y.test", dns.TypeA, 1)); err == nil {
		t.Error("a server name was resolved with nothing to resolve it")
	}
}

// A policy sends its names to its own servers and nothing else there.
func TestPolicy(t *testing.T) {
	main, special := startUDP(t), startUDP(t)
	r := newTestResolver(Options{
		Servers: udpOf(main),
		Policy:  []Policy{{Match: func(n string) bool { return n == "apple.com" || len(n) > 10 && n[len(n)-10:] == ".apple.com" }, Servers: udpOf(special)}},
	})
	defer r.Close()
	ask(t, r, "a.apple.com", dns.TypeA)
	ask(t, r, "apple.com", dns.TypeA)
	ask(t, r, "other.test", dns.TypeA)
	if special.count() != 2 || main.count() != 1 {
		t.Errorf("policy server asked %d, main %d; want 2 and 1", special.count(), main.count())
	}
}

// The system's resolvers are read from the source, kept until Reset, and asked in parallel.
func TestSystemServers(t *testing.T) {
	a, b := startUDP(t), startUDP(t)
	b.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})
	_, portA, _ := net.SplitHostPort(a.addr)
	_, portB, _ := net.SplitHostPort(b.addr)
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	write := func(s string) {
		if err := os.WriteFile(conf, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("# comment\nsearch example\nnameserver 127.0.0.1\nnameserver not-an-ip\n")
	port := portA
	src := func() ([]string, string, error) { return ResolvConf(conf, port)() }
	r := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: src, CacheSize: 1})
	defer r.Close()
	ask(t, r, "s1.test", dns.TypeA)
	if a.count() != 1 {
		t.Fatalf("system server A asked %d times", a.count())
	}
	// Changed on disk and in port: unnoticed until Reset.
	port = portB
	ask(t, r, "s2.test", dns.TypeA)
	if a.count() != 2 || b.count() != 0 {
		t.Errorf("the list was re-read without a Reset (A %d, B %d)", a.count(), b.count())
	}
	r.Reset()
	if _, err := r.Exchange(context.Background(), query1("s3.test", dns.TypeA, 1)); err == nil || b.count() != 1 {
		t.Errorf("after Reset the new source is used: err %v, B asked %d", err, b.count())
	}

	// A list that vanishes for a moment after it was read keeps being used until the next Reset.
	var gone atomic.Bool
	flaky := newTestResolver(Options{Servers: []Server{{Kind: System}}, CacheSize: 1, System: func() ([]string, string, error) {
		if gone.Load() {
			return nil, "", errors.New("unreadable")
		}
		return []string{"127.0.0.1"}, portA, nil
	}})
	defer flaky.Close()
	ask(t, flaky, "f1.test", dns.TypeA)
	gone.Store(true)
	flaky.mu.Lock()
	flaky.sys.at = time.Now().Add(-time.Hour) // expired: the next query reads again
	flaky.mu.Unlock()
	ask(t, flaky, "f2.test", dns.TypeA)

	empty := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: func() ([]string, string, error) { return nil, "53", nil }})
	defer empty.Close()
	if _, err := empty.Exchange(context.Background(), query1("e.test", dns.TypeA, 1)); !errors.Is(err, ErrNoServers) {
		t.Errorf("no system resolver: %v", err)
	}
}

func TestResolvConfParsing(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 192.0.2.1\n; nameserver 192.0.2.2\n#nameserver 192.0.2.3\nnameserver fe80::1%en0\nnameserver\nnameserver 2001:db8::1 extra\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, port, err := ResolvConf(conf, "53")()
	if err != nil || port != "53" || len(got) != 3 || got[0] != "192.0.2.1" || got[1] != "fe80::1%en0" || got[2] != "2001:db8::1" {
		t.Errorf("%v %q %v", got, port, err)
	}
	if _, _, err := ResolvConf(filepath.Join(t.TempDir(), "missing"), "53")(); err == nil {
		t.Error("a missing file is an error")
	}
}

func TestSystemExchangeAndFallback(t *testing.T) {
	a := startUDP(t)
	_, portA, _ := net.SplitHostPort(a.addr)
	var mode atomic.Int32 // 0 = direct answer, 1 = fallback, 2 = hard error
	var calls atomic.Int32
	r := newTestResolver(Options{
		Servers: []Server{{Kind: System}},
		System:  func() ([]string, string, error) { return []string{"127.0.0.1"}, portA, nil },
		SystemExchange: func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
			calls.Add(1)
			switch mode.Load() {
			case 0:
				m := new(dns.Msg)
				m.Rcode = dns.RcodeSuccess
				m.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(192, 168, 100, 42).To4(),
				}}
				return m, nil
			case 1:
				return nil, ErrSystemExchangeFallback
			default:
				return nil, errors.New("scoped lookup failed")
			}
		},
		CacheSize: 8,
	})
	defer r.Close()

	// Mode 0: answered directly by SystemExchange without touching UDP fallback, and cached.
	m := ask(t, r, "intra.corp.local", dns.TypeA)
	if ips := AddrsOf(m); len(ips) != 1 || ips[0].String() != "192.168.100.42" {
		t.Fatalf("unexpected direct SystemExchange answer: %v", ips)
	}
	if a.count() != 0 || calls.Load() != 1 {
		t.Fatalf("expected 0 UDP and 1 SystemExchange call, got udp=%d ex=%d", a.count(), calls.Load())
	}
	// Cached hit does not invoke SystemExchange again.
	_ = ask(t, r, "intra.corp.local", dns.TypeA)
	if calls.Load() != 1 {
		t.Fatalf("expected cache hit, got SystemExchange calls=%d", calls.Load())
	}

	// Mode 1: ErrSystemExchangeFallback falls back to Options.System UDP server list.
	mode.Store(1)
	_ = ask(t, r, "fallback.test", dns.TypeA)
	if a.count() != 1 {
		t.Fatalf("expected UDP fallback count=1, got %d", a.count())
	}

	// Mode 2: hard error is propagated without falling back to UDP.
	mode.Store(2)
	if _, err := r.Exchange(context.Background(), query1("err.test", dns.TypeA, 1)); err == nil {
		t.Fatal("expected error from SystemExchange")
	}
	if a.count() != 1 {
		t.Fatalf("hard error should not fall back to UDP, got count=%d", a.count())
	}
}

func TestLookupIP(t *testing.T) {
	s := startUDP(t)
	r := newTestResolver(Options{Servers: udpOf(s), IPv6Wait: 50 * time.Millisecond})
	defer r.Close()
	ips, err := r.LookupIP(context.Background(), "both.test", Any)
	if err != nil || len(ips) != 2 || ips[0] != mustAddr("192.0.2.1") || ips[1] != mustAddr("2001:db8::1") {
		t.Errorf("both: %v %v", ips, err)
	}
	if ips, err := r.LookupIP(context.Background(), "v4.test", V4); err != nil || len(ips) != 1 {
		t.Errorf("v4: %v %v", ips, err)
	}
	if ips, err := r.LookupIP(context.Background(), "v6.test", V6); err != nil || len(ips) != 1 || !ips[0].Is6() {
		t.Errorf("v6: %v %v", ips, err)
	}

	// AAAA slower than IPv6Wait: the IPv4 answer is not held back.
	s.setScript(func(req *dns.Msg) *dns.Msg {
		if req.Question[0].Qtype == dns.TypeAAAA {
			time.Sleep(500 * time.Millisecond)
		}
		return nil
	})
	start := time.Now()
	ips, err = r.LookupIP(context.Background(), "slow6.test", Any)
	if err != nil || len(ips) != 1 || time.Since(start) > 300*time.Millisecond {
		t.Errorf("slow AAAA: %v %v after %v", ips, err, time.Since(start))
	}

	// A is empty, AAAA has an answer: the IPv6 address is the result. Both empty: ErrNoAddress.
	s.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		if req.Question[0].Qtype == dns.TypeAAAA && req.Question[0].Name == "only6.test." {
			return nil
		}
		return m
	})
	if ips, err := r.LookupIP(context.Background(), "only6.test", Any); err != nil || len(ips) != 1 || !ips[0].Is6() {
		t.Errorf("only6: %v %v", ips, err)
	}
	if _, err := r.LookupIP(context.Background(), "none.test", Any); !errors.Is(err, ErrNoAddress) {
		t.Errorf("none: %v", err)
	}
}

func TestClosedResolverRefuses(t *testing.T) {
	s := startUDP(t)
	r := newTestResolver(Options{Servers: udpOf(s)})
	ask(t, r, "a.test", dns.TypeA)
	r.Close()
	if _, err := r.Exchange(context.Background(), query1("a.test", dns.TypeA, 1)); !errors.Is(err, ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// A system resolver that answers SERVFAIL at once does not beat a healthy one that answers a moment later (the two
// loopback families stand for two listed servers on one port).
func TestSystemRaceSkipsFailureRcodes(t *testing.T) {
	bad := startUDP(t)
	bad.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})
	_, port, _ := net.SplitHostPort(bad.addr)
	pc, err := net.ListenPacket("udp6", "[::1]:"+port)
	if err != nil {
		t.Skip("no IPv6 loopback or the port is taken")
	}
	good := &answerer{}
	good.setScript(func(req *dns.Msg) *dns.Msg { time.Sleep(150 * time.Millisecond); return nil })
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(good.handle)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	r := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: func() ([]string, string, error) { return []string{"127.0.0.1", "::1"}, port, nil }})
	defer r.Close()
	if got := firstA(t, ask(t, r, "race.test", dns.TypeA)); got != "192.0.2.1" {
		t.Errorf("answer %s", got)
	}
	if bad.count() == 0 || good.count() == 0 {
		t.Errorf("both servers must have been asked: bad %d, good %d", bad.count(), good.count())
	}

	// All of them failing is a failure, not an answer.
	good.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		return m
	})
	if _, err := r.Exchange(context.Background(), query1("allfail.test", dns.TypeA, 1)); err == nil {
		t.Error("every system server failed and an answer came back")
	}
}

func TestConnSetRejectsDialCompletedAcrossReset(t *testing.T) {
	var set connSet
	genBefore := set.generation()
	c1, c2 := net.Pipe()
	defer c2.Close()

	// Simulate Reset() running while a dial started at genBefore was still in flight.
	set.closeAll()

	if tracked, ok := set.add(c1, genBefore); ok || tracked != nil {
		t.Fatalf("stale dial across Reset was accepted: ok=%v tracked=%v", ok, tracked)
	}
	// c1 must have been closed by add().
	if _, err := c1.Write([]byte("x")); err == nil {
		t.Fatal("rejected stale conn was not closed")
	}

	// A dial started at the current generation succeeds and is closed by the next Reset().
	c3, c4 := net.Pipe()
	defer c4.Close()
	tracked, ok := set.add(c3, set.generation())
	if !ok || tracked == nil {
		t.Fatal("fresh dial at current generation was rejected")
	}
	set.closeAll()
	if _, err := tracked.Write([]byte("x")); err == nil {
		t.Fatal("tracked conn was not closed by closeAll")
	}
}
