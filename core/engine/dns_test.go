package engine

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"

	log "github.com/fly-go-run/AppRoute/core/internal/corelog"
	D "github.com/miekg/dns"
)

// DNS1 (docs/specs/DNS1-port53-hijack.md). Local servers only: a UDP DNS server as the core's nameserver, a TLS DoH
// server that strict flows reach through a local SOCKS node, and a port the tests may bind in place of 53 (dnsPort).

// dnsAnswerer builds the answers of the test servers: A answers ip, AAAA an empty NOERROR, MX one record, other types
// one TXT. Names starting "nx." are NXDOMAIN; "mid." has seven 100-byte TXT records, "big." twenty. It counts the
// questions it saw by name and can hold every answer back (hold) or stay silent (mute).
type dnsAnswerer struct {
	ip    string
	mu    sync.Mutex
	asked map[string]int
	hold  atomic.Pointer[chan struct{}]
	mute  atomic.Bool
}

func (a *dnsAnswerer) total() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.asked {
		n += c
	}
	return n
}

func (a *dnsAnswerer) count(name string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked[D.Fqdn(name)]
}

func (a *dnsAnswerer) answer(req *D.Msg) *D.Msg {
	q := req.Question[0]
	a.mu.Lock()
	if a.asked == nil {
		a.asked = map[string]int{}
	}
	a.asked[q.Name]++
	a.mu.Unlock()
	if ch := a.hold.Load(); ch != nil {
		<-*ch
	}
	resp := new(D.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	hdr := D.RR_Header{Name: q.Name, Class: D.ClassINET, Ttl: 60}
	switch {
	case strings.HasPrefix(q.Name, "nx."):
		resp.Rcode = D.RcodeNameError
	case strings.HasPrefix(q.Name, "mid.") || strings.HasPrefix(q.Name, "big."):
		n := 7
		if strings.HasPrefix(q.Name, "big.") {
			n = 20
		}
		for i := 0; i < n; i++ {
			h := hdr
			h.Rrtype = D.TypeTXT
			resp.Answer = append(resp.Answer, &D.TXT{Hdr: h, Txt: []string{strings.Repeat(string(rune('a'+i)), 100)}})
		}
	case q.Qtype == D.TypeA:
		h := hdr
		h.Rrtype = D.TypeA
		resp.Answer = []D.RR{&D.A{Hdr: h, A: net.ParseIP(a.ip).To4()}}
	case q.Qtype == D.TypeAAAA:
	case q.Qtype == D.TypeMX:
		h := hdr
		h.Rrtype = D.TypeMX
		resp.Answer = []D.RR{&D.MX{Hdr: h, Preference: 10, Mx: "mail." + a.ip + ".test."}}
	default:
		h := hdr
		h.Rrtype = D.TypeTXT
		resp.Answer = []D.RR{&D.TXT{Hdr: h, Txt: []string{a.ip}}}
	}
	return resp
}

// testDNS is a UDP DNS server on loopback.
type testDNS struct {
	*dnsAnswerer
	port int
	addr string
}

func newTestDNS(t *testing.T, ip string) *testDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &dnsAnswerer{ip: ip}
	srv := &D.Server{PacketConn: pc, Handler: D.HandlerFunc(func(w D.ResponseWriter, r *D.Msg) {
		if a.mute.Load() {
			return
		}
		_ = w.WriteMsg(a.answer(r))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return &testDNS{dnsAnswerer: a, port: port, addr: fmt.Sprintf("127.0.0.1:%d", port)}
}

// testDoH is a TLS DoH server (HTTP/2) on loopback; hits counts requests.
type testDoH struct {
	*dnsAnswerer
	port int
	hits atomic.Int32
}

func newTestDoH(t *testing.T, ip string) *testDoH {
	t.Helper()
	d := &testDoH{dnsAnswerer: &dnsAnswerer{ip: ip}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.hits.Add(1)
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		var req D.Msg
		if err != nil || req.Unpack(raw) != nil || len(req.Question) != 1 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		out, _ := d.answer(&req).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d.port = srv.Listener.Addr().(*net.TCPAddr).Port
	return d
}

// useDNSPort makes port the DNS server port for the test (53 cannot be bound).
func useDNSPort(t *testing.T, port int) {
	t.Helper()
	old := dnsPort
	dnsPort = uint16(port)
	t.Cleanup(func() { dnsPort = old })
}

// useCoreResolver points the core's own resolver (what non-strict flows get) at the test server. Call after Start.
func useCoreResolver(t *testing.T, srv *testDNS) {
	t.Helper()
	r := V2D.New(V2D.Options{Servers: []V2D.Server{{Kind: V2D.UDP, Addr: srv.addr}}})
	set := currentDNSSet()
	old := set.plain
	set.plain = r
	// No restore at the end: a flow's background lookup can still be reading the field when the test returns, and the
	// core's Stop (registered by the caller before this) closes whatever the set holds then, r included.
	t.Cleanup(old.Close)
}

// useDoH points the strict resolvers at the local DoH server (a self-signed certificate, so verification is off).
func useDoH(t *testing.T, doh *testDoH) {
	t.Helper()
	old := strictDoHServers
	strictDoHServers = func() []V2D.Server {
		return []V2D.Server{{Kind: V2D.HTTPS, Addr: fmt.Sprintf("https://127.0.0.1:%d/dns-query", doh.port), SkipVerify: true}}
	}
	t.Cleanup(func() { strictDoHServers = old })
}

func withReplyTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := dnsReplyTimeout
	dnsReplyTimeout = d
	t.Cleanup(func() { dnsReplyTimeout = old })
}

// mkQuery packs a query; edns > 0 adds an OPT advertising that UDP size.
func mkQuery(id uint16, name string, qtype uint16, edns uint16) []byte {
	m := new(D.Msg)
	m.SetQuestion(D.Fqdn(name), qtype)
	m.Id = id
	if edns > 0 {
		m.SetEdns0(edns, false)
	}
	b, _ := m.Pack()
	return b
}

func dnsDst(port int) netip.AddrPort {
	return netip.MustParseAddrPort(fmt.Sprintf("192.0.2.53:%d", port))
}

// ask sends one query datagram to dst and returns the reply, checking it came from dst (the resolver the app asked).
func (a *udpApp) ask(dst netip.AddrPort, raw []byte) (*D.Msg, int) {
	a.t.Helper()
	a.sendTo(dst, raw)
	r := a.read(4 * time.Second)
	if r.err != nil || r.closed {
		a.t.Fatalf("no DNS reply: %+v", r)
	}
	if r.src != dst {
		a.t.Fatalf("reply came from %v, want %v", r.src, dst)
	}
	var m D.Msg
	if err := m.Unpack(r.payload); err != nil {
		a.t.Fatalf("reply does not parse: %v", err)
	}
	return &m, len(r.payload)
}

func answerIP(t *testing.T, m *D.Msg) string {
	t.Helper()
	for _, rr := range m.Answer {
		if a, ok := rr.(*D.A); ok {
			return a.A.String()
		}
	}
	t.Fatalf("no A record in %v", m)
	return ""
}

func lastEvent(evs []Event) Event { return evs[len(evs)-1] }

// 1. A proxy outcome on a DNS server address: the core answers, nothing goes to the node, the reply carries the
// resolver's address.
func TestDNSHijackNonStrictAnsweredByCore(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 53001, 0)

	m, _ := app.ask(dnsDst(plain.port), mkQuery(0x1234, "a.example.test", D.TypeA, 0))
	if m.Id != 0x1234 || !m.Response || !m.RecursionAvailable || m.Rcode != D.RcodeSuccess || answerIP(t, m) != "192.0.2.1" {
		t.Fatalf("reply %v", m)
	}
	if n := packets.Load(); n != 0 {
		t.Errorf("the node saw %d datagrams, want none", n)
	}
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 53001))
	if last.DNS != DNSPathCore || last.Rule != "InUser" || !last.HasDNSCounts || last.DNSAnswered != 1 || last.DNSFailed != 0 || last.Failure != "" {
		t.Errorf("final event %+v", last)
	}
	if chainLast(last) != "SS" || !last.HasDecision {
		t.Errorf("the event carries the route's chain even for the core's own answers: %+v", last.Chain)
	}
	if !strings.Contains(last.JSON(), `"dns":"core"`) || !strings.Contains(last.JSON(), `"dnsAnswered":1`) {
		t.Errorf("wire event %s", last.JSON())
	}
}

func TestDNSReservedTunnelResolverWithEnhancedMode(t *testing.T) {
	ssPort, packets := ssUDPServer(t, "secretpw")
	startEnhancedCore(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,REJECT")
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 55322, 0)
	m, _ := app.ask(netip.MustParseAddrPort("198.18.0.2:53"), mkQuery(1, "handoff.example.test", D.TypeA, 0))
	if !liveNames().IsFake(netip.MustParseAddr(answerIP(t, m))) {
		t.Fatalf("expected an enhanced DNS answer: %v", m)
	}
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 55322))
	if last.DNS != DNSPathFake || last.Failure != "" || packets.Load() != 0 {
		t.Fatalf("unexpected routing: %+v", last)
	}
}

// 2. A strict flow is answered by DoH through its node; the plain nameserver is never asked. A dead node gives SERVFAIL.
func TestDNSStrictFlowResolvesByDoHThroughItsNode(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	sp, relayed := socksServer(t, doh.port)
	startCoreWithLinks(t, socksLink(sp, "Hop")+"\n"+socksLink(freePort(t), "Dead"),
		"IN-USER,com.example.udp,Hop\nIN-USER,com.example.dead,Dead\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	events := collectEvents(t)

	app := openUDPFlow(t, udpApp1, 53010, FlagStrict)
	m, _ := app.ask(dnsDst(plain.port), mkQuery(7, "strict.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.2" {
		t.Fatalf("answered %v, want the DoH server's answer", m)
	}
	if relayed.Load() == 0 || doh.hits.Load() == 0 {
		t.Errorf("DoH did not go through the node: relayed %d, hits %d", relayed.Load(), doh.hits.Load())
	}
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 53010))
	if last.DNS != DNSPathDoH || chainLast(last) != "Hop" || last.DNSAnswered != 1 {
		t.Errorf("final event %+v", last)
	}

	// The node is down: SERVFAIL, quickly, and no plain resolver or direct dial behind it.
	hits := doh.hits.Load()
	dead := Identity{Process: "p", ProcessPath: "/x/p", User: "com.example.dead"}
	app2 := openUDPFlow(t, dead, 53011, FlagStrict)
	start := time.Now()
	m, _ = app2.ask(dnsDst(plain.port), mkQuery(8, "down.example.test", D.TypeA, 0))
	if m.Rcode != D.RcodeServerFailure || m.Id != 8 {
		t.Fatalf("node down: %v", m)
	}
	if time.Since(start) > 4*time.Second {
		t.Errorf("SERVFAIL took %v", time.Since(start))
	}
	if plain.total() != 0 || doh.hits.Load() != hits {
		t.Errorf("a resolver was reached: plain %d, doh hits %d -> %d", plain.total(), hits, doh.hits.Load())
	}
	app2.send([]byte{udpControl})
	last = lastEvent(events.end(t, 53011))
	if last.Failure != "dns" || last.Reason != ReasonDNSAnswerFailed || last.DNS != DNSPathDoH || last.DNSFailed != 1 || last.DNSAnswered != 0 || chainLast(last) != "Dead" {
		t.Errorf("final event %+v", last)
	}
}

// 3. The group a strict flow points at changes: DIRECT is refused (SERVFAIL, nothing dialled, the flow stays), another
// node gets its own resolver and connection. A missing or DIRECT exit never dials.
func TestDNSStrictFollowsTheGroupAndFailsClosed(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	spA, relayedA := socksServer(t, doh.port)
	spB, relayedB := socksServer(t, doh.port)
	port, secret := startCoreWithLinks(t, socksLink(spA, "A")+"\n"+socksLink(spB, "B"),
		policyBlock("IN-USER,com.example.udp,"+SelectGroup)+"MATCH,DIRECT")
	useCoreResolver(t, plain)
	events := collectEvents(t)
	selectNode(t, port, secret, SelectGroup, "A")

	app := openUDPFlow(t, udpApp1, 53020, FlagStrict)
	dst := dnsDst(plain.port)
	m, _ := app.ask(dst, mkQuery(1, "one.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.2" || relayedA.Load() == 0 || relayedB.Load() != 0 {
		t.Fatalf("first query: %v, A %d B %d", m, relayedA.Load(), relayedB.Load())
	}

	// DIRECT after the DoH connection exists: an uncached name is refused, a cached one too.
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	hits, a0 := doh.hits.Load(), relayedA.Load()
	for i, name := range []string{"two.example.test", "one.example.test"} {
		m, _ = app.ask(dst, mkQuery(uint16(2+i), name, D.TypeA, 0))
		if m.Rcode != D.RcodeServerFailure {
			t.Fatalf("%s on DIRECT: %v, want SERVFAIL", name, m)
		}
	}
	if doh.hits.Load() != hits || relayedA.Load() != a0 || plain.total() != 0 {
		t.Errorf("something was dialled: hits %d -> %d, A %d -> %d, plain %d", hits, doh.hits.Load(), a0, relayedA.Load(), plain.total())
	}
	// A flow that only ever saw DIRECT says why, and is not cut.
	app2 := openUDPFlow(t, udpApp1, 53021, FlagStrict)
	app2.ask(dst, mkQuery(9, "three.example.test", D.TypeA, 0))
	m, _ = app2.ask(dst, mkQuery(10, "four.example.test", D.TypeA, 0))
	if m.Rcode != D.RcodeServerFailure {
		t.Fatalf("second query on a DIRECT group: %v", m)
	}
	app2.send([]byte{udpControl})
	last := lastEvent(events.end(t, 53021))
	if last.Failure != "strict-direct" || last.DNSFailed != 2 || chainLast(last) != "DIRECT" {
		t.Errorf("final event %+v", last)
	}

	// Node B: a new resolver, a new connection.
	selectNode(t, port, secret, SelectGroup, "B")
	m, _ = app.ask(dst, mkQuery(11, "five.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.2" || relayedB.Load() == 0 || relayedA.Load() != a0 {
		t.Fatalf("after switching to B: %v, A %d (was %d), B %d", m, relayedA.Load(), a0, relayedB.Load())
	}

	// No exit, or DIRECT, never dials, whatever asks.
	hits = doh.hits.Load()
	for _, exit := range []string{"NoSuchNode", "DIRECT", "REJECT"} {
		if r, err := strictResolver(exit); err == nil {
			t.Errorf("exit %q has a resolver: %v", exit, r)
		}
	}
	if doh.hits.Load() != hits {
		t.Errorf("a resolver without an exit reached the DoH server (%d -> %d)", hits, doh.hits.Load())
	}
}

// 3a. A node without UDP still carries DNS: the core's resolver (non-strict) or DoH over TCP (strict).
func TestDNSThroughTCPOnlyNode(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	sp, relayed := socksServer(t, doh.port)
	startCoreWithLinks(t, socksLink(sp, "NoUDP"), "IN-USER,com.example.udp,NoUDP\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	events := collectEvents(t)

	loose := openUDPFlow(t, udpApp1, 53030, 0)
	m, _ := loose.ask(dnsDst(plain.port), mkQuery(1, "tcponly.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.1" {
		t.Errorf("non-strict: %v", m)
	}
	strict := openUDPFlow(t, udpApp1, 53031, FlagStrict)
	m, _ = strict.ask(dnsDst(plain.port), mkQuery(2, "tcponly2.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.2" || relayed.Load() == 0 {
		t.Errorf("strict: %v, relayed %d", m, relayed.Load())
	}
	loose.send([]byte{udpControl})
	strict.send([]byte{udpControl})
	for _, port := range []uint16{53030, 53031} {
		if last := lastEvent(events.end(t, port)); last.Failure != "" || last.DNSAnswered != 1 {
			t.Errorf("port %d: final event %+v (udp-unsupported must not drop a DNS destination)", port, last)
		}
	}
}

// 4. A DIRECT outcome is forwarded unchanged (a UDP echo plays the resolver); a strict flow on DIRECT gets SERVFAIL per
// query, is not cut, and nothing is forwarded.
func TestDNSDirectOutcomeIsForwardedAndStrictIsRefused(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	useDNSPort(t, echo.port)
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)

	app := openUDPFlow(t, udpApp1, 53040, 0)
	q := mkQuery(5, "direct.example.test", D.TypeA, 0)
	r := app.expectEcho(lo(echo.port), q)
	if r.src != lo(echo.port) {
		t.Errorf("source %v", r.src)
	}
	app.send([]byte{udpControl})
	if last := lastEvent(events.end(t, 53040)); last.DNS != "" || chainLast(last) != "DIRECT" {
		t.Errorf("a forwarded flow is no DNS flow: %+v", last)
	}

	before := len(echo.sources())
	strict := openUDPFlow(t, udpApp1, 53041, FlagStrict)
	for i := 0; i < 2; i++ {
		m, _ := strict.ask(lo(echo.port), mkQuery(uint16(20+i), "strictdirect.example.test", D.TypeA, 0))
		if m.Rcode != D.RcodeServerFailure {
			t.Fatalf("strict on DIRECT: %v", m)
		}
	}
	if len(echo.sources()) != before {
		t.Fatal("a strict query was forwarded to the destination")
	}
	strict.send([]byte{udpControl})
	if last := lastEvent(events.end(t, 53041)); last.Failure != "strict-direct" || last.DNSFailed != 2 {
		t.Errorf("final event %+v", last)
	}
}

// 5. REJECT: dropped and counted, no reply.
func TestDNSRejectIsDropped(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	useDNSPort(t, echo.port)
	startCore(t, "IN-USER,com.example.udp,REJECT\nMATCH,DIRECT")
	before := UDPStats().Rejected
	app := openUDPFlow(t, udpApp1, 53050, 0)
	app.sendTo(lo(echo.port), mkQuery(1, "reject.example.test", D.TypeA, 0))
	app.expectSilence(500 * time.Millisecond)
	if UDPStats().Rejected <= before {
		t.Error("the drop was not counted")
	}
	if n := len(echo.sources()); n != 0 {
		t.Errorf("%d datagrams reached the destination", n)
	}
}

// 6. The reply is built per query.
func TestDNSReplyIsBuiltPerQuery(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	ssPort, _ := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 53060, 0)
	dst := dnsDst(plain.port)

	m1, _ := app.ask(dst, mkQuery(0x1111, "same.example.test", D.TypeA, 0))
	m2, _ := app.ask(dst, mkQuery(0x2222, "same.example.test", D.TypeA, 0))
	if m1.Id != 0x1111 || m2.Id != 0x2222 || answerIP(t, m2) != "192.0.2.1" {
		t.Errorf("ids %#x %#x", m1.Id, m2.Id)
	}
	if n := plain.count("same.example.test"); n != 1 {
		t.Errorf("the nameserver was asked %d times, want 1 (the second answer is the cache's)", n)
	}
	if m2.Question[0].Name != "same.example.test." {
		t.Errorf("question %v", m2.Question)
	}

	nx, _ := app.ask(dst, mkQuery(3, "nx.example.test", D.TypeA, 0))
	if nx.Rcode != D.RcodeNameError || len(nx.Answer) != 0 {
		t.Errorf("NXDOMAIN came back as %v", nx)
	}

	// Truncation: 512 without EDNS, the EDNS size otherwise (never above 1232).
	m, n := app.ask(dst, mkQuery(4, "mid.example.test", D.TypeTXT, 0))
	if !m.Truncated || n > 512 {
		t.Errorf("no EDNS: truncated %v, %d bytes", m.Truncated, n)
	}
	m, n = app.ask(dst, mkQuery(5, "mid.example.test", D.TypeTXT, 1232))
	if m.Truncated || len(m.Answer) != 7 || n > 1232 {
		t.Errorf("EDNS 1232: truncated %v, %d answers, %d bytes", m.Truncated, len(m.Answer), n)
	}
	m, n = app.ask(dst, mkQuery(6, "big.example.test", D.TypeTXT, 4096))
	if !m.Truncated || n > 1232 {
		t.Errorf("EDNS 4096 on a large answer: truncated %v, %d bytes", m.Truncated, n)
	}
}

func TestDNSOddQueries(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	startCoreWithLinks(t, ssLink(1, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 53070, 0)
	dst := dnsDst(plain.port)

	notify := mkQuery(0x0a0a, "x.example.test", D.TypeA, 0)
	notify[2] |= byte(D.OpcodeNotify << 3)
	if m, _ := app.ask(dst, notify); m.Rcode != D.RcodeNotImplemented || m.Id != 0x0a0a {
		t.Errorf("opcode NOTIFY: %v", m)
	}
	chaos := new(D.Msg)
	chaos.SetQuestion("version.bind.", D.TypeTXT)
	chaos.Question[0].Qclass = D.ClassCHAOS
	chaos.Id = 0x0b0b
	raw, _ := chaos.Pack()
	if m, _ := app.ask(dst, raw); m.Rcode != D.RcodeNotImplemented {
		t.Errorf("class CHAOS: %v", m)
	}
	broken := mkQuery(0x0c0c, "x.example.test", D.TypeA, 0)[:14] // the question is cut off
	if m, _ := app.ask(dst, broken); m.Rcode != D.RcodeFormatError || m.Id != 0x0c0c {
		t.Errorf("cut question: %v", m)
	}
	app.sendTo(dst, []byte{1, 2, 3}) // not even a header: dropped
	app.expectSilence(300 * time.Millisecond)
	// The flow still works.
	if m, _ := app.ask(dst, mkQuery(1, "fine.example.test", D.TypeA, 0)); answerIP(t, m) != "192.0.2.1" {
		t.Errorf("after odd queries: %v", m)
	}
}

// A lookup that never completes is answered SERVFAIL when the deadline passes.
func TestDNSTimeoutIsServfail(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	withReplyTimeout(t, 600*time.Millisecond)
	startCoreWithLinks(t, ssLink(1, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	plain.mute.Store(true)
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 53080, 0)
	start := time.Now()
	m, _ := app.ask(dnsDst(plain.port), mkQuery(1, "silent.example.test", D.TypeA, 0))
	if m.Rcode != D.RcodeServerFailure || time.Since(start) > 3*time.Second {
		t.Errorf("rcode %d after %v", m.Rcode, time.Since(start))
	}
	app.send([]byte{udpControl})
	if last := lastEvent(events.end(t, 53080)); last.Failure != "dns" || last.Reason != ReasonDNSAnswerFailed || last.DNSFailed != 1 {
		t.Errorf("final event %+v", last)
	}
}

// 10. The 33rd query in flight of a flow is dropped and counted; the flow keeps working.
func TestDNSInflightBound(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	startCoreWithLinks(t, ssLink(1, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 53090, 0)
	dst := dnsDst(plain.port)
	app.ask(dst, mkQuery(1, "warm.example.test", D.TypeA, 0)) // the destination's route is decided

	gate := make(chan struct{})
	plain.hold.Store(&gate)
	before := UDPStats().QueueFull
	for i := 0; i < 33; i++ {
		app.sendTo(dst, mkQuery(uint16(100+i), fmt.Sprintf("n%d.example.test", i), D.TypeA, 0))
	}
	waitUntil(t, 3*time.Second, "the drop to be counted", func() bool { return UDPStats().QueueFull == before+1 })
	close(gate)
	plain.hold.Store(nil)
	got := map[uint16]bool{}
	for i := 0; i < 32; i++ {
		r := app.read(4 * time.Second)
		if r.err != nil {
			t.Fatalf("reply %d: %v", i, r.err)
		}
		var m D.Msg
		_ = m.Unpack(r.payload)
		got[m.Id] = true
	}
	if len(got) != 32 {
		t.Errorf("%d distinct replies, want 32", len(got))
	}
	if m, _ := app.ask(dst, mkQuery(7, "after.example.test", D.TypeA, 0)); answerIP(t, m) != "192.0.2.1" {
		t.Errorf("the flow stopped working: %v", m)
	}
}

// TCP 53: several length-prefixed queries on one connection, written in pieces; Stop closes the connection.
func TestDNSTCPHijack(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	events := collectEvents(t)

	start := time.Now()
	fd, err := OpenTCPWithFlags("192.0.2.53", dnsPort, udpApp1, 53100, 53100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("OpenTCP took %v: the route must be decided off the call", time.Since(start))
	}
	conn := swiftSide(t, fd)
	frame := func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
	q1, q2 := frame(mkQuery(0x0101, "tcp1.example.test", D.TypeA, 0)), frame(mkQuery(0x0202, "big.example.test", D.TypeTXT, 0))
	// Split writes: inside the length, inside the message, then the second query whole.
	for _, piece := range [][]byte{q1[:1], q1[1:7], q1[7:], q2} {
		if _, err := conn.Write(piece); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	read := func() *D.Msg {
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		var head [2]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, binary.BigEndian.Uint16(head[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatal(err)
		}
		var m D.Msg
		if err := m.Unpack(b); err != nil {
			t.Fatal(err)
		}
		return &m
	}
	seen := map[uint16]*D.Msg{}
	for i := 0; i < 2; i++ {
		m := read()
		seen[m.Id] = m
	}
	if m := seen[0x0101]; m == nil || answerIP(t, m) != "192.0.2.1" {
		t.Errorf("first reply %v", m)
	}
	if m := seen[0x0202]; m == nil || m.Truncated || len(m.Answer) != 20 {
		t.Errorf("a TCP reply is not truncated: %v", m)
	}
	if packets.Load() != 0 {
		t.Errorf("the node saw %d datagrams", packets.Load())
	}
	// Stop closes the open connection.
	Stop()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("the connection survived Stop: %v", err)
	}
	last := lastEvent(events.end(t, 53100))
	if last.DNS != DNSPathCore || last.DNSAnswered != 2 || !last.HasBytes || last.Upload == 0 {
		t.Errorf("final event %+v", last)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// TCP 53 on DIRECT goes through as today; strict on DIRECT gets SERVFAIL per query.
func TestDNSTCPDirectAndStrict(t *testing.T) {
	port, _ := echoServer(t)
	useDNSPort(t, port)
	startCore(t, "MATCH,DIRECT")
	expectEcho(t, dial(t, "127.0.0.1", port, udpApp1))

	fd, err := OpenTCPWithFlags("127.0.0.1", dnsPort, udpApp1, 53110, 53110, FlagStrict)
	if err != nil {
		t.Fatal(err)
	}
	conn := swiftSide(t, fd)
	q := mkQuery(0x0303, "strict.example.test", D.TypeA, 0)
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(head[:]))
	_, _ = io.ReadFull(conn, b)
	var m D.Msg
	if err := m.Unpack(b); err != nil || m.Rcode != D.RcodeServerFailure || m.Id != 0x0303 {
		t.Errorf("strict TCP on DIRECT: %v %v", m.Rcode, err)
	}
}

// 7. Enhanced mode: A is a fake IP, other types take the strict or core path; restore-only issues nothing.
func TestDNSEnhancedModeIssuing(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	sp, _ := socksServer(t, doh.port)
	startEnhancedCore(t, socksLink(sp, "Hop"), "IN-USER,com.example.udp,Hop\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	events := collectEvents(t)
	dst := dnsDst(plain.port)

	loose := openUDPFlow(t, udpApp1, 53120, 0)
	m, _ := loose.ask(dst, mkQuery(1, "fake.example.test", D.TypeA, 0))
	if ip := netip.MustParseAddr(answerIP(t, m)); !netip.MustParsePrefix("198.18.0.0/16").Contains(ip) {
		t.Errorf("A answer %v is not a fake IP", ip)
	}
	if plain.total() != 0 {
		t.Error("a fake answer asked the nameserver")
	}
	m, _ = loose.ask(dst, mkQuery(2, "mail.example.test", D.TypeMX, 0))
	if len(m.Answer) != 1 || !strings.Contains(m.Answer[0].String(), "192.0.2.1") {
		t.Errorf("MX non-strict: %v", m)
	}
	strict := openUDPFlow(t, udpApp1, 53121, FlagStrict)
	m, _ = strict.ask(dst, mkQuery(3, "mail2.example.test", D.TypeMX, 0))
	if len(m.Answer) != 1 || !strings.Contains(m.Answer[0].String(), "192.0.2.2") {
		t.Errorf("MX strict: %v", m)
	}
	loose.send([]byte{udpControl})
	strict.send([]byte{udpControl})
	if last := lastEvent(events.end(t, 53120)); last.DNS != DNSPathCore || last.DNSAnswered != 2 {
		t.Errorf("non-strict flow: the latest query was the core's: %+v", last)
	}
	sawFake := false
	for _, ev := range events.forPort(53120) {
		sawFake = sawFake || ev.DNS == DNSPathFake
	}
	if !sawFake {
		t.Error("no event said fake")
	}
	if last := lastEvent(events.end(t, 53121)); last.DNS != DNSPathDoH || chainLast(last) != "Hop" {
		t.Errorf("strict flow: %+v", last)
	}
}

func TestDNSRestoreOnlyNeverIssuesFakes(t *testing.T) {
	plain := newTestDNS(t, "192.0.2.1")
	useDNSPort(t, plain.port)
	if err := SetEnhancedMode(EnhancedRestoreOnly, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetEnhancedMode(EnhancedOff, "") })
	startCoreWithLinks(t, ssLink(1, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 53130, 0)
	m, _ := app.ask(dnsDst(plain.port), mkQuery(1, "real.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.1" {
		t.Errorf("restore-only answered %v, want the real address", m)
	}
}

// 8. Query names never reach the log (info level, mihomo's logger and ours).
func TestDNSNeverLogsQueryNames(t *testing.T) {
	withReplyTimeout(t, 300*time.Millisecond)
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	sp, _ := socksServer(t, doh.port)
	startCoreWithLinks(t, socksLink(sp, "Hop"), "IN-USER,com.example.udp,Hop\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	// What mihomo prints at the product's levels (its subscribers get debug lines whatever the level); info is the loosest.
	var out fixtureLog
	oldOutput := stdlog.Writer()
	stdlog.SetOutput(&out)
	prevLevel := log.Level()
	log.SetLevel(log.INFO)
	defer func() {
		log.SetLevel(prevLevel)
		stdlog.SetOutput(oldOutput)
	}()
	stdlog.Print("dns-log-capture-ready")
	if !strings.Contains(out.String(), "dns-log-capture-ready") {
		t.Fatal("native logger capture is not active")
	}
	loose, strict := openUDPFlow(t, udpApp1, 53140, 0), openUDPFlow(t, udpApp1, 53141, FlagStrict)
	loose.ask(dnsDst(plain.port), mkQuery(1, "canary-loose-name.example.test", D.TypeA, 0))
	strict.ask(dnsDst(plain.port), mkQuery(2, "canary-strict-name.example.test", D.TypeA, 0))
	plain.mute.Store(true)
	loose.ask(dnsDst(plain.port), mkQuery(3, "canary-failing-name.example.test", D.TypeA, 0))
	time.Sleep(200 * time.Millisecond)
	logged := out.String()
	if strings.Contains(logged, "canary-") {
		t.Errorf("a query name reached the log:\n%s", logged)
	}
}

// 9. An Apply that replaces a node of the same name: strict DNS dials the new one.
func TestDNSResolversAreDroppedOnApply(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	spOld, relayedOld := socksServer(t, doh.port)
	spNew, relayedNew := socksServer(t, doh.port)
	startCoreWithLinks(t, socksLink(spOld, "Hop"), "IN-USER,com.example.udp,Hop\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 53150, FlagStrict)
	dst := dnsDst(plain.port)

	m, _ := app.ask(dst, mkQuery(1, "old.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.2" || relayedOld.Load() == 0 {
		t.Fatalf("before: %v old %d", m, relayedOld.Load())
	}
	oldCount := relayedOld.Load()
	if _, err := UpdateNodes(socksLink(spNew, "Hop")); err != nil {
		t.Fatal(err)
	}
	m, _ = app.ask(dst, mkQuery(2, "new.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.2" || relayedNew.Load() == 0 || relayedOld.Load() != oldCount {
		t.Fatalf("after: %v new %d old %d (was %d)", m, relayedNew.Load(), relayedOld.Load(), oldCount)
	}
}

// A long-lived flow follows the groups as they are published now: an apply that rebuilds the group (the old object still
// points at a node that was removed) must not leave strict DNS on the old member, and a removed target fails closed.
func TestDNSFollowsGroupsRebuiltByApply(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, plain.port)
	useDoH(t, doh)
	spA, relayedA := socksServer(t, doh.port)
	spB, relayedB := socksServer(t, doh.port)
	port, secret := startCoreWithLinks(t, socksLink(spA, "A")+"\n"+socksLink(spB, "B"),
		policyBlock("IN-USER,com.example.udp,"+SelectGroup, "IN-USER,com.example.hop,B")+"MATCH,DIRECT")
	useCoreResolver(t, plain)
	selectNode(t, port, secret, SelectGroup, "A")
	app := openUDPFlow(t, udpApp1, 53160, FlagStrict)
	hop := openUDPFlow(t, Identity{Process: "p", ProcessPath: "/x/p", User: "com.example.hop"}, 53161, FlagStrict)
	dst := dnsDst(plain.port)
	if m, _ := app.ask(dst, mkQuery(1, "before.example.test", D.TypeA, 0)); answerIP(t, m) != "192.0.2.2" || relayedA.Load() == 0 {
		t.Fatalf("before the apply: A %d", relayedA.Load())
	}
	if m, _ := hop.ask(dst, mkQuery(1, "hop1.example.test", D.TypeA, 0)); answerIP(t, m) != "192.0.2.2" {
		t.Fatalf("hop before: %v", m)
	}

	// A is gone: the group is rebuilt over B only; the flow holds the old group object.
	if _, err := UpdateNodes(socksLink(spB, "B")); err != nil {
		t.Fatal(err)
	}
	selectNode(t, port, secret, SelectGroup, "B")
	a0, hits := relayedA.Load(), doh.hits.Load()
	if m, _ := app.ask(dst, mkQuery(2, "after.example.test", D.TypeA, 0)); answerIP(t, m) != "192.0.2.2" || relayedB.Load() == 0 || relayedA.Load() != a0 {
		t.Fatalf("after the apply: %v, A %d (was %d), B %d", m, relayedA.Load(), a0, relayedB.Load())
	}

	// The node a rule points at is removed: SERVFAIL, no direct dial.
	if _, err := UpdateNodes(socksLink(spA, "A")); err != nil {
		t.Fatal(err)
	}
	hits = doh.hits.Load()
	if m, _ := hop.ask(dst, mkQuery(3, "hop2.example.test", D.TypeA, 0)); m.Rcode != D.RcodeServerFailure {
		t.Fatalf("removed target: %v", m)
	}
	if doh.hits.Load() != hits || plain.total() != 0 {
		t.Errorf("something was dialled for a removed target: doh %d -> %d, plain %d", hits, doh.hits.Load(), plain.total())
	}
}

// fakeGroup records how its members are asked for: a strict DNS lookup counts as a use of every group on the route.
type fakeGroup struct {
	V2X.Exit
	name  string
	next  V2X.Exit
	touch *[]bool
}

func (g fakeGroup) Name() string { return g.name }
func (g fakeGroup) Unwrap(_ V2X.Network, touch bool) V2X.Exit {
	if g.next == nil {
		return nil
	}
	*g.touch = append(*g.touch, touch)
	return g.next
}

func TestStrictExitCountsGroupsAsUsed(t *testing.T) {
	var touches []bool
	leaf := fakeGroup{name: "leaf", touch: &touches}
	outer := fakeGroup{name: "outer", touch: &touches, next: fakeGroup{name: "inner", touch: &touches, next: leaf}}
	if got := exitTouching(outer, V2X.TCP); got.Name() != "leaf" {
		t.Fatalf("exit %q", got.Name())
	}
	if len(touches) != 2 || !touches[0] || !touches[1] {
		t.Errorf("groups asked with touch=%v, want true for both", touches)
	}
	touches = nil
	V2X.Leaf(outer, V2X.TCP)
	if len(touches) != 2 || touches[0] || touches[1] {
		t.Errorf("Leaf must not count a use: %v", touches)
	}
}

// A flow that leaves DIRECT without matching rules (an app set to 直连, FlagDirect) is never taken over for its DNS, whatever
// the rules would have done with it; the same destination without the flag is.
func TestDNSStreamRouteLeavesADirectFlowAlone(t *testing.T) {
	ssPort, _ := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "MATCH,SS")
	md := func(direct bool) *flowMetadata {
		m := flowTo("tcp", netip.MustParseAddr("192.0.2.53"), dnsPort)
		m.InName, m.InUser = "approute", "com.example.udp"
		if direct {
			m.Direct = true
		}
		return m
	}
	if rt := dnsStreamRoute(md(false), 0); rt == nil {
		t.Fatal("a flow the rules send to a node is not answered by the core")
	}
	if rt := dnsStreamRoute(md(true), 0); rt != nil {
		t.Errorf("a direct flow was taken over: %+v", rt)
	}
	// Strict never combines with the direct flag, but a strict flow whose rules end at DIRECT is answered (SERVFAIL per query).
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "MATCH,DIRECT")
	strict := md(false)
	strict.Strict = true
	if rt := dnsStreamRoute(strict, FlagStrict); rt == nil {
		t.Error("a strict flow at DIRECT must be answered by the core, never dialled")
	}
}

// Per-query DNS routing for a 跟随默认 app whose resolver address routes DIRECT: proxy-routed domains are hijacked and
// answered via DoH through their matched proxy exit (never sent to the local resolver), while direct domains stay with
// the local resolver (both on a shared hijacked UDP socket and on a fresh UDP flow, plus TCP with FlagDNSByQuery).
func TestDNSByQueryRoutesProxyDomainsViaDoH(t *testing.T) {
	localDNS := newTestDNS(t, "192.0.2.10")
	doh := newTestDoH(t, "192.0.2.20")
	useDNSPort(t, localDNS.port)
	useDoH(t, doh)
	sp, _ := socksServer(t, doh.port)
	events := collectEvents(t)
	rules := "DOMAIN-SUFFIX,googleapis.com,Hop\n" +
		"DOMAIN-SUFFIX,cn.example.test,DIRECT\n" +
		"IP-CIDR,127.0.0.0/8,DIRECT\n" +
		"MATCH,Hop"
	startCoreWithLinks(t, socksLink(sp, "Hop"), rules)
	dst := lo(localDNS.port)

	// 1. UDP: a proxy-routed domain to a DIRECT resolver is hijacked and resolved via DoH through Hop.
	app := openUDPFlow(t, udpApp1, 53200, 0)
	m, _ := app.ask(dst, mkQuery(0x2101, "daily-cloudcode-pa.googleapis.com", D.TypeA, 0))
	if got := answerIP(t, m); got != "192.0.2.20" {
		t.Fatalf("proxy domain UDP DNS got %q, want 192.0.2.20 (DoH via Hop)", got)
	}
	if localDNS.count("daily-cloudcode-pa.googleapis.com") != 0 {
		t.Errorf("local resolver saw proxy domain %d times, want 0", localDNS.count("daily-cloudcode-pa.googleapis.com"))
	}
	if doh.hits.Load() == 0 {
		t.Error("DoH through Hop was not used")
	}
	// A later domestic query on the same hijacked UDP socket forwards to the local resolver instead of DoH.
	m2, _ := app.ask(dst, mkQuery(0x2102, "a.cn.example.test", D.TypeA, 0))
	if got := answerIP(t, m2); got != "192.0.2.10" {
		t.Fatalf("direct domain on shared UDP socket got %q, want 192.0.2.10", got)
	}
	if localDNS.count("a.cn.example.test") != 1 {
		t.Errorf("local resolver saw domestic domain %d times, want 1", localDNS.count("a.cn.example.test"))
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 53200)
	var sawDoH bool
	for _, ev := range evs {
		if ev.DNS == DNSPathDoH && ev.RulePayload == "googleapis.com" && chainLast(ev) == "Hop" {
			sawDoH = true
		}
	}
	if !sawDoH {
		t.Errorf("expected a DoH event for googleapis.com via Hop, got %+v", evs)
	}

	// 2. UDP: a domestic domain on a fresh flow is NOT hijacked and goes straight through DIRECT.
	directApp := openUDPFlow(t, udpApp1, 53201, 0)
	m3, _ := directApp.ask(dst, mkQuery(0x2103, "b.cn.example.test", D.TypeA, 0))
	if got := answerIP(t, m3); got != "192.0.2.10" {
		t.Fatalf("direct domain fresh UDP flow got %q, want 192.0.2.10", got)
	}
	directApp.send([]byte{udpControl})
	if last := lastEvent(events.end(t, 53201)); last.DNS != "" || chainLast(last) != "DIRECT" {
		t.Errorf("direct domain flow should not hijack: %+v", last)
	}

	// 3. TCP with FlagDNSByQuery: a proxy-routed domain resolves via DoH through Hop.
	fd, err := OpenTCPWithFlags("127.0.0.1", dnsPort, udpApp1, 53202, 53202, FlagDNSByQuery)
	if err != nil {
		t.Fatal(err)
	}
	conn := swiftSide(t, fd)
	q := mkQuery(0x2104, "aicode.googleapis.com", D.TypeA, 0)
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		t.Fatalf("TCP by-query DNS read head: %v", err)
	}
	b := make([]byte, binary.BigEndian.Uint16(head[:]))
	if _, err := io.ReadFull(conn, b); err != nil {
		t.Fatalf("TCP by-query DNS read body: %v", err)
	}
	_ = conn.Close()
	var tm D.Msg
	if err := tm.Unpack(b); err != nil || answerIP(t, &tm) != "192.0.2.20" {
		t.Fatalf("TCP by-query DNS got %v (err %v), want 192.0.2.20", &tm, err)
	}
	if localDNS.count("aicode.googleapis.com") != 0 {
		t.Errorf("local resolver saw TCP proxy domain %d times, want 0", localDNS.count("aicode.googleapis.com"))
	}
}
