package engine

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// L1 (docs/specs/L1-link-local-scope.md): a link-local IPv6 destination keeps its interface zone. Every test uses
// fe80::1%lo0, which macOS always has on lo0, and skips with a message on a host without it.

const linkLocalHost = "fe80::1%lo0"

func linkLocalListener(t *testing.T, network string) net.Listener {
	t.Helper()
	l, err := net.Listen(network, "["+linkLocalHost+"]:0")
	if err != nil {
		t.Skipf("no %s on lo0 in this environment: %v", linkLocalHost, err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// linkLocalEcho echoes TCP on fe80::1%lo0 and counts the connections.
func linkLocalEcho(t *testing.T) (port int, accepted *atomic.Int32) {
	t.Helper()
	l := linkLocalListener(t, "tcp")
	accepted = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, accepted
}

var llApp = Identity{Process: "rapportd", ProcessPath: "/usr/libexec/rapportd", User: "com.apple.rapportd"}

// 1. The scoped address is dialled; on main the zone was cut off and the dial of the bare fe80::1 failed.
func TestLinkLocalTCPDirectEchoes(t *testing.T) {
	port, accepted := linkLocalEcho(t)
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	conn := dialFlags(t, linkLocalHost, port, llApp, 53001, 0)
	expectEcho(t, conn)
	// 2 (first half). The live connection's metadata holds the plain IP: rules and the controller see no zone.
	seen := false
	rows, _ := theConns.Connections()
	for _, c := range rows {
		if c.DstPort == uint16(port) {
			seen = true
			if c.DstIP.Zone() != "" || strings.Contains(c.DstIP.String(), "%") {
				t.Errorf("the row's DstIP carries a zone: %v", c.DstIP)
			}
		}
	}
	if !seen {
		t.Error("no registered connection for the flow")
	}
	_ = conn.Close()
	ev := events.endWithin(t, 53001, 3*time.Second)
	if ev.Failure != "" || chainLast(ev) != "DIRECT" || accepted.Load() != 1 {
		t.Errorf("event %+v accepted %d", ev, accepted.Load())
	}
}

// 2. Rules see the plain IP: an IP-CIDR rule on fe80::/10 matches a zoned destination.
func TestLinkLocalRulesSeeThePlainIP(t *testing.T) {
	withoutLocalNetworkBlock(t) // the built-in block (LAN1) would answer first
	port, _ := linkLocalEcho(t)
	startCore(t, "IP-CIDR6,fe80::/10,DIRECT,no-resolve\nMATCH,REJECT")
	events := collectEvents(t)
	conn := dialFlags(t, linkLocalHost, port, llApp, 53002, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	ev := events.endWithin(t, 53002, 3*time.Second)
	if ev.Failure != "" || ev.Rule != "IPCIDR" || ev.RulePayload != "fe80::/10" {
		t.Errorf("event %+v, want the IP-CIDR rule", ev)
	}
	for _, e := range events.forPort(53002) {
		if strings.Contains(e.DstIP, "%") || strings.Contains(e.Host, "%") || strings.Contains(e.RulePayload, "%") {
			t.Errorf("an event carries the zone: %+v", e)
		}
	}
}

// 3. LAN1: a strict flow to a link-local address is exempt from the DIRECT refusal (the neighbour never leaves the LAN), also
// without the built-in block; a REJECT rule still rejects once the block is out of the way.
func TestLinkLocalStrictIsExemptAndRejectStillRejects(t *testing.T) {
	port, accepted := linkLocalEcho(t)
	withoutLocalNetworkBlock(t)
	startCore(t, policyBlock("IN-USER,com.example.d,DIRECT", "IN-USER,com.example.r,REJECT")+"MATCH,DIRECT")
	events := collectEvents(t)
	conn := dialFlags(t, linkLocalHost, port, Identity{User: "com.example.d"}, 53003, FlagStrict)
	expectEcho(t, conn)
	_ = conn.Close()
	if ev := events.endWithin(t, 53003, 3*time.Second); ev.Failure != "" {
		t.Errorf("failure %q, want none", ev.Failure)
	}
	conn = dialFlags(t, linkLocalHost, port, Identity{User: "com.example.r"}, 53004, 0)
	_, _ = tryEcho(conn, 3*time.Second)
	if ev := events.endWithin(t, 53004, 3*time.Second); ev.Failure != "rejected" {
		t.Errorf("failure %q, want rejected", ev.Failure)
	}
	if accepted.Load() != 1 {
		t.Fatalf("%d connections reached the destination, want 1 (the strict one)", accepted.Load())
	}
}

// 4. Through a proxy node the flow ends at once with refused / link-local-via-proxy; the node sees nothing and stays healthy.
func TestLinkLocalViaProxyNodeIsRefusedWithoutDialling(t *testing.T) {
	withoutLocalNetworkBlock(t) // the safety net behind the built-in block (LAN1)
	localProbes(t)
	port, accepted := linkLocalEcho(t)
	loopEcho, _ := echoServer(t)
	live, relayed := socksServer(t, 0)
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup, "IN-USER,com.example.loose,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, cport, secret, SelectGroup, "Live")
	events := collectEvents(t)
	relayedBefore := relayed.Load() // health checks may pass through the node already

	for i, c := range []struct {
		user  string
		flags Flags
	}{{"com.example.loose", 0}, {"com.example.strict", FlagStrict}} {
		srcPort := uint16(53010 + i)
		start := time.Now()
		conn := dialFlags(t, linkLocalHost, port, Identity{User: c.user}, srcPort, c.flags)
		_, _ = tryEcho(conn, 3*time.Second)
		ev := events.endWithin(t, srcPort, 3*time.Second)
		if took := time.Since(start); took > 500*time.Millisecond {
			t.Errorf("%s: ended after %v, want under 500 ms", c.user, took)
		}
		if ev.Failure != "refused" || ev.Reason != "link-local-via-proxy" || chainLast(ev) != "Live" {
			t.Errorf("%s: event failure %q reason %q chain %v", c.user, ev.Failure, ev.Reason, ev.Chain)
		}
	}
	if accepted.Load() != 0 || relayed.Load() != relayedBefore {
		t.Fatalf("something was dialled: destination %d, node relayed %d -> %d", accepted.Load(), relayedBefore, relayed.Load())
	}
	// The node is still healthy and carries an ordinary flow.
	conn := dialFlags(t, "127.0.0.1", loopEcho, Identity{User: "com.example.loose"}, 53012, 0)
	if _, err := tryEcho(conn, 3*time.Second); err != nil {
		t.Fatalf("the node stopped working after link-local refusals: %v", err)
	}
	if p, ok := cur.Load().exits["Live"]; !ok || !p.(*nodeExit).Health(autoTestURL).Alive {
		t.Error("the node was marked failed")
	}
}

// 5. A zoned DIRECT dial to a closed port is one attempt (mihomo used to retry up to ten times).
func TestLinkLocalDirectDialFailureIsNotRetried(t *testing.T) {
	l := linkLocalListener(t, "tcp")
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	logged := captureLog(t, func() {
		start := time.Now()
		conn := dialFlags(t, linkLocalHost, port, llApp, 53020, 0)
		_, _ = tryEcho(conn, 3*time.Second)
		ev := events.endWithin(t, 53020, 3*time.Second)
		if took := time.Since(start); took > time.Second {
			t.Errorf("failed after %v, want well under a second", took)
		}
		if ev.Failure != "refused" {
			t.Errorf("failure %q, want refused", ev.Failure)
		}
	})
	if n := strings.Count(logged, `[TCP] dial`); n != 1 {
		t.Errorf("%d dial attempts logged, want 1:\n%s", n, logged)
	}
}

// 7. A zoned literal that is not link-local keeps today's behaviour: the zone is dropped.
func TestZonedNonLinkLocalLiteralDropsTheZone(t *testing.T) {
	for _, c := range []struct{ ip, zone, want string }{
		{"fe80::1", "lo0", "lo0"}, {"febf::1", "lo0", "lo0"}, {"2001:db8::1", "en0", ""}, {"::1", "lo0", ""},
		{"fec0::1", "lo0", ""}, {"fe80::1", "", ""},
	} {
		if got := linkLocalZone(netip.MustParseAddr(c.ip), c.zone); got != c.want {
			t.Errorf("linkLocalZone(%s, %q) = %q, want %q", c.ip, c.zone, got, c.want)
		}
	}
	if host, zone := splitZone("[fe80::1%en0]"); host != "fe80::1" || zone != "en0" {
		t.Errorf("splitZone: %q %q", host, zone)
	}
	// And end to end: ::1%lo0 reaches a loopback server (the zone is dropped, as before).
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	startCore(t, "MATCH,DIRECT")
	expectEcho(t, dial(t, "::1%lo0", l.Addr().(*net.TCPAddr).Port, llApp))
}

// 4 (sniffer). A link-local flow on an HTTP port is never overridden by its sniffed Host: the rule on that name does not
// apply, and the flow still reaches the neighbour.
func TestLinkLocalIsNotSniffed(t *testing.T) {
	var l net.Listener
	for p := 8080; p <= 8880 && l == nil; p++ {
		if c, err := net.Listen("tcp", fmt.Sprintf("[%s]:%d", linkLocalHost, p)); err == nil {
			l = c
		}
	}
	if l == nil {
		t.Skip("no free port in 8080-8880 on " + linkLocalHost)
	}
	t.Cleanup(func() { l.Close() })
	accepted := countingEcho(l)
	startCore(t, "DOMAIN,sniffed.test,REJECT\nMATCH,DIRECT")
	conn := dial(t, linkLocalHost, l.Addr().(*net.TCPAddr).Port, llApp)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := "GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo: got %q err %v", buf, err)
	}
	if accepted.Load() != 1 {
		t.Fatalf("destination accepted %d connections, want 1", accepted.Load())
	}
}

// linkLocalUDPEcho echoes UDP on fe80::1%lo0 and remembers the sources.
func linkLocalUDPEcho(t *testing.T) *udpEchoServer {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "["+linkLocalHost+"]:0")
	if err != nil {
		t.Skipf("no %s on lo0 in this environment: %v", linkLocalHost, err)
	}
	s := &udpEchoServer{port: pc.LocalAddr().(*net.UDPAddr).Port}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 70000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.srcs = append(s.srcs, from.(*net.UDPAddr).AddrPort())
			s.mu.Unlock()
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return s
}

// 6. UDP. The app sends a zoned literal as a name; the reply's source is the address it sent to, zone included.
func TestLinkLocalUDPDirectRoundTrips(t *testing.T) {
	withoutLocalNetworkBlock(t)
	echo := linkLocalUDPEcho(t)
	startCore(t, "IP-CIDR,fe80::/10,DIRECT,no-resolve\nMATCH,REJECT")
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 53101, 0)
	app.send(udpNameMessage(linkLocalHost, uint16(echo.port), []byte("hello fe80")))
	r := app.read(3 * time.Second)
	want := netip.AddrPortFrom(netip.MustParseAddr(linkLocalHost), uint16(echo.port))
	if r.err != nil || r.closed || string(r.payload) != "hello fe80" {
		t.Fatalf("echo: %+v", r)
	}
	if r.src != want {
		t.Errorf("reply source %v, want the address the app sent to, %v", r.src, want)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 53101)
	last := evs[len(evs)-1]
	if last.Failure != "" || chainLast(last) != "DIRECT" || last.Rule != "IPCIDR" {
		t.Errorf("final event %+v", last)
	}
	for _, e := range evs {
		if strings.Contains(e.DstIP, "%") || strings.Contains(e.Host, "%") {
			t.Errorf("an event carries the zone: %+v", e)
		}
	}
}

func TestLinkLocalUDPStrictAndViaProxy(t *testing.T) {
	withoutLocalNetworkBlock(t) // the safety net behind the built-in block (LAN1)
	echo := linkLocalUDPEcho(t)
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.proxy,SS\nMATCH,DIRECT")
	events := collectEvents(t)

	// Strict + DIRECT: a link-local neighbour is exempt from the refusal (LAN1) and echoes.
	strict := openUDPFlow(t, udpApp1, 53102, FlagStrict)
	strict.send(udpNameMessage(linkLocalHost, uint16(echo.port), []byte("strict")))
	if r := strict.read(3 * time.Second); r.err != nil || r.closed || string(r.payload) != "strict" {
		t.Fatalf("strict reply %+v, want the echo", r)
	}
	strict.send([]byte{udpControl})
	if evs := events.end(t, 53102); evs[len(evs)-1].Failure != "" {
		t.Errorf("strict final event %+v", evs[len(evs)-1])
	}
	echoBefore := len(echo.sources())

	// Through a node: refused without a packet reaching the node or the neighbour, for a loose and a strict flow.
	for i, flags := range []Flags{0, FlagStrict} {
		port := uint16(53103 + i)
		app := openUDPFlow(t, Identity{User: "com.example.proxy"}, port, flags)
		app.send(udpNameMessage(linkLocalHost, uint16(echo.port), []byte("via node")))
		app.expectSilence(300 * time.Millisecond)
		app.send([]byte{udpControl})
		evs := events.end(t, port)
		last := evs[len(evs)-1]
		if last.Failure != "refused" || last.Reason != "link-local-via-proxy" || chainLast(last) != "SS" {
			t.Errorf("flags %d: final event failure %q reason %q chain %v", flags, last.Failure, last.Reason, last.Chain)
		}
	}
	if packets.Load() != 0 || len(echo.sources()) != echoBefore {
		t.Fatalf("node saw %d datagrams, neighbour saw %d more, want none", packets.Load(), len(echo.sources())-echoBefore)
	}
}

func TestLinkLocalUDPAddressKeepsItsZone(t *testing.T) {
	a, _, ok := parseUDPMessage(udpNameMessage("fe80::1%lo0", 5353, nil))
	if !ok || a.ip != netip.MustParseAddr("fe80::1") || a.zone != "lo0" || a.ip.Zone() != "" {
		t.Fatalf("zoned literal: %+v", a)
	}
	b, _, _ := parseUDPMessage(udpNameMessage("fe80::1%en0", 5353, nil))
	if a.key() == b.key() {
		t.Errorf("two interfaces share the key %q", a.key())
	}
	c, _, _ := parseUDPMessage(udpNameMessage("2001:db8::1%en0", 5353, nil))
	if c.zone != "" || c.key() != "[2001:db8::1]:5353" {
		t.Errorf("a non-link-local zoned literal must drop its zone: %+v %q", c, c.key())
	}
	// The wire form of a plain IPv6 stays 16 bytes; a zoned source is the literal as a name.
	plain := appendUDPSource(nil, netip.MustParseAddrPort("[2001:db8::1]:53"), nil)
	if plain[0] != udpAtypIPv6 || len(plain) != 1+16+2 {
		t.Errorf("plain IPv6 reply: % x", plain)
	}
	zoned := appendUDPSource(nil, netip.AddrPortFrom(netip.MustParseAddr("fe80::1%lo0"), 53), nil)
	back, _, ok := parseUDPMessage(zoned)
	if !ok || back.key() != "[fe80::1%lo0]:53" {
		t.Errorf("zoned reply does not round-trip: % x -> %+v", zoned, back)
	}
}

// A flow that already holds an association at a node must not reuse it for a link-local destination.
func TestLinkLocalUDPDoesNotReuseAProxyAssociation(t *testing.T) {
	withoutLocalNetworkBlock(t)
	neighbour := linkLocalUDPEcho(t)
	normal := newUDPEcho(t, "127.0.0.1")
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.proxy,SS\nMATCH,DIRECT")
	app := openUDPFlow(t, Identity{User: "com.example.proxy"}, 53110, 0)

	app.expectEcho(lo(normal.port), []byte("through the node"))
	if packets.Load() != 1 {
		t.Fatalf("the node saw %d datagrams, want 1", packets.Load())
	}
	before := UDPStats().Rejected
	app.send(udpNameMessage(linkLocalHost, uint16(neighbour.port), []byte("fe80 via the same node")))
	app.expectSilence(300 * time.Millisecond)
	if packets.Load() != 1 || len(neighbour.sources()) != 0 {
		t.Fatalf("the link-local datagram left: node saw %d, neighbour %d", packets.Load(), len(neighbour.sources()))
	}
	if UDPStats().Rejected != before+1 {
		t.Errorf("rejected counter %d -> %d, want one more", before, UDPStats().Rejected)
	}
	var bad *Event
	udpFlows.Range(func(k, _ any) bool {
		f := k.(*udpFlow)
		f.mu.Lock()
		if f.port == 53110 {
			bad = f.bad
		}
		f.mu.Unlock()
		return true
	})
	if bad == nil || bad.Failure != "refused" || bad.Reason != "link-local-via-proxy" {
		t.Errorf("the refusal recorded for the destination: %+v", bad)
	}
	// The ordinary destination keeps working through the same association.
	app.expectEcho(lo(normal.port), []byte("still works"))
}
