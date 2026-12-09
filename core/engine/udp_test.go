package engine

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// udpEcho is a local UDP server that echoes every datagram and remembers where each one came from.
type udpEchoServer struct {
	port int
	mu   sync.Mutex
	srcs []netip.AddrPort
}

// newUDPEcho listens below the ephemeral port range: the outgoing wildcard socket of a node program (Xray's freedom
// outbound) can get the same port from the system, and then the echo's reply goes to the echo itself instead (see
// vlesstest/lowport.go).
func newUDPEcho(t *testing.T, ip string) *udpEchoServer {
	t.Helper()
	pc, err := vlesstest.ListenPacketLow("udp4", ip)
	if err != nil {
		t.Fatal(err)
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

func (s *udpEchoServer) sources() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]netip.AddrPort(nil), s.srcs...)
}

// received waits until the server has seen n datagrams.
func (s *udpEchoServer) received(t *testing.T, n int) []netip.AddrPort {
	t.Helper()
	waitUntil(t, 3*time.Second, fmt.Sprintf("%d datagrams at the echo server", n), func() bool { return len(s.sources()) >= n })
	return s.sources()
}

// udpApp is the Swift side of one UDP flow.
type udpApp struct {
	t    *testing.T
	conn *net.UnixConn
}

func openUDPFlow(t *testing.T, id Identity, srcPort uint16, flags Flags) *udpApp {
	t.Helper()
	return openUDPFlowWithHint(t, id, srcPort, flags, "", netip.AddrPort{})
}

func openUDPFlowWithHint(t *testing.T, id Identity, srcPort uint16, flags Flags, hostname string, peer netip.AddrPort) *udpApp {
	t.Helper()
	fd, err := OpenUDPWithHint(id, srcPort, uint64(srcPort), flags, hostname, peer.Addr().String(), peer.Port())
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "swift-side-udp")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	app := &udpApp{t: t, conn: conn.(*net.UnixConn)}
	t.Cleanup(func() { conn.Close() })
	return app
}

func udpMessage(dst netip.AddrPort, payload []byte) []byte {
	return appendUDPAddr(nil, dst, payload)
}

// appendUDPAddr encodes the app -> core header for an IP destination (the same layout as a reply's source).
func appendUDPAddr(out []byte, dst netip.AddrPort, payload []byte) []byte {
	return appendUDPSource(out, dst, payload)
}

func udpNameMessage(host string, port uint16, payload []byte) []byte {
	out := []byte{udpAtypDomain, byte(len(host))}
	out = append(out, host...)
	out = append(out, byte(port>>8), byte(port))
	return append(out, payload...)
}

func (a *udpApp) send(msg []byte) {
	a.t.Helper()
	if _, err := a.conn.Write(msg); err != nil {
		a.t.Fatalf("send: %v", err)
	}
}

func (a *udpApp) sendTo(dst netip.AddrPort, payload []byte) {
	a.t.Helper()
	a.send(udpMessage(dst, payload))
}

// reply is one message from the core: a datagram with its source, or a close message.
type udpReply struct {
	src     netip.AddrPort
	payload []byte
	closed  bool
	reason  byte
	err     error
}

func (a *udpApp) read(within time.Duration) udpReply {
	a.t.Helper()
	_ = a.conn.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, udpMaxMessage+1)
	n, err := a.conn.Read(buf)
	if err != nil {
		return udpReply{err: err}
	}
	if n >= 1 && buf[0] == udpControl {
		r := udpReply{closed: true}
		if n > 1 {
			r.reason = buf[1]
		}
		return r
	}
	dst, payload, ok := parseUDPMessage(buf[:n])
	if !ok {
		a.t.Fatalf("malformed reply % x", buf[:n])
	}
	return udpReply{src: netip.AddrPortFrom(dst.scoped(), dst.port), payload: append([]byte(nil), payload...)}
}

func (a *udpApp) expectEcho(dst netip.AddrPort, payload []byte) udpReply {
	a.t.Helper()
	a.sendTo(dst, payload)
	r := a.read(3 * time.Second)
	if r.err != nil || r.closed || !bytes.Equal(r.payload, payload) {
		a.t.Fatalf("echo from %v: %+v", dst, r)
	}
	return r
}

func (a *udpApp) expectSilence(within time.Duration) {
	a.t.Helper()
	if r := a.read(within); r.err == nil {
		a.t.Fatalf("expected nothing, got %+v", r)
	}
}

func lo(port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
}

var udpApp1 = Identity{Process: "udp-app", ProcessPath: "/Applications/Udp.app/Contents/MacOS/Udp", User: "com.example.udp"}

func TestUDPEchoThroughDirect(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52001, 0)

	r := app.expectEcho(lo(echo.port), []byte("hello udp"))
	if r.src != lo(echo.port) {
		t.Errorf("reply source %v, want the echo server %v", r.src, lo(echo.port))
	}
	// Zero-length and large datagrams.
	app.expectEcho(lo(echo.port), nil)
	// Loopback UDP carries 9216 bytes at most (net.inet.udp.maxdgram); the socket pair itself takes 64 KB (see the oversize test).
	big := bytes.Repeat([]byte{7}, 8000)
	app.expectEcho(lo(echo.port), big)

	app.send([]byte{udpControl})
	evs := events.end(t, 52001)
	last := evs[len(evs)-1]
	if last.Token != 52001 || !last.Closed || chainLast(last) != "DIRECT" || last.Failure != "" {
		t.Errorf("final event %+v", last)
	}
	if !last.HasBytes || last.Upload != int64(len("hello udp")+len(big)) || last.Download != last.Upload {
		t.Errorf("bytes up %d down %d", last.Upload, last.Download)
	}
	if len(evs) < 2 || evs[0].Closed || !evs[0].HasDecision || evs[0].Token != 52001 {
		t.Errorf("events %+v, want a decision event first", evs)
	}
}

// A normal EOF follows the last datagram on the same socket. With no wait for a
// reply, even the first destination's queued write must reach the server.
func TestUDPImmediateEOFDeliversQueuedWrites(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	for i := 0; i < 20; i++ {
		port := uint16(55300 + i)
		app := openUDPFlow(t, udpApp1, port, 0)
		app.sendTo(lo(echo.port), []byte("one"))
		app.sendTo(lo(echo.port), []byte("two"))
		app.send([]byte{udpControl})
		last := lastEvent(events.end(t, port))
		if last.Upload != 6 || last.Failure != "" {
			t.Fatalf("queued writes at EOF: %+v", last)
		}
	}
	echo.received(t, 40)
}

func TestUDPAbortDuringEOFDoesNotWaitForDial(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	entered, resume := make(chan struct{}), make(chan struct{})
	beforeUDPDial = func(string) { close(entered); <-resume }
	defer func() { close(resume); beforeUDPDial = nil }()
	app := openUDPFlow(t, udpApp1, 55321, 0)
	app.sendTo(lo(echo.port), []byte("held"))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("dial did not begin")
	}
	app.send([]byte{udpControl})
	app.send([]byte{udpControl, udpCloseAborted})
	last := events.endWithin(t, 55321, time.Second)
	if last.Upload != 0 || len(echo.sources()) != 0 {
		t.Fatal("aborted flow sent data")
	}
}

func TestUDPEchoThroughShadowsocksNode(t *testing.T) {
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52010, 0)

	r := app.expectEcho(lo(echo.port), []byte("through ss"))
	if r.src != lo(echo.port) {
		t.Errorf("reply source %v, want the destination %v (not the node)", r.src, lo(echo.port))
	}
	if packets.Load() != 1 {
		t.Errorf("node saw %d datagrams, want 1", packets.Load())
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52010)
	if last := evs[len(evs)-1]; chainLast(last) != "SS" || last.Rule != "InUser" || last.Token != 52010 || last.Failure != "" {
		t.Errorf("final event %+v", last)
	}
}

func TestUDPEchoThroughHysteria2Node(t *testing.T) {
	sessions := new(atomic.Int32)
	hyPort, _ := hysteria2ServerWith(t, udpRelayHandler{sessions: sessions})
	link := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", hyPort)
	startCoreWithLinks(t, link, "IN-USER,com.example.udp,Hy2\nMATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52011, 0)
	var r udpReply
	for i := 0; i < 5; i++ { // the first datagram may beat the QUIC handshake
		app.sendTo(lo(echo.port), []byte("through hy2"))
		if r = app.read(2 * time.Second); r.err == nil {
			break
		}
	}
	if r.err != nil || string(r.payload) != "through hy2" || r.src != lo(echo.port) {
		t.Fatalf("hysteria2 echo: %+v", r)
	}
	if sessions.Load() != 1 {
		t.Errorf("%d UDP sessions at the node, want 1", sessions.Load())
	}
}

func TestStrictUDPToDirectIsRefused(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52020, FlagStrict)
	app.sendTo(lo(echo.port), []byte("strict"))
	r := app.read(3 * time.Second)
	if !r.closed || r.reason != udpCloseUnreachable {
		t.Fatalf("reply %+v, want a close with reason unreachable", r)
	}
	if n := len(echo.sources()); n != 0 {
		t.Fatalf("a strict datagram reached the destination (%d)", n)
	}
	evs := events.end(t, 52020)
	if last := evs[len(evs)-1]; last.Failure != "strict-direct" || chainLast(last) != "DIRECT" {
		t.Errorf("final event %+v", last)
	}
}

func TestUDPNodeWithoutUDPIsNeverFallenThroughToDirect(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	tcpOnly, _ := socksServer(t, 0) // a SOCKS5 node without UDP ASSOCIATE
	startCoreWithLinks(t, socksLink(tcpOnly, "NoUDP"), "IN-USER,com.example.udp,NoUDP\nMATCH,DIRECT")
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 52030, 0)
	app.sendTo(lo(echo.port), []byte("x"))
	app.expectSilence(500 * time.Millisecond)
	if n := len(echo.sources()); n != 0 {
		t.Fatalf("the datagram went direct (%d at the destination)", n)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52030)
	last := evs[len(evs)-1]
	if last.Failure != FailureUDPUnsupported || last.Rule != "InUser" || chainLast(last) != "NoUDP" {
		t.Errorf("final event %+v", last)
	}
	if UDPStats().Rejected == 0 {
		t.Error("the drop was not counted")
	}
}

// One flow, three destinations: DIRECT, a Shadowsocks node, REJECT.
func TestUDPFlowToDestinationsWithDifferentPolicies(t *testing.T) {
	ssPort, ssPackets := ssUDPServer(t, "secretpw")
	direct1, direct2 := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	viaNode, rejected := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	rules := fmt.Sprintf("DST-PORT,%d,SS\nDST-PORT,%d,REJECT\nMATCH,DIRECT", viaNode.port, rejected.port)
	startCoreWithLinks(t, ssLink(ssPort, "SS"), rules)
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 52040, 0)

	app.expectEcho(lo(direct1.port), []byte("a"))
	app.expectEcho(lo(viaNode.port), []byte("b"))
	app.expectEcho(lo(direct2.port), []byte("c"))
	app.sendTo(lo(rejected.port), []byte("d"))
	app.expectSilence(400 * time.Millisecond)
	// The flow still has live associations, so the failed destination does not replace what the row shows.

	if ssPackets.Load() != 1 || len(viaNode.sources()) != 1 {
		t.Errorf("node saw %d, its destination %d; want 1 and 1", ssPackets.Load(), len(viaNode.sources()))
	}
	if n := len(rejected.sources()); n != 0 {
		t.Errorf("REJECT sent %d datagrams", n)
	}
	// The two DIRECT destinations share one association: the same source port at the exit.
	if a, b := direct1.sources()[0], direct2.sources()[0]; a != b {
		t.Errorf("DIRECT destinations used different exit sockets: %v and %v", a, b)
	}
	// The SS destination saw the node's upstream socket, a different one.
	if direct1.sources()[0] == viaNode.sources()[0] {
		t.Error("different policies shared one exit socket")
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52040)
	chains := map[string]bool{}
	for _, ev := range evs {
		if ev.Token != 52040 {
			t.Errorf("event with token %d", ev.Token)
		}
		if ev.HasDecision && !ev.Closed {
			chains[chainLast(ev)+"/"+ev.Failure] = true
		}
	}
	for _, want := range []string{"DIRECT/", "SS/"} {
		if !chains[want] {
			t.Errorf("no decision event %q in %v", want, chains)
		}
	}
	if UDPStats().Rejected == 0 {
		t.Error("the REJECT drop was not counted")
	}
}

func TestUDPFakeIPDirectGoesThroughTheCore(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	startEnhancedCore(t, "", policyBlock("IN-USER,com.example.udp,REJECT")+"MATCH,REJECT")
	events := collectEvents(t)
	fake := fakeIPOf(t, "127.0.0.1") // the pool maps the name "127.0.0.1": the restored host dials the local echo server
	app := openUDPFlow(t, udpApp1, 52050, FlagDirect)

	r := app.expectEcho(netip.AddrPortFrom(fake, uint16(echo.port)), []byte("fake"))
	if r.src.Addr() != fake || r.src.Port() != uint16(echo.port) {
		t.Errorf("reply source %v, want the fake IP %v it was sent to", r.src, fake)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52050)
	last := evs[len(evs)-1]
	if last.Failure != "" || chainLast(last) != "DIRECT" || last.Host != "127.0.0.1" || last.DstIP != fake.String() {
		t.Errorf("final event %+v", last)
	}

	// Without the flag the flow follows the rules (REJECT): the flag is what skips them.
	app2 := openUDPFlow(t, udpApp1, 52051, 0)
	app2.sendTo(netip.AddrPortFrom(fake, uint16(echo.port)), []byte("ruled"))
	app2.expectSilence(300 * time.Millisecond)
	if n := len(echo.sources()); n != 1 {
		t.Errorf("echo saw %d datagrams, want 1", n)
	}
}

func TestUDPFakeIPWithoutMappingFailsBeforeDialling(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	startEnhancedCore(t, "", "MATCH,DIRECT")
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 52052, 0)
	app.sendTo(netip.AddrPortFrom(netip.MustParseAddr("198.18.200.200"), uint16(echo.port)), []byte("x"))
	app.expectSilence(300 * time.Millisecond)
	app.send([]byte{udpControl})
	evs := events.end(t, 52052)
	if last := evs[len(evs)-1]; last.Failure != "dns" || last.Reason != "fake-ip-missing" {
		t.Errorf("final event %+v", last)
	}
	if len(echo.sources()) != 0 {
		t.Error("an unmapped fake IP was dialled")
	}
}

func TestUDPAssociationIsRebuiltAfterTheNATTimeout(t *testing.T) {
	old := udpAssocTimeout
	udpAssocTimeout = 300 * time.Millisecond
	t.Cleanup(func() { udpAssocTimeout = old })
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52060, 0)

	app.expectEcho(lo(echo.port), []byte("one"))
	time.Sleep(700 * time.Millisecond) // the association times out; the flow stays open
	app.expectEcho(lo(echo.port), []byte("two"))
	srcs := echo.sources()
	if len(srcs) != 2 || srcs[0] == srcs[1] {
		t.Errorf("sources %v, want two different exit sockets (a rebuilt association)", srcs)
	}
	decisions := 0
	for _, ev := range events.forPort(52060) {
		if ev.HasDecision && !ev.Closed {
			decisions++
		}
	}
	if decisions != 2 {
		t.Errorf("%d decision events, want 2 (one per association)", decisions)
	}
	// Traffic in either direction keeps an association alive.
	for i := 0; i < 4; i++ {
		time.Sleep(150 * time.Millisecond)
		app.expectEcho(lo(echo.port), []byte("keep"))
	}
	if srcs := echo.sources(); srcs[len(srcs)-1] != srcs[2] {
		t.Errorf("an active association was rebuilt: %v", srcs)
	}
}

func TestUDPFlowEndsAfterTheIdleTime(t *testing.T) {
	old := udpFlowIdle
	udpFlowIdle = 400 * time.Millisecond
	t.Cleanup(func() { udpFlowIdle = old })
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52070, 0)
	app.expectEcho(lo(echo.port), []byte("x"))
	// Replies count as traffic: keep the flow alive past the idle time with sends.
	for i := 0; i < 3; i++ {
		time.Sleep(200 * time.Millisecond)
		app.expectEcho(lo(echo.port), []byte("y"))
	}
	r := app.read(2 * time.Second)
	if !r.closed || r.reason != udpCloseNormal {
		t.Fatalf("%+v, want the idle close message", r)
	}
	if last := events.end(t, 52070); !last[len(last)-1].Closed {
		t.Error("no final event")
	}
	if _, ok := livePorts.Load(uint16(52070)); ok {
		t.Error("the flow's port is still held")
	}
}

func TestUDPHostnameHintRoutesOnlyTheInitialPeer(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	other := newUDPEcho(t, "127.0.0.1")
	peer := lo(echo.port)
	old := udpQUICPort
	udpQUICPort = peer.Port() // stand in for UDP/443 without binding a privileged port
	t.Cleanup(func() { udpQUICPort = old })
	ssPort, _ := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), fmt.Sprintf("DOMAIN-SUFFIX,apple.test,DIRECT\nDST-PORT,%d,REJECT\nMATCH,SS", other.port))
	events := collectEvents(t)
	app := openUDPFlowWithHint(t, udpApp1, 52079, 0, "Bookkeeper.Apple.Test.", peer)

	if r := app.expectEcho(peer, []byte("named peer")); r.src != peer {
		t.Fatalf("reply arrived from %v, want original peer %v", r.src, peer)
	}
	app.sendTo(lo(other.port), []byte("same address, different port"))
	app.expectSilence(200 * time.Millisecond)
	app.sendTo(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), peer.Port()), []byte("same port, different address"))
	if r := app.read(3 * time.Second); !r.closed || r.reason != udpCloseRefused {
		t.Fatalf("other IP on QUIC port: %+v, want a proxy QUIC block", r)
	}
	evs := events.end(t, 52079)
	if _, ok := udpEventWith(evs, "DomainSuffix", []string{"DIRECT"}, false); !ok {
		t.Errorf("missing domain rule for initial peer: %+v", evs)
	}
	if len(other.sources()) != 0 || evs[len(evs)-1].Failure != FailureQUICBlocked {
		t.Errorf("hostname leaked to another destination: %+v", evs)
	}
}

func TestUDPQUICToAProxyIsClosedButDirectPasses(t *testing.T) {
	ssPort, ssPackets := ssUDPServer(t, "secretpw")
	viaNode, direct := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	old := udpQUICPort
	udpQUICPort = uint16(viaNode.port) // a port the test may bind stands in for 443
	t.Cleanup(func() { udpQUICPort = old })
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	events := collectEvents(t)

	app := openUDPFlow(t, udpApp1, 52080, 0)
	app.sendTo(lo(viaNode.port), []byte("quic"))
	r := app.read(3 * time.Second)
	if !r.closed || r.reason != udpCloseRefused {
		t.Fatalf("%+v, want a refused close", r)
	}
	evs := events.end(t, 52080)
	if last := evs[len(evs)-1]; last.Failure != FailureQUICBlocked || chainLast(last) != "SS" {
		t.Errorf("final event %+v", last)
	}
	if ssPackets.Load() != 0 || len(viaNode.sources()) != 0 {
		t.Error("a blocked QUIC datagram left the core")
	}

	// The same port for a destination that goes DIRECT passes through the core like other UDP.
	startCore(t, "MATCH,DIRECT")
	udpQUICPort = uint16(direct.port)
	app = openUDPFlow(t, udpApp1, 52081, 0)
	app.expectEcho(lo(direct.port), []byte("quic direct"))
}

func TestUDPStopClosesOpenFlows(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52090, 0)
	app.expectEcho(lo(echo.port), []byte("x"))
	Stop()
	if r := app.read(2 * time.Second); !r.closed {
		t.Fatalf("%+v, want a close message", r)
	}
	events.end(t, 52090)
}

func TestUDPSurvivesANetworkChange(t *testing.T) {
	shortQuietWindow(t, 50*time.Millisecond)
	startCore(t, "MATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52091, 0)
	app.expectEcho(lo(echo.port), []byte("before"))
	NetworkChanged(false) // closes every open core connection; the NE flow stays
	app.expectEcho(lo(echo.port), []byte("after"))
	if srcs := echo.sources(); len(srcs) != 2 || srcs[0] == srcs[1] {
		t.Errorf("sources %v, want a rebuilt association after the change", srcs)
	}
}

func TestUDPMalformedAndOversizeAreDropped(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52092, 0)
	before := UDPStats()
	app.send([]byte{9, 1, 2, 3})                                       // unknown address type
	app.send([]byte{udpAtypIPv4, 127, 0, 0})                           // truncated header
	app.send(udpMessage(lo(echo.port), make([]byte, udpMaxPayload+1))) // payload too large
	app.send(bytes.Repeat([]byte{1}, udpMaxMessage+1000))              // truncated by the receive buffer
	app.expectEcho(lo(echo.port), []byte("still works"))               // the flow survived all three
	after := UDPStats()
	if after.Malformed-before.Malformed != 2 || after.Oversize-before.Oversize != 2 {
		t.Errorf("counters %+v -> %+v, want 2 malformed and 2 oversize", before, after)
	}
}

func TestUDPDestinationByNameIsResolvedAtTheExit(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52093, 0)
	app.send(udpNameMessage("localhost", uint16(echo.port), []byte("by name")))
	r := app.read(3 * time.Second)
	if r.err != nil || string(r.payload) != "by name" {
		t.Fatalf("%+v", r)
	}
}

func TestUDPPreviewAgreesWithTheRealDecision(t *testing.T) {
	ssPort, _ := ssUDPServer(t, "secretpw")
	tcpOnly, _ := socksServer(t, 0)
	echo := newUDPEcho(t, "127.0.0.1")
	other := newUDPEcho(t, "127.0.0.1")
	links := ssLink(ssPort, "SS") + "\n" + socksLink(tcpOnly, "NoUDP")
	rules := fmt.Sprintf("DST-PORT,%d,SS\nDST-PORT,%d,NoUDP\nDST-PORT,1,REJECT\nMATCH,DIRECT", echo.port, other.port)
	startCoreWithLinks(t, links, rules)
	events := collectEvents(t)
	id := udpApp1

	type want struct {
		port    int
		outcome string
		last    string
	}
	for i, w := range []want{{echo.port, "proxy", "SS"}, {other.port, "udp-unsupported", "NoUDP"}, {1, "reject", "REJECT"}} {
		p, err := PreviewRoute("127.0.0.1", uint16(w.port), "udp", id, 0)
		if err != nil || p.Outcome != w.outcome || len(p.CandidateChain) == 0 || p.CandidateChain[len(p.CandidateChain)-1] != w.last {
			t.Fatalf("preview %+v err %v, want %s via %s", p, err, w.outcome, w.last)
		}
		// The real path ends where the preview said.
		port := uint16(52100 + i)
		app := openUDPFlow(t, id, port, 0)
		app.sendTo(lo(w.port), []byte("x"))
		if w.outcome == "proxy" {
			if r := app.read(3 * time.Second); r.err != nil || string(r.payload) != "x" {
				t.Fatalf("proxy echo %+v", r)
			}
		} else {
			app.expectSilence(300 * time.Millisecond)
		}
		app.send([]byte{udpControl})
		evs := events.end(t, port)
		var dec Event
		for _, ev := range evs {
			if ev.HasDecision {
				dec = ev
			}
		}
		if chainLast(dec) != w.last || dec.Rule != p.Rule {
			t.Errorf("real decision %+v disagrees with the preview %+v", dec, p)
		}
	}
	// A preview opens nothing: no tracker or flow event. Background diagnostics
	// also use token/port zero and are independent of this preview.
	for _, ev := range events.forPort(0) {
		if ev.Diagnostic == nil {
			t.Errorf("unexpected event for the previews: %+v", ev)
		}
	}
	if _, err := PreviewRoute("127.0.0.1", 80, "icmp", id, 0); err == nil {
		t.Error("an unknown network was accepted")
	}
	// A DIRECT-destined name previews as direct, and a fake IP is restored first.
	p, err := PreviewRoute("example.invalid", 9, "tcp", id, 0)
	if err != nil || p.Outcome != "direct" || p.Rule != "Match" {
		t.Errorf("tcp preview %+v err %v", p, err)
	}
}

func TestUDPStrictFlowThroughANodeWorks(t *testing.T) {
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52094, FlagStrict)
	app.expectEcho(lo(echo.port), []byte("strict via node"))
	if packets.Load() != 1 {
		t.Errorf("node saw %d datagrams, want 1", packets.Load())
	}
}

// An app side that disappears without a close message is noticed when the core next writes to it (a reply); a flow that
// stays silent is ended by the idle time (TestUDPFlowEndsAfterTheIdleTime). The pump always sends the close message first.
func TestUDPFlowEndsWhenTheAppSideIsClosed(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52095, 0)
	app.expectEcho(lo(echo.port), []byte("x"))
	app.sendTo(lo(echo.port), []byte("y"))
	_ = app.conn.Close()
	events.end(t, 52095)
}

// An association is shared only by destinations that go to the same real exit: a group switched from DIRECT to a node
// gives a new destination the node, while the old destination keeps its DIRECT socket.
func TestUDPGroupSwitchedMidFlowDoesNotReuseTheOldExit(t *testing.T) {
	ssPort, ssPackets := ssUDPServer(t, "secretpw")
	a, b := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	port, secret := startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,"+SelectGroup+"\nMATCH,DIRECT")
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	app := openUDPFlow(t, udpApp1, 52120, 0)

	app.expectEcho(lo(a.port), []byte("a1"))
	// Change routing without the manual-choice eviction hook: this test owns
	// association caching; R1 separately tests eviction on a controller switch.
	cur.Load().exits[SelectGroup].(V2X.Chooser).ForceSet("SS")
	app.expectEcho(lo(b.port), []byte("b1"))
	if ssPackets.Load() != 1 || len(b.sources()) != 1 {
		t.Fatalf("the new destination did not go through the node: node saw %d", ssPackets.Load())
	}
	// The old destination keeps its socket (it was matched while the group said DIRECT).
	app.expectEcho(lo(a.port), []byte("a2"))
	if srcs := a.sources(); len(srcs) != 2 || srcs[0] != srcs[1] {
		t.Errorf("the old destination's exit socket changed: %v", srcs)
	}
	if ssPackets.Load() != 1 {
		t.Errorf("the old destination moved to the node (%d datagrams)", ssPackets.Load())
	}
}

// Two fake IPs that resolve to one real endpoint each get their own association, so each reply carries its own source.
func TestUDPTwoFakeIPsForOneEndpointKeepTheirOwnSources(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	startEnhancedCore(t, "", "MATCH,DIRECT")
	f1, f2 := fakeIPOf(t, "127.0.0.1"), fakeIPOf(t, "localhost")
	if f1 == f2 {
		t.Fatal("the pool gave one fake IP to two names")
	}
	app := openUDPFlow(t, udpApp1, 52121, 0)
	d1, d2 := netip.AddrPortFrom(f1, uint16(echo.port)), netip.AddrPortFrom(f2, uint16(echo.port))
	if r := app.expectEcho(d1, []byte("one")); r.src != d1 {
		t.Errorf("first reply from %v, want %v", r.src, d1)
	}
	if r := app.expectEcho(d2, []byte("two")); r.src != d2 {
		t.Errorf("second reply from %v, want %v", r.src, d2)
	}
	if r := app.expectEcho(d1, []byte("one again")); r.src != d1 {
		t.Errorf("first again from %v, want %v", r.src, d1)
	}
	if srcs := echo.sources(); len(srcs) != 3 || srcs[0] == srcs[1] || srcs[0] != srcs[2] {
		t.Errorf("exit sockets %v, want one per fake IP", srcs)
	}
}

// A destination waiting for an association whose dial was predicted to end at its exit must not take it when a group
// switched during the dial and the association really went elsewhere.
func TestUDPWaiterRechecksTheExitAfterTheDial(t *testing.T) {
	ssPort, ssPackets := ssUDPServer(t, "secretpw")
	a, b := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	rules := fmt.Sprintf("DST-PORT,%d,%s\nDST-PORT,%d,SS\nMATCH,DIRECT", a.port, SelectGroup, b.port)
	port, secret := startCoreWithLinks(t, ssLink(ssPort, "SS"), rules)
	selectNode(t, port, secret, SelectGroup, "SS")

	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	beforeUDPDial = func(exit string) {
		once.Do(func() { close(started); <-release }) // only the first dial (A's, predicted at SS) blocks
	}
	t.Cleanup(func() { beforeUDPDial = nil })

	app := openUDPFlow(t, udpApp1, 52122, 0)
	app.sendTo(lo(a.port), []byte("a"))
	<-started
	app.sendTo(lo(b.port), []byte("b")) // its rule names SS directly: it waits for A's association
	time.Sleep(300 * time.Millisecond)
	selectNode(t, port, secret, SelectGroup, "DIRECT") // A's dial now ends at DIRECT
	close(release)

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		r := app.read(3 * time.Second)
		if r.err != nil {
			t.Fatalf("reply %d: %v", i, r.err)
		}
		seen[string(r.payload)] = true
	}
	if !seen["a"] || !seen["b"] {
		t.Fatalf("replies %v", seen)
	}
	if ssPackets.Load() != 1 || len(b.sources()) != 1 {
		t.Errorf("B did not go through SS: the node saw %d datagrams", ssPackets.Load())
	}
	if len(a.sources()) != 1 {
		t.Errorf("A reached its destination %d times", len(a.sources()))
	}
}
