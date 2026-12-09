package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// UDP of a VLESS node served by V2 (XUDP) through the engine's UDP pump (V2-R3c part 2): the engine decides the route of
// every destination and keeps one association per exit, so a flow's destinations share one connection to the node.

var vlessUDPApp = Identity{Process: "udp-app", ProcessPath: "/Applications/Udp.app/Contents/MacOS/Udp", User: "com.example.udp"}

// vlessUDPCore starts the core with one VLESS node of a kind and the app's UDP going to it.
func vlessUDPCore(t *testing.T, kind string) *vlesstest.Env {
	t.Helper()
	e := vlesstest.Start(t)
	startCoreWithLinks(t, vlessLink(e, kind, "Node"), "IN-USER,com.example.udp,Node\nMATCH,DIRECT")
	return e
}

func TestUDPEchoThroughVlessNode(t *testing.T) {
	for _, kind := range []string{"reality", "tcp"} {
		t.Run(kind, func(t *testing.T) {
			vlessUDPCore(t, kind)
			events := collectEvents(t)
			a, b := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
			app := openUDPFlow(t, vlessUDPApp, 52301, 0)
			// Two destinations interleaved on one flow: each reply names its own destination.
			for i := 0; i < 6; i++ {
				d := []*udpEchoServer{a, b}[i%2]
				r := app.expectEcho(lo(d.port), []byte(fmt.Sprintf("through vless %d", i)))
				if r.src != lo(d.port) {
					t.Fatalf("reply %d from %v, want %v", i, r.src, lo(d.port))
				}
			}
			// One association: both destinations saw the same socket of the server (STUN-style peers rely on it).
			sa, sb := a.received(t, 3), b.received(t, 3)
			if sa[0] != sa[1] || sa[0] != sb[0] {
				t.Errorf("sources at the destinations differ: %v %v", sa, sb)
			}
			app.send([]byte{udpControl})
			evs := events.end(t, 52301)
			if last := evs[len(evs)-1]; chainLast(last) != "Node" || last.Rule != "InUser" || last.Failure != "" {
				t.Errorf("final event %+v", last)
			}
		})
	}
}

// Two flows of the same app are two associations: different sockets at the server, and replies stay with their flow.
func TestUDPFlowsOfAVlessNodeAreIsolated(t *testing.T) {
	vlessUDPCore(t, "reality")
	echo := newUDPEcho(t, "127.0.0.1")
	f1 := openUDPFlow(t, vlessUDPApp, 52302, 0)
	f2 := openUDPFlow(t, vlessUDPApp, 52303, 0)
	f1.expectEcho(lo(echo.port), []byte("one"))
	f2.expectEcho(lo(echo.port), []byte("two"))
	srcs := echo.received(t, 2)
	if srcs[0] == srcs[1] {
		t.Errorf("two flows share the server-side socket %v", srcs[0])
	}
	f1.expectSilence(200 * time.Millisecond)
	f2.expectSilence(200 * time.Millisecond)
}

// UDP/443 whose policy is a proxy is closed for every new destination, also on a flow that has an association through the
// node already (the engine decides, whatever carries the datagrams).
func TestUDPQUICThroughAVlessNodeIsClosedPerDestination(t *testing.T) {
	vlessUDPCore(t, "reality")
	events := collectEvents(t)
	ok, quic := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	old := udpQUICPort
	udpQUICPort = uint16(quic.port)
	t.Cleanup(func() { udpQUICPort = old })

	app := openUDPFlow(t, vlessUDPApp, 52304, 0)
	app.expectEcho(lo(ok.port), []byte("first, not QUIC"))
	app.sendTo(lo(quic.port), []byte("quic"))
	var r udpReply
	for i := 0; i < 5; i++ {
		if r = app.read(3 * time.Second); r.closed || r.err != nil {
			break
		}
	}
	if !r.closed || r.reason != udpCloseRefused {
		t.Fatalf("%+v, want a refused close", r)
	}
	if n := len(quic.sources()); n != 0 {
		t.Errorf("the QUIC datagram reached its destination (%d)", n)
	}
	evs := events.end(t, 52304)
	if last := evs[len(evs)-1]; last.Failure != FailureQUICBlocked {
		t.Errorf("final event %+v", last)
	}
}

// A strict flow through the node works like any other, and a node that goes away does not turn it into DIRECT.
func TestUDPStrictFlowThroughAVlessNode(t *testing.T) {
	vlessUDPCore(t, "reality")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, vlessUDPApp, 52305, FlagStrict)
	app.expectEcho(lo(echo.port), []byte("strict via vless"))
	if n := len(echo.sources()); n != 1 {
		t.Fatalf("%d datagrams at the destination", n)
	}
}

// A server that is down: the association cannot be opened and the datagrams are dropped, never sent DIRECT (strict or
// not), and the failure is reported.
func TestUDPVlessNodeDownDropsAndNeverGoesDirect(t *testing.T) {
	e := vlesstest.Start(t)
	link := vlessLink(e, "tcp", "Node")
	// The same node on a port nobody listens on.
	dead := fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none&security=none&type=tcp#Node", vlesstest.UUID, rl1FreePort(t))
	_ = link
	for _, flags := range []Flags{0, FlagStrict} {
		startCoreWithLinks(t, dead, "IN-USER,com.example.udp,Node\nMATCH,DIRECT")
		events := collectEvents(t)
		echo := newUDPEcho(t, "127.0.0.1")
		port := uint16(52310 + int(flags))
		app := openUDPFlow(t, vlessUDPApp, port, flags)
		app.sendTo(lo(echo.port), []byte("x"))
		app.expectSilence(4 * time.Second)
		if n := len(echo.sources()); n != 0 {
			t.Fatalf("flags %d: the datagram went around the node (%d at the destination)", flags, n)
		}
		app.send([]byte{udpControl})
		evs := events.end(t, port)
		if last := evs[len(evs)-1]; last.Failure == "" || chainLast(last) != "Node" {
			t.Errorf("flags %d: final event %+v", flags, last)
		}
		Stop()
	}
}

// UDP through a VLESS landing whose entry is a Hysteria 2 node, and through a VLESS node as the entry: the association's
// connection to the landing rides the entry's stream.
func TestUDPVlessLandingThroughChains(t *testing.T) {
	e := vlesstest.Start(t)
	srv := hy2test.Start(t, hy2test.Options{})
	hy := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", srv.Addr.Port)
	for name, tc := range map[string]struct{ entry, links string }{
		"hysteria 2 entry": {"Hy2", vlessLink(e, "tcp", "Landing") + "\n" + hy},
		"vless entry":      {"VlessEntry", vlessLink(e, "tcp", "Landing") + "\n" + vlessLink(e, "reality", "VlessEntry")},
	} {
		t.Run(name, func(t *testing.T) {
			startProfile(t, Options{ShareLinks: tc.links, Rules: "IN-USER," + chainApp + ",Landing\nMATCH,DIRECT",
				Profile: profileJSON(t, Profile{Chains: []ProfileChain{{Node: "Landing", Via: tc.entry}}})})
			events := collectEvents(t)
			settle()
			echo := newUDPEcho(t, "127.0.0.1")
			app := openUDPFlow(t, Identity{Process: "p", User: chainApp}, 52320, 0)
			app.expectEcho(lo(echo.port), []byte("through the chain"))
			app.send([]byte{udpControl})
			ev := events.end(t, 52320)
			last := ev[len(ev)-1]
			// The event of a UDP association does not name the entry (the entry hook is the TCP path's); the traffic
			// itself is checked at the entry's server.
			if chainLast(last) != "Landing" || last.Failure != "" {
				t.Errorf("chain %v failure %q, want Landing", last.Chain, last.Failure)
			}
			switch tc.entry {
			case "Hy2":
				if srv.Handshakes.Load() < 1 {
					t.Error("the entry never reached the Hysteria 2 server")
				}
			default:
				// The Xray server's entry inbound dialled the landing inbound on behalf of the association.
				if !strings.Contains(e.Log.String(), "accepted tcp:"+e.TCPPlain) {
					t.Errorf("the VLESS entry never connected to the landing inbound:\n%s", e.Log.String())
				}
			}
		})
	}
}

// The owner's server software: a VLESS node (Reality, Vision) on a sing-box 1.13.18 server, TCP and UDP through the engine.
func TestVlessNodeAgainstSingBoxThroughTheEngine(t *testing.T) {
	sb := vlesstest.StartSingBox(t)
	link := fmt.Sprintf("vless://%s@%s?encryption=none&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&flow=xtls-rprx-vision&type=tcp#Node",
		sb.UUID, sb.Reality, sb.ServerName, sb.PublicKey, sb.ShortID)
	startCoreWithLinks(t, link, "IN-USER,"+chainApp+",Node\nMATCH,DIRECT")
	events := collectEvents(t)
	conn := dialFlags(t, "127.0.0.1", sb.Echo, Identity{Process: "p", User: chainApp}, 52330, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 52330, 5*time.Second); chainLast(ev) != "Node" || ev.Failure != "" {
		t.Errorf("TCP final event %+v", ev)
	}
	a, b := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, Identity{Process: "p", User: chainApp}, 52331, 0)
	for i, d := range []*udpEchoServer{a, b, a, b} {
		if r := app.expectEcho(lo(d.port), []byte(fmt.Sprintf("sing-box %d", i))); r.src != lo(d.port) {
			t.Fatalf("reply %d from %v", i, r.src)
		}
	}
	sa, sb2 := a.received(t, 2), b.received(t, 2)
	if sa[0] != sa[1] || sa[0] != sb2[0] {
		t.Errorf("one association should be one socket at the server: %v %v", sa, sb2)
	}
}

// The owner's other inbound: Hysteria 2 on the same sing-box server with Salamander and a declared bandwidth, a node as a
// share link carries it, TCP and UDP through the engine (served by V2's Hysteria 2 outbound).
func TestHysteria2NodeAgainstSingBoxThroughTheEngine(t *testing.T) {
	sb := vlesstest.StartSingBox(t)
	link := fmt.Sprintf("hysteria2://%s@%s?sni=%s&pinSHA256=%s&obfs=salamander&obfs-password=%s&up=100%%20Mbps&down=100%%20Mbps#Hy2",
		sb.Hy2Password, sb.Hy2, sb.ServerName, sb.Pin, sb.Hy2Obfs)
	startCoreWithLinks(t, link, "IN-USER,"+chainApp+",Hy2\nMATCH,DIRECT")
	events := collectEvents(t)
	conn := dialFlags(t, "127.0.0.1", sb.Echo, Identity{Process: "p", User: chainApp}, 52332, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 52332, 5*time.Second); chainLast(ev) != "Hy2" || ev.Failure != "" {
		t.Errorf("TCP final event %+v", ev)
	}
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, Identity{Process: "p", User: chainApp}, 52333, 0)
	var r udpReply
	for i := 0; i < 5; i++ { // the first datagram may beat the QUIC handshake
		app.sendTo(lo(echo.port), []byte("through sing-box hy2"))
		if r = app.read(2 * time.Second); r.err == nil {
			break
		}
	}
	if r.err != nil || string(r.payload) != "through sing-box hy2" || r.src != lo(echo.port) {
		t.Fatalf("hysteria2 echo: %+v", r)
	}
}
