package engine

import (
	"context"
	"fmt"
	V2D "github.com/fly-go-run/AppRoute/V2/dns"

	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	V2Dispatch "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// The second resolution of a strict flow (V2-R6a). With enhanced mode an app connects to a fake IP; the core turns it back
// into the name and the exit has to resolve that name for the UDP association. mihomo's Base.ResolveUDP did it with the
// plain resolver (the name went out in clear from this machine). Now it goes through the flow's exit, by DoH; the plain
// upstream (a test server that counts) must never see it, whatever happens to the group, the node or the exit.

// countedRelay is the Hysteria 2 test node's handler with its TCP connections counted: the DoH lookups ride them.
type countedRelay struct {
	udpRelayHandler
	tcp *atomic.Int32
}

type leakNode struct {
	port int
	tcp  *atomic.Int32
}

func newLeakNode(t *testing.T) leakNode {
	t.Helper()
	n := leakNode{tcp: new(atomic.Int32)}
	n.port, _ = hysteria2ServerWith(t, countedRelay{udpRelayHandler{sessions: new(atomic.Int32)}, n.tcp})
	return n
}

func (n leakNode) link(name string) string {
	return fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#%s", n.port, name)
}

type leakEnv struct {
	plain *testDNS
	doh   *testDoH
	echo  *udpEchoServer
}

// newLeakEnv starts the servers: a plain nameserver that must stay silent, a DoH server (the exit's resolver, which answers
// every name with 127.0.0.1) and a UDP echo server at 127.0.0.1 (where every name leads).
func newLeakEnv(t *testing.T) *leakEnv {
	t.Helper()
	e := &leakEnv{plain: newTestDNS(t, "192.0.2.1"), doh: newTestDoH(t, "127.0.0.1"), echo: newUDPEcho(t, "127.0.0.1")}
	useDoH(t, e.doh)
	return e
}

// strictToName sends one datagram from a strict flow to the fake IP of a never-used name.
func (e *leakEnv) strictFlow(t *testing.T, srcPort uint16) *udpApp {
	t.Helper()
	return openUDPFlow(t, udpApp1, srcPort, FlagStrict)
}

func (e *leakEnv) send(t *testing.T, app *udpApp, name string) netip.Addr {
	t.Helper()
	fake := fakeIPOf(t, name)
	app.sendTo(netip.AddrPortFrom(fake, uint16(e.echo.port)), []byte(name))
	return fake
}

func TestStrictFakeIPUDPNameResolvesThroughTheExit(t *testing.T) {
	e := newLeakEnv(t)
	node := newLeakNode(t)
	startEnhancedCore(t, node.link("Hy2"), policyBlock("IN-USER,com.example.udp,Hy2")+"MATCH,DIRECT")
	useCoreResolver(t, e.plain)
	app := e.strictFlow(t, 54001)

	for _, name := range []string{"leak-a.example.test", "leak-b.example.test"} { // each one never cached before
		fake := e.send(t, app, name)
		r := app.read(5 * time.Second)
		if r.err != nil || r.closed || string(r.payload) != name || r.src.Addr() != fake {
			t.Fatalf("%s: %+v (fake %v)", name, r, fake)
		}
	}
	if n := e.plain.total(); n != 0 {
		t.Errorf("the plain upstream was asked %d times for a strict flow's names", n)
	}
	if e.doh.hits.Load() == 0 || node.tcp.Load() == 0 {
		t.Errorf("the lookup did not ride the exit: DoH requests %d, node TCP connections %d", e.doh.hits.Load(), node.tcp.Load())
	}
}

// The same flow without the strict flag also resolves through the exit's DoH (audit G3): a poisoned name must not
// reach the domestic plain resolver just because the flow is not strict. Plain DNS is only a fallback when DoH fails.
func TestNonStrictFakeIPUDPNameResolvesThroughTheExit(t *testing.T) {
	e := newLeakEnv(t)
	node := newLeakNode(t)
	startEnhancedCore(t, node.link("Hy2"), policyBlock("IN-USER,com.example.udp,Hy2")+"MATCH,DIRECT")
	useCoreResolver(t, e.plain)
	app := openUDPFlow(t, udpApp1, 54002, 0)
	e.send(t, app, "plain-a.example.test")
	waitUntil(t, 5*time.Second, "the exit's DoH to be asked", func() bool { return e.doh.hits.Load() > 0 })
	if n := e.plain.total(); n != 0 {
		t.Errorf("the plain upstream was asked %d times for a non-strict proxied flow's name", n)
	}
	if node.tcp.Load() == 0 {
		t.Errorf("the DoH lookup did not ride the exit (node TCP connections 0)")
	}
}

// A group switched to DIRECT after the flow began: the strict flow's next destination is refused before any name is
// resolved; switched back to a node it resolves through that node.
func TestStrictFakeIPUDPNameWithGroupSwitchedToDirect(t *testing.T) {
	e := newLeakEnv(t)
	node := newLeakNode(t)
	port, secret := startEnhancedCore(t, node.link("Hy2"), policyBlock("IN-USER,com.example.udp,"+SelectGroup)+"MATCH,DIRECT")
	useCoreResolver(t, e.plain)
	selectNode(t, port, secret, SelectGroup, "Hy2")
	app := e.strictFlow(t, 54003)
	e.send(t, app, "switch-a.example.test")
	if r := app.read(5 * time.Second); r.err != nil || r.closed {
		t.Fatalf("through the node: %+v", r)
	}
	hits, conns := e.doh.hits.Load(), node.tcp.Load()

	selectNode(t, port, secret, SelectGroup, "DIRECT")
	app2 := e.strictFlow(t, 54004)
	e.send(t, app2, "switch-b.example.test")
	if r := app2.read(2 * time.Second); r.err == nil && !r.closed {
		t.Fatalf("a strict flow on DIRECT got an answer: %+v", r)
	}
	if e.plain.total() != 0 || e.doh.hits.Load() != hits || node.tcp.Load() != conns {
		t.Errorf("something resolved the name: plain %d, DoH %d -> %d, node %d -> %d", e.plain.total(), hits, e.doh.hits.Load(), conns, node.tcp.Load())
	}
	if n := len(e.echo.sources()); n != 1 {
		t.Errorf("the echo server saw %d datagrams, want only the first flow's", n)
	}

	selectNode(t, port, secret, SelectGroup, "Hy2")
	app3 := e.strictFlow(t, 54005)
	e.send(t, app3, "switch-c.example.test")
	if r := app3.read(5 * time.Second); r.err != nil || r.closed {
		t.Fatalf("back on the node: %+v", r)
	}
	if e.plain.total() != 0 {
		t.Errorf("the plain upstream was asked %d times", e.plain.total())
	}
}

// A node replaced under the same name resolves through the new node; a node that is removed leaves the strict flow with
// no way to resolve anything (and nothing is sent anywhere).
func TestStrictFakeIPUDPNameWithNodeReplacedAndRemoved(t *testing.T) {
	e := newLeakEnv(t)
	oldNode, newNode := newLeakNode(t), newLeakNode(t)
	startEnhancedCore(t, oldNode.link("Hy2"), policyBlock("IN-USER,com.example.udp,Hy2")+"MATCH,DIRECT")
	useCoreResolver(t, e.plain)
	app := e.strictFlow(t, 54006)
	e.send(t, app, "node-a.example.test")
	if r := app.read(5 * time.Second); r.err != nil || r.closed {
		t.Fatalf("old node: %+v", r)
	}
	oldConns := oldNode.tcp.Load()
	if oldConns == 0 {
		t.Fatal("the lookup did not use the old node")
	}

	if _, err := UpdateNodes(newNode.link("Hy2")); err != nil {
		t.Fatal(err)
	}
	app2 := e.strictFlow(t, 54007)
	e.send(t, app2, "node-b.example.test")
	if r := app2.read(5 * time.Second); r.err != nil || r.closed {
		t.Fatalf("replaced node: %+v", r)
	}
	if newNode.tcp.Load() == 0 || oldNode.tcp.Load() != oldConns {
		t.Errorf("the lookup did not move to the new node: new %d, old %d (was %d)", newNode.tcp.Load(), oldNode.tcp.Load(), oldConns)
	}

	if _, err := UpdateNodes(newLeakNode(t).link("Other")); err != nil { // Hy2 is gone
		t.Fatal(err)
	}
	hits, conns, seen := e.doh.hits.Load(), newNode.tcp.Load(), len(e.echo.sources())
	app3 := e.strictFlow(t, 54008)
	e.send(t, app3, "node-c.example.test")
	if r := app3.read(2 * time.Second); r.err == nil && !r.closed {
		t.Fatalf("the removed node's flow got an answer: %+v", r)
	}
	if e.plain.total() != 0 || e.doh.hits.Load() != hits || newNode.tcp.Load() != conns || len(e.echo.sources()) != seen {
		t.Errorf("the name was resolved or sent after the node was removed: plain %d, DoH %d -> %d, echo %d -> %d",
			e.plain.total(), hits, e.doh.hits.Load(), seen, len(e.echo.sources()))
	}
}

// The resolver a strict flow's destination gets without an exit refuses, and the strict resolvers never fall back to the
// plain one: the rule stage, the UDP target and a missing exit.
func TestStrictResolverRefusesWithoutAnExit(t *testing.T) {
	e := newLeakEnv(t)
	startCore(t, "MATCH,DIRECT")
	useCoreResolver(t, e.plain)
	for _, exit := range []string{"", "NoSuchNode", "DIRECT", "REJECT"} {
		r, err := strictResolver(exit)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if ips, err := r.LookupIP(ctx, "never.example.test", V2D.Any); err == nil {
			t.Errorf("exit %q resolved to %v", exit, ips)
		}
		cancel()
	}
	if e.plain.total() != 0 || e.doh.hits.Load() != 0 {
		t.Errorf("something was asked: plain %d, DoH %d", e.plain.total(), e.doh.hits.Load())
	}
}

// The rule stage: an IP rule asks the plain resolver for an ordinary flow's name, and for a strict flow's name it asks
// nothing (no exit is known while the rules are matched, so the rule gets no address and does not match).
func TestRuleStageLookupSkipsStrictFlows(t *testing.T) {
	e := newLeakEnv(t)
	startCore(t, "IP-CIDR,192.0.2.0/24,REJECT\nMATCH,DIRECT") // the plain upstream answers 192.0.2.1
	useCoreResolver(t, e.plain)

	route := func(strict bool) string {
		result, err := theV2Dispatcher().Decide(&V2Dispatch.Flow{Meta: V2Dispatch.Meta{Host: "lazy.example.test", Port: 9, Strict: strict}}, V2R.TCP)
		if err != nil {
			t.Fatal(err)
		}
		return result.Exit.Name()
	}
	if got := route(false); got != "REJECT" || e.plain.total() == 0 {
		t.Errorf("ordinary flow: %s with %d plain queries; the IP rule should have matched through the plain resolver", got, e.plain.total())
	}
	asked := e.plain.total()
	if got := route(true); got != "DIRECT" || e.plain.total() != asked {
		t.Errorf("strict flow: %s, plain queries %d -> %d; the lookup must not happen", got, asked, e.plain.total())
	}
}
