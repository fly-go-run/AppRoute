package engine

import (
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// Strict safety of subscription nodes. The policy names a subscription node; whatever happens to the subscription, a
// strict flow (TCP and UDP) either goes through that node or is blocked: it never takes another route and never DIRECT.

const (
	strictTCPApp = "com.example.strict.tcp"
	strictUDPApp = "com.example.strict.udp"
)

type strictEnv struct {
	tcpEcho     int
	tcpAccepted *atomic.Int32
	udpEcho     *udpEchoServer
	socks       int           // the SOCKS node A: relays to tcpEcho
	socksRelays *atomic.Int32 // connections A relayed to tcpEcho
	ssPort      int           // the Shadowsocks node S: carries UDP
	ssPackets   *atomic.Int32 // datagrams S received
	events      *collector
	srcPort     uint16
}

func newStrictEnv(t *testing.T) *strictEnv {
	t.Helper()
	e := &strictEnv{srcPort: 53000}
	e.tcpEcho, e.tcpAccepted = echoServer(t)
	e.socks, e.socksRelays = socksServer(t, e.tcpEcho)
	e.ssPort, e.ssPackets = ssUDPServer(t, "secretpw")
	e.udpEcho = newUDPEcho(t, "127.0.0.1")
	return e
}

// body is a subscription with the nodes A (TCP) and S (UDP) unless the caller lists others.
func (e *strictEnv) body(names ...string) []byte {
	var entries []string
	for _, n := range names {
		switch n {
		case "A":
			entries = append(entries, socksYAML("A", e.socks))
		case "S":
			entries = append(entries, ssYAML("S", e.ssPort))
		default:
			entries = append(entries, socksYAML(n, e.socks))
		}
	}
	return clashBody(entries...)
}

func (e *strictEnv) rules() string {
	return policyBlock("IN-USER,"+strictTCPApp+",A · s1", "IN-USER,"+strictUDPApp+",S · s1") + "MATCH,DIRECT"
}

func (e *strictEnv) start(t *testing.T, srv *subServer, extra Options) {
	t.Helper()
	opts := extra
	opts.Rules = e.rules()
	if opts.Profile == "" {
		opts.Profile = profileJSON(t, oneSub("s1", 3600))
	}
	opts.SecretURLs = map[string]string{"s1": srv.url()}
	startSubCore(t, opts)
	e.events = collectEvents(t)
}

func (e *strictEnv) nextPort() uint16 { e.srcPort++; return e.srcPort }

// tcpBlocked: a strict TCP flow of the TCP app ends in failure, never DIRECT, and reaches nothing.
func (e *strictEnv) tcpBlocked(t *testing.T, why string) {
	t.Helper()
	before, port := e.tcpAccepted.Load(), e.nextPort()
	conn := dialFlags(t, "127.0.0.1", e.tcpEcho, Identity{Process: "p", User: strictTCPApp}, port, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatalf("%s: a strict TCP flow got through", why)
	}
	_ = conn.Close()
	ev := e.events.endWithin(t, port, 5*time.Second)
	if ev.Failure == "" || chainLast(ev) == "DIRECT" {
		t.Errorf("%s: TCP event %+v, want a failure that is not DIRECT", why, ev)
	}
	if e.tcpAccepted.Load() != before {
		t.Errorf("%s: a blocked strict TCP flow reached the destination", why)
	}
}

// tcpThrough: a strict TCP flow works, through the node A (the node relayed it).
func (e *strictEnv) tcpThrough(t *testing.T, why string) {
	t.Helper()
	relays, port := e.socksRelays.Load(), e.nextPort()
	conn := dialFlags(t, "127.0.0.1", e.tcpEcho, Identity{Process: "p", User: strictTCPApp}, port, FlagStrict)
	if _, err := tryEcho(conn, 5*time.Second); err != nil {
		t.Fatalf("%s: the strict TCP flow failed: %v", why, err)
	}
	_ = conn.Close()
	if ev := e.events.endWithin(t, port, 5*time.Second); ev.Failure != "" || chainLast(ev) != "A · s1" {
		t.Errorf("%s: TCP event %+v, want the node A", why, ev)
	}
	if e.socksRelays.Load() != relays+1 {
		t.Errorf("%s: the flow did not go through the node", why)
	}
}

// udpBlocked: a strict UDP flow of the UDP app delivers nothing to the destination.
func (e *strictEnv) udpBlocked(t *testing.T, why string) {
	t.Helper()
	before, port := len(e.udpEcho.sources()), e.nextPort()
	app := openUDPFlow(t, Identity{Process: "p", User: strictUDPApp}, port, FlagStrict)
	app.sendTo(lo(e.udpEcho.port), []byte("strict udp"))
	if r := app.read(1500 * time.Millisecond); r.err == nil && !r.closed {
		t.Fatalf("%s: a strict UDP flow got a reply: %+v", why, r)
	}
	if n := len(e.udpEcho.sources()); n != before {
		t.Errorf("%s: a blocked strict UDP datagram reached the destination", why)
	}
}

// udpThrough: a strict UDP flow works, through the node S (the node received the datagram).
func (e *strictEnv) udpThrough(t *testing.T, why string) {
	t.Helper()
	packets, port := e.ssPackets.Load(), e.nextPort()
	app := openUDPFlow(t, Identity{Process: "p", User: strictUDPApp}, port, FlagStrict)
	app.expectEcho(lo(e.udpEcho.port), []byte("strict udp"))
	if e.ssPackets.Load() != packets+1 {
		t.Errorf("%s: the datagram did not go through the node", why)
	}
}

// 1. Empty first load: the subscription has no cache and its first download has not finished.
func TestStrictSubscriptionEmptyFirstLoad(t *testing.T) {
	e := newStrictEnv(t)
	srv := newSubServer(t, e.body("A", "S"))
	srv.hold()
	home := testHome(t)
	_ = os.RemoveAll(home)
	e.start(t, srv, Options{HomeDir: home})
	if st := subStatusOf(t, "s1"); st.Nodes != 0 {
		t.Fatalf("status = %+v", st)
	}
	e.tcpBlocked(t, "empty first load")
	e.udpBlocked(t, "empty first load")

	srv.release()
	waitUntil(t, 10*time.Second, "the first download", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	e.tcpThrough(t, "after the first load")
	e.udpThrough(t, "after the first load")
}

// 2. A refresh that cannot be parsed (and one the candidate refuses) leaves the running nodes in charge.
func TestStrictSubscriptionParseFailureKeepsTheNodes(t *testing.T) {
	e := newStrictEnv(t)
	srv := newSubServer(t, e.body("A", "S"))
	e.start(t, srv, Options{})
	waitUntil(t, 10*time.Second, "the first download", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	e.tcpThrough(t, "before")
	e.udpThrough(t, "before")

	srv.set([]byte("<html>maintenance</html>"))
	if err := RefreshSubscription("s1"); err == nil {
		t.Fatal("garbage was accepted")
	}
	srv.set(e.body("A"))
	applyFault = func() error { return os.ErrInvalid }
	if err := RefreshSubscription("s1"); err == nil {
		t.Fatal("a refused candidate was accepted")
	}
	applyFault = nil
	if got := policyTargetFor(t, strictTCPApp); got != "A · s1" {
		t.Fatalf("the policy target became %q", got)
	}
	e.tcpThrough(t, "after a failed refresh")
	e.udpThrough(t, "after a failed refresh")
}

// 3. A node removed upstream while a policy names it: the target is missing, the policy blocks, and nothing rewrites it
// to a default.
func TestStrictSubscriptionNodeRemovedUpstream(t *testing.T) {
	e := newStrictEnv(t)
	srv := newSubServer(t, e.body("A", "S", "Other"))
	e.start(t, srv, Options{})
	waitUntil(t, 10*time.Second, "the first download", func() bool { return subStatusOf(t, "s1").Nodes == 3 })
	e.tcpThrough(t, "before")
	e.udpThrough(t, "before")

	srv.set(e.body("Other"))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s1"); st.Nodes != 1 {
		t.Fatalf("status = %+v", st)
	}
	if got := MissingTargets(); len(got) != 2 || got[0] != "A · s1" || got[1] != "S · s1" {
		t.Fatalf("missing targets = %v", got)
	}
	e.tcpBlocked(t, "node removed upstream")
	e.udpBlocked(t, "node removed upstream")

	// It comes back: the same policy works again, with no edit.
	srv.set(e.body("A", "S"))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if len(MissingTargets()) != 0 {
		t.Fatalf("missing targets after the node came back: %v", MissingTargets())
	}
	e.tcpThrough(t, "node back")
	e.udpThrough(t, "node back")
}

// 4. A subscription removed while policies point at its nodes.
func TestStrictSubscriptionRemovedWhilePoliciesPointAtIt(t *testing.T) {
	e := newStrictEnv(t)
	srv := newSubServer(t, e.body("A", "S"))
	e.start(t, srv, Options{ShareLinks: socksLink(e.socks, "Local")})
	waitUntil(t, 10*time.Second, "the first download", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	e.tcpThrough(t, "before")
	e.udpThrough(t, "before")

	res, err := Apply(currentLinks(), currentRules(), profileJSON(t, Profile{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.MissingTargets) != 2 {
		t.Fatalf("missing targets = %v", res.MissingTargets)
	}
	e.tcpBlocked(t, "subscription removed")
	e.udpBlocked(t, "subscription removed")
	if _, ok := cur.Load().exits["A · s1"]; ok {
		t.Error("the removed subscription's node is still registered")
	}
}

// 5. A chain whose entry was a subscription node that vanished: blocked, never a single hop to the landing node.
func TestStrictSubscriptionChainEntryVanishes(t *testing.T) {
	ce := newChainEnv(t)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	srv := newSubServer(t, clashBody(socksYAML("Entry", ce.entryB)))
	prof := oneSub("s1", 3600)
	prof.Chains = []ProfileChain{{Node: "Landing", Via: "Entry · s1"}}
	const user = "com.example.strict.chain"
	rules := policyBlock("IN-USER,"+user+",Landing") + "MATCH,DIRECT"
	startSubCore(t, Options{ShareLinks: ce.links("Landing"), Rules: rules, Profile: profileJSON(t, prof), SecretURLs: map[string]string{"s1": srv.url()}})
	events := collectEvents(t)
	waitUntil(t, 10*time.Second, "the first download", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	settle()

	port := uint16(54001)
	conn := dialFlags(t, "127.0.0.1", ce.echo, Identity{Process: "p", User: user}, port, FlagStrict)
	if _, err := tryEcho(conn, 5*time.Second); err != nil {
		t.Fatalf("the chain through the subscription node does not work: %v", err)
	}
	_ = conn.Close()
	events.endWithin(t, port, 5*time.Second)
	if ce.entryBRelays.Load() == 0 {
		t.Fatal("the flow did not go through the entry node")
	}

	// A different protocol: the entry is gone, not renamed (a rename on the same server, port and type is followed, R1).
	srv.set(clashBody(ssYAML("Other", ce.entryB)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if c := chainByNode(t, "Landing"); c.Problem != chainMissingVia {
		t.Fatalf("chain status = %+v", c)
	}
	landing0, echo0, relayed0 := ce.landingAccepted.Load(), ce.echoAccepted.Load(), ce.landingRelayed.Load()
	port++
	conn = dialFlags(t, "127.0.0.1", ce.echo, Identity{Process: "p", User: user}, port, FlagStrict)
	if _, err := tryEcho(conn, 5*time.Second); err == nil {
		t.Fatal("a strict flow got through a chain whose entry vanished")
	}
	_ = conn.Close()
	if ev := events.endWithin(t, port, 8*time.Second); ev.Failure == "" || chainLast(ev) == "DIRECT" {
		t.Errorf("TCP event %+v, want a failure that is not DIRECT", ev)
	}
	port++
	app := openUDPFlow(t, Identity{Process: "p", User: user}, port, FlagStrict)
	app.sendTo(lo(udpEcho.port), []byte("strict udp"))
	if r := app.read(1500 * time.Millisecond); r.err == nil && !r.closed {
		t.Fatalf("a strict UDP flow got a reply: %+v", r)
	}
	if d := ce.landingAccepted.Load() - landing0; d != 0 {
		t.Errorf("the landing node was reached %d times without its entry (a single hop)", d)
	}
	if ce.echoAccepted.Load() != echo0 || ce.landingRelayed.Load() != relayed0 || len(udpEcho.sources()) != 0 {
		t.Error("a destination was reached")
	}
}
