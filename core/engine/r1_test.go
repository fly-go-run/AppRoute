package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// R1 (docs/specs/R1-connections-follow-policy.md): renamed nodes keep their references, connections follow a group's choice,
// UDP goes through an automatic group whose fastest member has no UDP.

func defNode(name string, typ string, server string, port int) V2N.Def {
	return V2N.Def{Name: name, Type: typ, Server: server, Port: port, Fields: map[string]any{"name": name, "type": typ, "server": server, "port": port}}
}

func internalNode(name string, port int) V2N.Def {
	return defNode(name+subNameSep+"s1", "socks5", "127.0.0.1", port)
}

// --- 1. a renamed node keeps its references ---

func TestMatchRenames(t *testing.T) {
	const id = "s1"
	cases := []struct {
		name      string
		old, next []V2N.Def
		want      map[string]string
	}{
		{
			name: "same server, port and type under a new name",
			old:  []V2N.Def{internalNode("HK 01", 1001), internalNode("JP 01", 1002)},
			next: []V2N.Def{internalNode("香港 01", 1001), internalNode("JP 01", 1002)},
			want: map[string]string{"HK 01 · s1": "香港 01 · s1"},
		},
		{
			name: "a renamed id-like suffix counts as a new name too",
			old:  []V2N.Def{internalNode("HK-01", 1001)},
			next: []V2N.Def{internalNode("HK-0001", 1001)},
			want: map[string]string{"HK-01 · s1": "HK-0001 · s1"},
		},
		{
			name: "two candidates: the one named alike after folding case and punctuation",
			old:  []V2N.Def{internalNode("Hong Kong 01", 1001)},
			next: []V2N.Def{internalNode("hong-kong 01", 1001), internalNode("Premium", 1001)},
			want: map[string]string{"Hong Kong 01 · s1": "hong-kong 01 · s1"},
		},
		{
			name: "two candidates, none named alike: ambiguous, no move",
			old:  []V2N.Def{internalNode("HK 01", 1001)},
			next: []V2N.Def{internalNode("A", 1001), internalNode("B", 1001)},
			want: map[string]string{},
		},
		{
			name: "a node that is really gone has no successor",
			old:  []V2N.Def{internalNode("HK 01", 1001), internalNode("JP 01", 1002)},
			next: []V2N.Def{internalNode("JP 01", 1002)},
			want: map[string]string{},
		},
		{
			name: "another server or protocol is another node",
			old:  []V2N.Def{internalNode("HK 01", 1001), defNode("US 01 · s1", "ss", "127.0.0.1", 1003)},
			next: []V2N.Def{internalNode("HK 02", 1099), defNode("US 02 · s1", "trojan", "127.0.0.1", 1003)},
			want: map[string]string{},
		},
		{
			name: "a node that still exists is not a successor",
			old:  []V2N.Def{internalNode("A", 1001), internalNode("B", 1001)},
			next: []V2N.Def{internalNode("B", 1001), internalNode("C", 1001)},
			want: map[string]string{"A · s1": "C · s1"},
		},
		{
			name: "two vanished nodes, one successor: ambiguous",
			old:  []V2N.Def{internalNode("A", 1001), internalNode("B", 1001)},
			next: []V2N.Def{internalNode("C", 1001)},
			want: map[string]string{},
		},
		{
			name: "the host is compared without case",
			old:  []V2N.Def{defNode("A · s1", "ss", "HK.Example.com", 443)},
			next: []V2N.Def{defNode("B · s1", "ss", "hk.example.com", 443)},
			want: map[string]string{"A · s1": "B · s1"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := matchRenames(id, c.old, c.next)
			if len(got) == 0 && len(c.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("moves = %v, want %v", got, c.want)
			}
		})
	}
}

func TestFoldRenamesChainsAndForgets(t *testing.T) {
	present := func(names ...string) map[string]bool {
		m := map[string]bool{}
		for _, n := range names {
			m[n] = true
		}
		return m
	}
	// A -> B, then B -> C: A leads to C.
	known := map[string]string{"A": "B"}
	got := foldRenames(known, map[string]string{"B": "C"}, present("C"))
	if !reflect.DeepEqual(got, map[string]string{"A": "C", "B": "C"}) {
		t.Fatalf("chained = %v", got)
	}
	// The target left again without a successor: the entry goes.
	if got := foldRenames(map[string]string{"A": "B"}, nil, present("X")); len(got) != 0 {
		t.Fatalf("target gone = %v", got)
	}
	// The old name came back as a node: it means that node again.
	if got := foldRenames(map[string]string{"A": "B"}, nil, present("A", "B")); len(got) != 0 {
		t.Fatalf("name back = %v", got)
	}
}

func currentChoice(t *testing.T, group string) string {
	t.Helper()
	x, ok := exitNamed(group)
	if !ok {
		t.Fatalf("no group %q", group)
	}
	sel, ok := x.(V2X.Chooser)
	if !ok {
		t.Fatalf("%q is not a select group", group)
	}
	return sel.Now()
}

func controllerOf() (port int, secret string) {
	mu.Lock()
	defer mu.Unlock()
	return current.ControllerPort, current.ControllerSecret
}

// A refresh that renames nodes carries the select groups' choices to the new names and reports the moves; a node that is
// really gone moves nothing.
func TestRefreshCarriesChoicesOverARename(t *testing.T) {
	srv := newSubServer(t, clashBody(socksYAML("HK 01", 18101), socksYAML("JP 01", 18102), socksYAML("US 01", 18103)))
	prof := oneSub("s1", 3600)
	prof.Groups = []ProfileGroup{{Name: "R1Pick", Type: "select", Sources: []string{"s1"}}}
	startSubCore(t, Options{ShareLinks: socksLink(18199, "Local"), Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, prof), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the fetch", func() bool { return subStatusOf(t, "s1").Nodes == 3 })
	port, secret := controllerOf()
	selectNode(t, port, secret, SelectGroup, "HK 01 · s1")
	selectNode(t, port, secret, "R1Pick", "JP 01 · s1")

	srv.set(clashBody(socksYAML("香港 01", 18101), socksYAML("JP 01", 18102), socksYAML("US 02", 18103)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if got := currentChoice(t, SelectGroup); got != "香港 01 · s1" {
		t.Errorf("节点选择 = %q, want the renamed node", got)
	}
	if got := currentChoice(t, "R1Pick"); got != "JP 01 · s1" {
		t.Errorf("R1Pick = %q, an unrenamed choice must stay", got)
	}
	want := []NodeRename{{From: "HK 01", To: "香港 01"}, {From: "US 01", To: "US 02"}}
	if got := subStatusOf(t, "s1").Renames; !reflect.DeepEqual(got, want) {
		t.Errorf("renames = %v, want %v", got, want)
	}

	// The stored choice of a profile group moves too (R1Pick pointed at a node that is renamed in the next update).
	selectNode(t, port, secret, "R1Pick", "US 02 · s1")
	srv.set(clashBody(socksYAML("香港 01", 18101), socksYAML("JP 01", 18102), socksYAML("美国 01", 18103)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if got := currentChoice(t, "R1Pick"); got != "美国 01 · s1" {
		t.Errorf("R1Pick = %q, want 美国 01 · s1", got)
	}
	// The first rename is carried through the second: US 01 -> US 02 -> 美国 01.
	want = []NodeRename{{From: "HK 01", To: "香港 01"}, {From: "US 01", To: "美国 01"}, {From: "US 02", To: "美国 01"}}
	if got := subStatusOf(t, "s1").Renames; !reflect.DeepEqual(got, want) {
		t.Errorf("renames = %v, want %v", got, want)
	}

	// A node that is gone for good moves nothing and its choice falls back as before.
	selectNode(t, port, secret, "R1Pick", "JP 01 · s1")
	srv.set(clashBody(socksYAML("香港 01", 18101), socksYAML("美国 01", 18103)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	for _, r := range subStatusOf(t, "s1").Renames {
		if r.From == "JP 01" {
			t.Errorf("a vanished node got a successor: %v", r)
		}
	}
}

// --- 3. connections follow the policy ---

// killableNode is a SOCKS node whose address can be taken away: `kill` closes its listener, so new connections and the group's
// health checks fail, while connections already through it keep running.
func killableNode(t *testing.T, echoPort int) (port int, kill func()) {
	t.Helper()
	target, _ := socksServer(t, echoPort)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", target))
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() { _ = l.Close() }
}

// expectAlive: the connection still carries bytes.
func expectAlive(t *testing.T, conn net.Conn) {
	t.Helper()
	expectEcho(t, conn)
}

// expectCut: the core closed the connection (and did not just stall it).
func expectCut(t *testing.T, conn net.Conn) {
	t.Helper()
	expectClosed(t, conn)
}

func startR1Core(t *testing.T, links, rules string, prof Profile) (port int, secret string) {
	t.Helper()
	localProbes(t) // 1 s group checks
	fastRecheck(t)
	choiceDebounce = 10 * time.Millisecond
	t.Cleanup(func() { choiceDebounce = 50 * time.Millisecond })
	port, secret = freePort(t), "test-secret"
	if _, err := Start(Options{HomeDir: testHome(t), ShareLinks: links, Rules: rules, Profile: profileJSON(t, prof), ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(Stop)
	return port, secret
}

var (
	r1Foo = Identity{Process: "foo", ProcessPath: "/Applications/Foo.app/Contents/MacOS/Foo", User: "com.example.foo"}
	r1Bar = Identity{Process: "bar", ProcessPath: "/Applications/Bar.app/Contents/MacOS/Bar", User: "com.example.bar"}
)

// Switching a select group closes exactly the connections that run through it by the member it left; one through another group
// (or through the group by another member) keeps running.
func TestSwitchingASelectGroupClosesOnlyTheConnectionsThroughIt(t *testing.T) {
	echo, _ := echoServer(t)
	n1, _ := socksServer(t, echo)
	n2, _ := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "R1Other", Type: "select", Members: []string{"N2"}}}}
	cport, secret := startR1Core(t, socksLink(n1, "N1")+"\n"+socksLink(n2, "N2"),
		"IN-USER,com.example.foo,"+SelectGroup+"\nIN-USER,com.example.bar,R1Other\nMATCH,DIRECT", prof)
	selectNode(t, cport, secret, SelectGroup, "N1")

	viaSelect := dialFrom(t, "127.0.0.1", echo, r1Foo, 42001)
	viaOther := dialFrom(t, "127.0.0.1", echo, r1Bar, 42002)
	expectAlive(t, viaSelect)
	expectAlive(t, viaOther)

	selectNode(t, cport, secret, SelectGroup, "N2")
	expectCut(t, viaSelect)
	expectAlive(t, viaOther)

	// A new connection takes the new member; selecting the member that is already chosen cuts nothing.
	fresh := dialFrom(t, "127.0.0.1", echo, r1Foo, 42003)
	expectAlive(t, fresh)
	selectNode(t, cport, secret, SelectGroup, "N2")
	time.Sleep(100 * time.Millisecond)
	expectAlive(t, fresh)
}

// A url-test / fallback group whose member changed after a health check closes the connections through the member it left, and
// only those.
func TestFallbackMemberChangeClosesTheConnectionsThroughTheOldMember(t *testing.T) {
	echo, _ := echoServer(t)
	n1, kill1 := killableNode(t, echo)
	n2, _ := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{
		{Name: "R1FB", Type: "fallback", Members: []string{"N1", "N2"}, Interval: 1},
		{Name: "R1Fixed", Type: "select", Members: []string{"N2"}},
	}}
	startR1Core(t, socksLink(n1, "N1")+"\n"+socksLink(n2, "N2"),
		"IN-USER,com.example.foo,R1FB\nIN-USER,com.example.bar,R1Fixed\nMATCH,DIRECT", prof)

	viaGroup := dialFrom(t, "127.0.0.1", echo, r1Foo, 42011)
	viaFixed := dialFrom(t, "127.0.0.1", echo, r1Bar, 42012)
	expectAlive(t, viaGroup)
	expectAlive(t, viaFixed)

	kill1() // the next health check marks N1 dead and the group moves to N2
	waitUntil(t, 15*time.Second, "the fallback group to move to N2", func() bool {
		_ = echoOnce(echo, r1Foo) // groups are lazy: a dial keeps the checks coming, and a refused one triggers one
		p, ok := cur.Load().exits["R1FB"]
		if !ok {
			return false
		}
		member, _ := p.(V2X.Chooser).Choice()
		return member == "N2"
	})
	waitUntil(t, 5*time.Second, "the connection through N1 to be cut", func() bool {
		_ = viaGroup.SetDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = viaGroup.Write([]byte("x"))
		_, err := viaGroup.Read(make([]byte, 8))
		if err == nil {
			return false
		}
		ne, timeout := err.(net.Error)
		return !(timeout && ne.Timeout())
	})
	expectAlive(t, viaFixed)
	expectAlive(t, dialFrom(t, "127.0.0.1", echo, r1Foo, 42013))
}

type measuredHealth interface {
	V2X.Checked
	V2X.Reporter
}

// measuredNode reads the same exit that the dispatcher and group checkers use, including the mihomo test baseline.
func measuredNode(t *testing.T, name string) measuredHealth {
	t.Helper()
	x, ok := exitNamed(name)
	if !ok {
		t.Fatalf("no published node %q", name)
	}
	n, ok := x.(measuredHealth)
	if !ok {
		t.Fatalf("%q is %T, want a checked node with health history", name, x)
	}
	return n
}

// measure runs the fallback groups' probe through the named nodes, as a health check does, so a node that went away is
// recorded dead now.
func measure(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = measuredNode(t, name).Probe(ctx, fallbackProbeURL, "200", currentCheckGeneration())
		cancel()
	}
}

// waitMeasured waits for the first health check of the named nodes to land: one still running when a node is taken away would
// record it alive afterwards.
func waitMeasured(t *testing.T, names ...string) {
	t.Helper()
	waitUntil(t, 10*time.Second, "the first health check", func() bool {
		for _, name := range names {
			if h := measuredNode(t, name).Health(fallbackProbeURL); !h.Alive || h.Delay == 0 || h.Delay == 0xffff {
				return false
			}
		}
		return true
	})
}

func choiceOf(t *testing.T, group string) (string, bool) {
	t.Helper()
	return cur.Load().exits[group].(V2X.Chooser).Choice()
}

// With every node down the group points at its first member, which is no decision: nothing is cut, and the recovery to the
// same member cuts nothing either.
func TestAllNodesDownIsNotAChoice(t *testing.T) {
	echo, _ := echoServer(t)
	n1, kill1 := killableNode(t, echo)
	n2, kill2 := killableNode(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "R1FB", Type: "fallback", Members: []string{"N1", "N2"}, Interval: 3600}}}
	startR1Core(t, socksLink(n1, "N1")+"\n"+socksLink(n2, "N2"), "IN-USER,com.example.foo,R1FB\nMATCH,DIRECT", prof)
	waitMeasured(t, "N1", "N2")
	kill1()
	measure(t, "N1", "N2")
	evaluateChoices(false) // N1 is down: the group moved to N2 (a real move, nothing runs through N1)
	if member, alive := choiceOf(t, "R1FB"); member != "N2" || !alive {
		t.Fatalf("choice = %s %v, want N2", member, alive)
	}
	conn := dialFrom(t, "127.0.0.1", echo, r1Foo, 42021)
	expectAlive(t, conn)

	kill2()
	measure(t, "N1", "N2")
	if member, alive := choiceOf(t, "R1FB"); member != "N1" || alive {
		t.Fatalf("choice = %s %v, want the first member, dead", member, alive)
	}
	evaluateChoices(false)
	expectAlive(t, conn)
}

// The periodic watch stays out while the network is offline or in its quiet window: an outage that marks nodes dead does not
// cut anything. (A manual switch is always looked at.)
func TestChoiceWatchWaitsForTheNetwork(t *testing.T) {
	echo, _ := echoServer(t)
	n1, kill1 := killableNode(t, echo)
	n2, _ := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "R1FB", Type: "fallback", Members: []string{"N1", "N2"}, Interval: 3600}}}
	startR1Core(t, socksLink(n1, "N1")+"\n"+socksLink(n2, "N2"), "IN-USER,com.example.foo,R1FB\nMATCH,DIRECT", prof)
	conn := dialFrom(t, "127.0.0.1", echo, r1Foo, 42031)
	expectAlive(t, conn)

	waitMeasured(t, "N1", "N2")
	network.mu.Lock()
	network.state = NetOffline
	network.mu.Unlock()
	t.Cleanup(func() {
		network.mu.Lock()
		network.state = NetOnline
		network.mu.Unlock()
	})
	kill1()
	measure(t, "N1")
	evaluateChoices(true)
	expectAlive(t, conn)

	// The same look without the gate (a manual switch's) is what cuts it: the control for the assertion above.
	evaluateChoices(false)
	expectCut(t, conn)
}

// A strict flow keeps its guarantee through a switch: its association is closed, and the next datagram, matched again, is
// refused when the group now resolves to DIRECT.
func TestUDPAssociationFollowsTheGroupAndStrictStaysStrict(t *testing.T) {
	ssPort, ssPackets := ssUDPServer(t, "secretpw")
	echoUDP := newUDPEcho(t, "127.0.0.1")
	cport, secret := startR1Core(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,"+SelectGroup+"\nMATCH,DIRECT", Profile{})
	selectNode(t, cport, secret, SelectGroup, "SS")

	app := openUDPFlow(t, udpApp1, 52201, 0)
	app.expectEcho(lo(echoUDP.port), []byte("one"))
	if ssPackets.Load() != 1 {
		t.Fatalf("the first datagram did not go through the node (%d)", ssPackets.Load())
	}
	selectNode(t, cport, secret, SelectGroup, "DIRECT")
	// Same destination, same flow: the association was closed, the datagram matches the rules again and leaves directly.
	waitUntil(t, 5*time.Second, "the flow to follow the group", func() bool {
		app.sendTo(lo(echoUDP.port), []byte("two"))
		_ = app.read(400 * time.Millisecond)
		return len(echoUDP.sources()) >= 2 && ssPackets.Load() == 1
	})
	srcs := echoUDP.sources()
	if srcs[0] == srcs[len(srcs)-1] {
		t.Errorf("the destination saw one source %v for both exits", srcs[0])
	}

	// Strict: the same switch, and the rebuilt route is refused (never DIRECT).
	selectNode(t, cport, secret, SelectGroup, "SS")
	strict := openUDPFlow(t, udpApp1, 52202, FlagStrict)
	strict.expectEcho(lo(echoUDP.port), []byte("s1"))
	selectNode(t, cport, secret, SelectGroup, "DIRECT")
	deadline := time.Now().Add(5 * time.Second)
	for {
		strict.sendTo(lo(echoUDP.port), []byte("s2"))
		r := strict.read(400 * time.Millisecond)
		if r.closed {
			if r.reason != udpCloseUnreachable {
				t.Errorf("strict flow closed with reason %d, want %d", r.reason, udpCloseUnreachable)
			}
			break
		}
		if r.err == nil && string(r.payload) == "s2" {
			t.Fatal("a strict flow's datagram went out DIRECT after the switch")
		}
		if time.Now().After(deadline) {
			t.Fatal("the strict flow was neither refused nor closed")
		}
	}
}

// --- 4. UDP through an automatic group ---

func TestUDPThroughAnAutoGroupWhoseFastestMemberHasNoUDP(t *testing.T) {
	sessions := new(atomic.Int32)
	hyPort, _ := hysteria2ServerWith(t, udpRelayHandler{sessions: sessions})
	tcpOnly, _ := socksServer(t, 0)
	echoUDP := newUDPEcho(t, "127.0.0.1")
	prof := Profile{Groups: []ProfileGroup{{Name: "R1Auto", Type: "url-test", Members: []string{"NoUDP", "Hy2"}, Interval: 1}}}
	links := socksLink(tcpOnly, "NoUDP") + "\n" + fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", hyPort)
	startR1Core(t, links, "IN-USER,com.example.udp,R1Auto\nMATCH,DIRECT", prof)
	// Both members are alive; whichever is fastest, UDP must reach the one that carries it.
	waitUntil(t, 10*time.Second, "both members to be measured", func() bool {
		g := checkedGroups()["R1Auto"]
		for _, m := range g.Members() {
			h := m.(V2X.Checked).Health(autoTestURL)
			if !h.Alive || h.Delay == 0 || h.Delay == 0xffff {
				return false
			}
		}
		return true
	})
	app := openUDPFlow(t, udpApp1, 52211, 0)
	var r udpReply
	for i := 0; i < 5; i++ {
		app.sendTo(lo(echoUDP.port), []byte("via auto"))
		if r = app.read(2 * time.Second); r.err == nil {
			break
		}
	}
	if r.err != nil || string(r.payload) != "via auto" {
		t.Fatalf("UDP through the group: %+v", r)
	}
	if sessions.Load() != 1 {
		t.Errorf("%d UDP sessions at the Hysteria 2 node, want 1", sessions.Load())
	}
}

func TestUDPThroughAnAutoGroupWithoutAnyUDPMemberIsUnsupported(t *testing.T) {
	a, _ := socksServer(t, 0)
	b, _ := socksServer(t, 0)
	echoUDP := newUDPEcho(t, "127.0.0.1")
	prof := Profile{Groups: []ProfileGroup{{Name: "R1Auto", Type: "url-test", Members: []string{"A", "B"}, Interval: 1}}}
	startR1Core(t, socksLink(a, "A")+"\n"+socksLink(b, "B"), "IN-USER,com.example.udp,R1Auto\nMATCH,DIRECT", prof)
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 52221, 0)
	app.sendTo(lo(echoUDP.port), []byte("x"))
	app.expectSilence(500 * time.Millisecond)
	if n := len(echoUDP.sources()); n != 0 {
		t.Fatalf("the datagram went out (%d at the destination)", n)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52221)
	if last := evs[len(evs)-1]; last.Failure != FailureUDPUnsupported {
		t.Errorf("final event %+v", last)
	}
}

// --- review round 1 ---

// killableUDPRelay forwards datagrams between its clients and target (a UDP server on loopback); kill closes it, so a QUIC
// session through it stops getting answers while the server itself stays up.
func killableUDPRelay(t *testing.T, target int) (port int, kill func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	upstream := map[string]*net.UDPConn{}
	var closed atomic.Bool
	go func() {
		buf := make([]byte, 70000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			up := upstream[from.String()]
			if up == nil && !closed.Load() {
				up, err = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: target})
				if err != nil {
					mu.Unlock()
					continue
				}
				upstream[from.String()] = up
				go func(client net.Addr) {
					rb := make([]byte, 70000)
					for {
						m, err := up.Read(rb)
						if err != nil {
							return
						}
						_, _ = pc.WriteTo(rb[:m], client)
					}
				}(from)
			}
			mu.Unlock()
			if up != nil {
				_, _ = up.Write(buf[:n])
			}
		}
	}()
	kill = func() {
		closed.Store(true)
		_ = pc.Close()
		mu.Lock()
		for _, up := range upstream {
			_ = up.Close()
		}
		mu.Unlock()
	}
	t.Cleanup(kill)
	return pc.LocalAddr().(*net.UDPAddr).Port, kill
}

// Review 2: a fallback group's UDP member can move (B dies, C takes over) while its TCP member stays. The UDP association
// through B is closed and rebuilt through C; the TCP connection through A is not touched.
func TestUDPChoiceMovesWhileTheTCPChoiceStays(t *testing.T) {
	echoTCP, _ := echoServer(t)
	tcpOnly, _ := socksServer(t, echoTCP)
	sessB, sessC := new(atomic.Int32), new(atomic.Int32)
	hyB, _ := hysteria2ServerWith(t, udpRelayHandler{sessions: sessB})
	hyC, _ := hysteria2ServerWith(t, udpRelayHandler{sessions: sessC})
	relayB, killB := killableUDPRelay(t, hyB)
	echoUDP := newUDPEcho(t, "127.0.0.1")
	links := socksLink(tcpOnly, "A") + "\n" +
		fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#B", relayB) + "\n" +
		fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#C", hyC)
	prof := Profile{Groups: []ProfileGroup{{Name: "R1FB", Type: "fallback", Members: []string{"A", "B", "C"}, Interval: 3600}}}
	startR1Core(t, links, "IN-USER,com.example.foo,R1FB\nIN-USER,com.example.udp,R1FB\nMATCH,DIRECT", prof)
	waitMeasured(t, "A", "B", "C")
	ch := cur.Load().exits["R1FB"].(V2X.Chooser)
	if m, _ := ch.Choice(); m != "A" {
		t.Fatalf("TCP choice %s, want A", m)
	}
	if m, _, ok := ch.UDPChoice(); m != "B" || !ok {
		t.Fatalf("UDP choice %s, want B", m)
	}
	evaluateChoices(false) // the snapshot

	tcp := dialFrom(t, "127.0.0.1", echoTCP, r1Foo, 42041)
	expectAlive(t, tcp)
	app := openUDPFlow(t, udpApp1, 52241, 0)
	roundTrip := func(payload string) bool {
		app.sendTo(lo(echoUDP.port), []byte(payload))
		r := app.read(2 * time.Second)
		return r.err == nil && string(r.payload) == payload
	}
	waitUntil(t, 15*time.Second, "UDP through B", func() bool { return roundTrip("one") })
	if sessB.Load() != 1 || sessC.Load() != 0 {
		t.Fatalf("sessions B %d C %d, want 1 and 0", sessB.Load(), sessC.Load())
	}

	killB()
	measure(t, "B")
	if m, _ := ch.Choice(); m != "A" {
		t.Fatalf("TCP choice moved to %s", m)
	}
	if m, alive, _ := ch.UDPChoice(); m != "C" || !alive {
		t.Fatalf("UDP choice %s alive %v, want C", m, alive)
	}
	evaluateChoices(false)
	expectAlive(t, tcp)
	waitUntil(t, 15*time.Second, "UDP rebuilt through C", func() bool { return roundTrip("two") && sessC.Load() == 1 })
}

// Review 1: a node without UDP in a fallback group is not replaced by a member that is a group ending at DIRECT.
func TestUDPNeverLeavesDirectThroughANestedGroup(t *testing.T) {
	tcpOnly, _ := socksServer(t, 0)
	echoUDP := newUDPEcho(t, "127.0.0.1")
	prof := Profile{Groups: []ProfileGroup{{Name: "R1FB", Type: "fallback", Members: []string{"NoUDP", SelectGroup}, Interval: 3600}}}
	cport, secret := startR1Core(t, socksLink(tcpOnly, "NoUDP"), "IN-USER,com.example.udp,R1FB\nMATCH,DIRECT", prof)
	selectNode(t, cport, secret, SelectGroup, "DIRECT")
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 52251, 0)
	app.sendTo(lo(echoUDP.port), []byte("x"))
	app.expectSilence(500 * time.Millisecond)
	if n := len(echoUDP.sources()); n != 0 {
		t.Fatalf("the datagram left DIRECT through the nested group (%d at the destination)", n)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52251)
	if last := evs[len(evs)-1]; last.Failure != FailureUDPUnsupported {
		t.Errorf("final event %+v", last)
	}
}

// Review 3: the choice carried to the renamed node is stored, so a restart restores it (not the vanished name, which would
// leave 节点选择 on its first member).
func TestRenamedChoiceSurvivesARestart(t *testing.T) {
	srv := newSubServer(t, clashBody(socksYAML("HK 01", 18131), socksYAML("JP 01", 18132)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	o := Options{HomeDir: home, ShareLinks: socksLink(18199, "Local"), Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, oneSub("s1", 3600)),
		SecretURLs: map[string]string{"s1": srv.url()}}
	startSubCore(t, o)
	waitUntil(t, 10*time.Second, "the fetch", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	port, secret := controllerOf()
	selectNode(t, port, secret, SelectGroup, "HK 01 · s1")

	srv.set(clashBody(socksYAML("香港 01", 18131), socksYAML("JP 01", 18132)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if got := currentChoice(t, SelectGroup); got != "香港 01 · s1" {
		t.Fatalf("after the rename: %q", got)
	}
	Stop()
	o.ControllerPort, o.ControllerSecret = freePort(t), "test-secret"
	if _, err := Start(o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if got := currentChoice(t, SelectGroup); got != "香港 01 · s1" {
		t.Fatalf("after the restart: %q, want the renamed node", got)
	}
}

// Review 4: a custom select group with explicit members keeps the choice carried to the renamed node, though the profile still
// lists the old name (the app rewrites it a moment later); the initial choice does not take over.
func TestCustomGroupKeepsItsChoiceThroughARename(t *testing.T) {
	srv := newSubServer(t, clashBody(socksYAML("A", 18141), socksYAML("C", 18142)))
	prof := oneSub("s1", 3600)
	prof.Groups = []ProfileGroup{{Name: "R1Custom", Type: "select", Members: []string{"A · s1", "C · s1"}, Initial: "C · s1"}}
	startSubCore(t, Options{ShareLinks: socksLink(18199, "Local"), Rules: "MATCH,R1Custom", Profile: profileJSON(t, prof), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the fetch", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	port, secret := controllerOf()
	selectNode(t, port, secret, "R1Custom", "A · s1")

	srv.set(clashBody(socksYAML("B", 18141), socksYAML("C", 18142)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if got := currentChoice(t, "R1Custom"); got != "B · s1" {
		t.Fatalf("choice = %q, want the renamed node, not the initial", got)
	}
	if got := groupMembers(t, "R1Custom"); !hasMemberNamed(got, "B · s1") || hasMemberNamed(got, "A · s1") {
		t.Fatalf("members = %v", got)
	}
	// Until the app has rewritten the profile, other applies still see the old names and the group keeps the move.
	if _, err := Reload("MATCH,R1Custom"); err != nil {
		t.Fatal(err)
	}
	if got := groupMembers(t, "R1Custom"); !hasMemberNamed(got, "B · s1") {
		t.Fatalf("members after a reload = %v", got)
	}
	if got := currentChoice(t, "R1Custom"); got != "B · s1" {
		t.Fatalf("choice after a reload = %q", got)
	}
}

// --- review round 2 ---

// Round 2, 1: while the node is down UDP goes DIRECT (the group's first alive member); when the node is back it has no UDP, so
// the group has no UDP choice any more. The association that ran DIRECT is closed and the next datagram is refused.
func TestUDPChoiceGoingToNoneClosesTheAssociation(t *testing.T) {
	echoTCP, _ := echoServer(t)
	target, _ := socksServer(t, echoTCP)
	port := freePort(t) // node A: nothing listens yet
	echoUDP := newUDPEcho(t, "127.0.0.1")
	prof := Profile{Groups: []ProfileGroup{{Name: "R1FB", Type: "fallback", Members: []string{"A", "DIRECT"}, Interval: 3600}}}
	startR1Core(t, socksLink(port, "A"), "IN-USER,com.example.udp,R1FB\nMATCH,DIRECT", prof)
	measure(t, "A")
	evaluateChoices(false)
	ch := cur.Load().exits["R1FB"].(V2X.Chooser)
	if m, _ := ch.Choice(); m != "DIRECT" {
		t.Fatalf("TCP choice %s, want DIRECT while A is down", m)
	}
	app := openUDPFlow(t, udpApp1, 52261, 0)
	app.expectEcho(lo(echoUDP.port), []byte("direct"))
	if n := len(echoUDP.sources()); n != 1 {
		t.Fatalf("%d datagrams at the destination", n)
	}

	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)) // A comes back
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", target))
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	measure(t, "A")
	if m, _ := ch.Choice(); m != "A" {
		t.Fatalf("TCP choice %s, want A", m)
	}
	if _, _, ok := ch.UDPChoice(); ok {
		t.Fatal("A has no UDP and DIRECT is no alternative: the group has no UDP choice")
	}
	evaluateChoices(false)
	app.sendTo(lo(echoUDP.port), []byte("again"))
	app.expectSilence(500 * time.Millisecond)
	if n := len(echoUDP.sources()); n != 1 {
		t.Fatalf("the DIRECT association kept sending (%d at the destination)", n)
	}
}

// Round 2, 2: the stored choice moves only once the update is published; a refused update leaves it where it was.
func TestRefusedUpdateLeavesTheStoredChoice(t *testing.T) {
	srv := newSubServer(t, clashBody(socksYAML("HK 01", 18151), socksYAML("JP 01", 18152)))
	startSubCore(t, Options{ShareLinks: socksLink(18199, "Local"), Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, oneSub("s1", 3600)),
		SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the fetch", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	port, secret := controllerOf()
	selectNode(t, port, secret, SelectGroup, "HK 01 · s1")
	stored := func() string { return storedSelection(t, SelectGroup) }

	srv.set(clashBody(socksYAML("香港 01", 18151), socksYAML("JP 01", 18152)))
	applyFault = func() error { return errors.New("refused") }
	t.Cleanup(func() { applyFault = nil })
	if err := RefreshSubscription("s1"); err == nil {
		t.Fatal("the refused update succeeded")
	}
	if got := stored(); got != "HK 01 · s1" {
		t.Fatalf("stored choice %q after a refused update, want the old one", got)
	}
	if got := currentChoice(t, SelectGroup); got != "HK 01 · s1" {
		t.Fatalf("running choice %q", got)
	}
	applyFault = nil
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != "香港 01 · s1" {
		t.Fatalf("stored choice %q after the update, want the renamed node", got)
	}
}
