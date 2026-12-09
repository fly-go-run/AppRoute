package engine

import (
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// nodeFixture is three SOCKS5 nodes A, B, C in front of one echo server; relays counts what each node carried to it.
type nodeFixture struct {
	echo   int
	ports  map[string]int
	relays map[string]*atomic.Int32
}

func newNodeFixture(t *testing.T) *nodeFixture {
	t.Helper()
	f := &nodeFixture{ports: map[string]int{}, relays: map[string]*atomic.Int32{}}
	f.echo, _ = echoServer(t)
	for _, name := range []string{"A", "B", "C"} {
		f.ports[name], f.relays[name] = socksServer(t, f.echo)
	}
	return f
}

func (f *nodeFixture) links(names ...string) string {
	out := ""
	for _, n := range names {
		out += socksLink(f.ports[n], n) + "\n"
	}
	return out
}

func selectNodeInGroup(t *testing.T, cport int, secret, name string) {
	t.Helper()
	code, body := controllerDo(t, cport, secret, http.MethodPut, "/proxies/"+url.PathEscape(SelectGroup), `{"name":"`+name+`"}`)
	if code != 204 {
		t.Fatalf("select %s: %d %s", name, code, body)
	}
}

func groupMembers(t *testing.T, name string) []string {
	t.Helper()
	if name == "GLOBAL" {
		return append([]string{}, cur.Load().order...)
	}
	g, ok := cur.Load().exits[name].(V2X.Chooser)
	if !ok {
		t.Fatalf("%q is not a group", name)
	}
	names := []string{}
	for _, p := range g.Members() {
		names = append(names, p.Name())
	}
	return names
}

// expectClosed expects the core to have closed the connection (EOF or reset, not a timeout).
func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("x"))
	buf := make([]byte, 8)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected the connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection was held open instead of closed")
	}
}

func proxyObject(name string) V2X.Exit { return cur.Load().exits[name] }

// Unchanged nodes keep their proxy objects, their open connections and the Selector's choice; a new node is added.
func TestUpdateNodesKeepsUnchangedNodes(t *testing.T) {
	localProbes(t)
	f := newNodeFixture(t)
	cport, secret := startCoreWithLinks(t, f.links("A", "B"), "MATCH,"+SelectGroup)
	selectNodeInGroup(t, cport, secret, "A")

	open := dial(t, "127.0.0.1", f.echo, fooApp)
	expectEcho(t, open)
	if f.relays["A"].Load() != 1 {
		t.Fatalf("the first flow did not go through A")
	}
	a, b, sel, auto := proxyObject("A"), proxyObject("B"), proxyObject(SelectGroup), proxyObject(AutoGroup)

	missing, err := UpdateNodes(f.links("A", "B", "C"))
	if err != nil || len(missing) != 0 {
		t.Fatalf("update: missing=%v err=%v", missing, err)
	}
	if proxyObject("A") != a || proxyObject("B") != b {
		t.Fatal("an unchanged node was recreated")
	}
	if proxyObject("C") == nil {
		t.Fatal("the new node is not registered")
	}
	if proxyObject(SelectGroup) == sel || proxyObject(AutoGroup) == auto {
		t.Fatal("the groups were not rebuilt over the new members")
	}
	if got := groupMembers(t, SelectGroup); !reflect.DeepEqual(got, []string{AutoGroup, "A", "B", "C", "DIRECT"}) {
		t.Fatalf("节点选择 members = %v", got)
	}
	if got := groupMembers(t, AutoGroup); !reflect.DeepEqual(got, []string{"A", "B", "C"}) {
		t.Fatalf("自动选择 members = %v", got)
	}
	if got := selectedNode(t, cport, secret); got != "A" {
		t.Fatalf("selected %q after the update, want A", got)
	}
	// The connection that was open keeps working; a new one goes through the still-selected A.
	expectEcho(t, open)
	expectEcho(t, dial(t, "127.0.0.1", f.echo, fooApp))
	if f.relays["A"].Load() != 2 || f.relays["B"].Load() != 0 || f.relays["C"].Load() != 0 {
		t.Fatalf("relays A=%d B=%d C=%d", f.relays["A"].Load(), f.relays["B"].Load(), f.relays["C"].Load())
	}
	// The new node is selectable and carries traffic.
	selectNodeInGroup(t, cport, secret, "C")
	expectEcho(t, dial(t, "127.0.0.1", f.echo, fooApp))
	if f.relays["C"].Load() != 1 {
		t.Fatal("the new node did not carry the flow")
	}
	if got := controllerStatus(t, cport, "Bearer "+secret); got != 200 {
		t.Fatalf("controller after the update: %d", got)
	}
}

// A node that disappeared is removed once the new rules are in, its connections are closed, and the others' are not.
// A policy that pointed at it is reported missing and routes to REJECT; the Selector falls back to 自动选择.
func TestUpdateNodesRemovesVanishedNodes(t *testing.T) {
	localProbes(t)
	f := newNodeFixture(t)
	rules := policyBlock("IN-USER,com.example.foo,A", "IN-USER,com.example.bar,B") + "MATCH," + SelectGroup
	cport, secret := startCoreWithLinks(t, f.links("A", "B", "C"), rules)
	selectNodeInGroup(t, cport, secret, "B")

	fooConn := dial(t, "127.0.0.1", f.echo, fooApp)
	barConn := dial(t, "127.0.0.1", f.echo, barApp)
	expectEcho(t, fooConn)
	expectEcho(t, barConn)
	a := proxyObject("A")

	missing, err := UpdateNodes(f.links("A", "C"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(missing, []string{"B"}) || !reflect.DeepEqual(MissingTargets(), []string{"B"}) {
		t.Fatalf("missing = %v / %v", missing, MissingTargets())
	}
	if _, ok := cur.Load().exits["B"]; ok {
		t.Fatal("the vanished node is still registered")
	}
	if proxyObject("A") != a {
		t.Fatal("an unchanged node was recreated")
	}
	for _, name := range []string{SelectGroup, AutoGroup, "GLOBAL"} {
		for _, m := range groupMembers(t, name) {
			if m == "B" {
				t.Fatalf("group %s still lists the vanished node", name)
			}
		}
	}
	expectClosed(t, barConn)
	expectEcho(t, fooConn)
	// The policy that named B now rejects (fail closed), it does not fall through to MATCH.
	before := f.relays["A"].Load() + f.relays["B"].Load() + f.relays["C"].Load()
	expectClosed(t, dial(t, "127.0.0.1", f.echo, barApp))
	if after := f.relays["A"].Load() + f.relays["B"].Load() + f.relays["C"].Load(); after != before {
		t.Fatal("a flow of the app whose node vanished reached the destination")
	}
	// The Selector's choice vanished: 自动选择 applies.
	if got := selectedNode(t, cport, secret); got != AutoGroup {
		t.Fatalf("selected %q, want %s", got, AutoGroup)
	}

	// The node comes back: the policy works again (it was only rewritten for the previous node set).
	missing, err = UpdateNodes(f.links("A", "B", "C"))
	if err != nil || len(missing) != 0 || len(MissingTargets()) != 0 {
		t.Fatalf("missing=%v err=%v", missing, err)
	}
	relayedBefore := f.relays["B"].Load()
	expectEcho(t, dial(t, "127.0.0.1", f.echo, barApp))
	if f.relays["B"].Load() != relayedBefore+1 {
		t.Fatal("the re-added node did not carry the flow")
	}
}

// A node whose definition changed gets a new object, and the connections through the old one are closed.
func TestUpdateNodesReplacesChangedNode(t *testing.T) {
	localProbes(t)
	f := newNodeFixture(t)
	startCoreWithLinks(t, f.links("A", "B"), policyBlock("IN-USER,com.example.foo,A", "IN-USER,com.example.bar,B")+"MATCH,DIRECT")
	fooConn := dial(t, "127.0.0.1", f.echo, fooApp)
	barConn := dial(t, "127.0.0.1", f.echo, barApp)
	expectEcho(t, fooConn)
	expectEcho(t, barConn)
	a, b := proxyObject("A"), proxyObject("B")

	// A now points at C's server.
	links := socksLink(f.ports["C"], "A") + "\n" + socksLink(f.ports["B"], "B") + "\n"
	if _, err := UpdateNodes(links); err != nil {
		t.Fatal(err)
	}
	if proxyObject("A") == a || proxyObject("A") == nil {
		t.Fatal("a changed node kept its old object")
	}
	if proxyObject("B") != b {
		t.Fatal("an unchanged node was recreated")
	}
	expectClosed(t, fooConn)
	expectEcho(t, barConn)
	expectEcho(t, dial(t, "127.0.0.1", f.echo, fooApp))
	if f.relays["C"].Load() != 1 {
		t.Fatal("the changed node does not use its new definition")
	}
}

// A bad update (no valid node, not running) changes nothing: objects, groups, rules, connections and the choice stay.
func TestBadUpdateNodesKeepsEverything(t *testing.T) {
	localProbes(t)
	f := newNodeFixture(t)
	rules := policyBlock("IN-USER,com.example.foo,"+SelectGroup+FallbackSuffix, "IN-USER,com.example.bar,B") + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, f.links("A", "B"), rules)
	selectNodeInGroup(t, cport, secret, "B")
	open := dial(t, "127.0.0.1", f.echo, barApp)
	expectEcho(t, open)

	names := func() []string {
		var out []string
		for n := range cur.Load().exits {
			out = append(out, n)
		}
		sort.Strings(out)
		return out
	}
	before := map[string]V2X.Exit{}
	for n, p := range cur.Load().exits {
		before[n] = p
	}
	beforeNames := names()

	for _, bad := range []string{"", "garbage", "# vless://x@y:1\nhttp://example.com"} {
		if _, err := UpdateNodes(bad); err == nil {
			t.Fatalf("update with %q must fail", bad)
		}
	}
	if !reflect.DeepEqual(names(), beforeNames) {
		t.Fatal("a failed update changed the registered proxies")
	}
	for n, p := range cur.Load().exits {
		if before[n] != p {
			t.Fatalf("a failed update replaced %q", n)
		}
	}
	if got := selectedNode(t, cport, secret); got != "B" {
		t.Fatalf("selected %q after failed updates", got)
	}
	expectEcho(t, open)
	expectEcho(t, dial(t, "127.0.0.1", f.echo, barApp))
	if len(MissingTargets()) != 0 {
		t.Fatalf("missing = %v", MissingTargets())
	}

	Stop()
	if _, err := UpdateNodes(f.links("A")); err == nil {
		t.Fatal("update must fail while the core is stopped")
	}
}

// Fallback groups follow the node set: rebuilt over the new 自动选择, dropped when their base node vanished.
func TestUpdateNodesRebuildsFallbackGroups(t *testing.T) {
	localProbes(t)
	f := newNodeFixture(t)
	rules := policyBlock("IN-USER,com.example.foo,A"+FallbackSuffix, "IN-USER,com.example.bar,B"+FallbackSuffix) + "MATCH,DIRECT"
	startCoreWithLinks(t, f.links("A", "B"), rules)
	if !groupExists("A"+FallbackSuffix) || !groupExists("B"+FallbackSuffix) {
		t.Fatal("fallback groups missing after start")
	}
	oldGroup := proxyObject("A" + FallbackSuffix)

	missing, err := UpdateNodes(f.links("A", "C"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(missing, []string{"B"}) {
		t.Fatalf("missing = %v", missing)
	}
	// R1: the app keeps its fallback group, now without the node that left (自动选择, then DIRECT).
	if !groupExists("B"+FallbackSuffix) || !providerExists("B"+FallbackSuffix) {
		t.Fatal("the fallback group of an app whose node vanished is gone")
	}
	if got := groupMembers(t, "B"+FallbackSuffix); strings.Join(got, "|") != AutoGroup+"|DIRECT" {
		t.Fatalf("members of the fallback group of the vanished node = %v", got)
	}
	if !groupExists("A"+FallbackSuffix) || proxyObject("A"+FallbackSuffix) == oldGroup {
		t.Fatal("the surviving fallback group was not rebuilt")
	}
	// Rebuilt over the new 自动选择 object (the old one would be stale), same order.
	fb := proxyObject("A" + FallbackSuffix).(V2X.Chooser)
	members := fb.Members()
	if len(members) != 3 || members[0].Name() != "A" || members[1] != proxyObject(AutoGroup) || members[2].Name() != "DIRECT" {
		t.Fatalf("members = %v", groupMembers(t, "A"+FallbackSuffix))
	}
	if !groupExists("B" + FallbackSuffix) {
		t.Fatal("the other fallback group is gone")
	}
	// The vanished node's (non-strict) app follows the fallback order instead of being blocked; the other app's flow still
	// works through its node.
	expectEcho(t, dial(t, "127.0.0.1", f.echo, barApp))
	expectEcho(t, dial(t, "127.0.0.1", f.echo, fooApp))
	if f.relays["A"].Load() == 0 {
		t.Fatal("the app with the surviving fallback group did not use its node")
	}

	// A later rules reload still finds and keeps the group (state stayed consistent).
	if _, err := Reload(rules); err != nil {
		t.Fatal(err)
	}
	if !groupExists("A" + FallbackSuffix) {
		t.Fatal("reload after the update lost the group")
	}
}
