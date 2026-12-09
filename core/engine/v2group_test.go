package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// V2-R5a (docs/specs/V2-R5-groups.md): select groups served by V2/group; the whole suite runs on them. The tests here
// are the seam's own.

// A replaced group has no provider, hence no mihomo health checker; with the replacement off mihomo's groups keep theirs.
// url-test and fallback groups (R5b) are replaced as select groups are.

// name -> is V2 select, is V2 auto

// The controller shows a V2 group as it showed mihomo's: type, current member, members; PUT stores the choice; an unknown
// member is refused and changes nothing.
func TestV2SelectIsShownAndPickedThroughTheController(t *testing.T) {
	prof := Profile{Groups: []ProfileGroup{{Name: "R5Pick", Type: "select", Members: []string{"A", "B", "DIRECT"}}}}
	port, secret := startR1Core(t, socksLink(freePort(t), "A")+"\n"+socksLink(freePort(t), "B"), "MATCH,R5Pick", prof)
	get := func(path string) map[string]any {
		code, body := controllerDo(t, port, secret, http.MethodGet, path, "")
		if code != 200 {
			t.Fatalf("GET %s: %d %s", path, code, body)
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	selectNode(t, port, secret, "R5Pick", "B")
	one := get("/proxies/R5Pick")
	all := get("/proxies")["proxies"].(map[string]any)
	if !reflect.DeepEqual(one, all["R5Pick"]) {
		t.Errorf("/proxies/R5Pick and its entry in /proxies differ:\n%v\n%v", one, all["R5Pick"])
	}
	if one["now"] != "B" || one["type"] != "selector" || one["name"] != "R5Pick" || !reflect.DeepEqual(one["all"], []any{"A", "B", "DIRECT"}) {
		t.Errorf("group JSON %v", one)
	}
	if storedSelection(t, "R5Pick") != "B" {
		t.Error("the choice was not stored")
	}
	if code, _ := controllerDo(t, port, secret, http.MethodPut, "/proxies/R5Pick", `{"name":"nope"}`); code != 400 {
		t.Errorf("an unknown member answered %d, want 400", code)
	}
	if got := currentChoice(t, "R5Pick"); got != "B" {
		t.Errorf("a refused switch moved the choice to %q", got)
	}
}

// A group delay test and a single-node test write the same member health record.
func TestV2SelectGroupDelayUsesTheMembersOwnHistory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(srv.Close)
	prof := Profile{Groups: []ProfileGroup{{Name: "R5Pick", Type: "select", Members: []string{"Dead", "DIRECT"}}}}
	startR1Core(t, socksLink(freePort(t), "Dead"), "MATCH,R5Pick", prof)
	before := measuredNode(t, "DIRECT").Info().History
	started := time.Now()
	g, ok := cur.Load().exits["R5Pick"].(V2X.Chooser)
	if !ok {
		t.Fatal("R5Pick is not a group")
	}
	delays, err := probeNativeMembers(context.Background(), g.Members(), srv.URL, "")
	if err != nil {
		t.Fatalf("group delay: %v", err)
	}
	if _, ok := delays["DIRECT"]; !ok {
		t.Errorf("DIRECT has no delay in %v", delays)
	}
	if _, ok := delays["Dead"]; ok {
		t.Errorf("a dead node has a delay in %v", delays)
	}
	got := measuredNode(t, "DIRECT").Info().History
	retained := before[max(0, len(before)-9):]
	if len(got) != len(retained)+1 || (len(retained) > 0 && !reflect.DeepEqual(got[:len(got)-1], retained)) || got[len(got)-1].Time.Before(started) {
		t.Errorf("DIRECT history did not append exactly one sample: before %v, after %v", before, got)
	}
	if measuredNode(t, "Dead").Health(srv.URL).Alive {
		t.Error("the failed test did not mark the node dead")
	}
}

// A select group above a racing group: the tunnel's peeked first bytes are written by the race, and the mark that says so
// must reach the tunnel through the V2 group, or the bytes would go twice.
func TestV2SelectOverARacingGroupWritesPeekedBytesOnce(t *testing.T) {
	a, payloadsA := vlessServer(t)
	b, payloadsB := vlessServer(t)
	link := func(port int, name string) string {
		return "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(port) + "?security=none&type=tcp&encryption=none#" + name
	}
	prof := Profile{Groups: []ProfileGroup{{Name: "R5Wrap", Type: "select", Members: []string{AutoGroup}}}}
	autoCheckInterval = 3600
	startR1Core(t, link(a, "A")+"\n"+link(b, "B"), policyBlock("IN-USER,com.example.auto,R5Wrap")+"MATCH,DIRECT", prof)
	echo, _ := echoServer(t)
	for _, name := range []string{"A", "B"} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if _, err := measuredNode(t, name).Probe(ctx, autoTestURL, "204", currentCheckGeneration()); err != nil {
			t.Fatalf("measuring %s: %v", name, err)
		}
		cancel()
	}
	cur.Load().exits[AutoGroup].(V2X.Chooser).ForceSet("")
	conn := dialFrom(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.auto"}, 48140)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("first bytes of the stream")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(msg) {
		t.Fatalf("reply %q err %v", got, err)
	}
	if _, err := conn.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	whole := 0
	for _, p := range append(payloadsA(), payloadsB()...) {
		switch {
		case p == string(msg)+"more":
			whole++
		case strings.Contains(p, "more"):
			t.Errorf("a connection received %q: the follow-up without exactly one copy of the first bytes before it", p)
		}
	}
	if whole != 1 {
		t.Errorf("%d connections carried the whole stream, want 1 (A %q, B %q)", whole, payloadsA(), payloadsB())
	}
}

// The strict rule through two nested select groups, TCP and UDP: DIRECT in the inner group refuses a strict flow at the
// DIRECT dial, a node is fine, and the event names the chain the flow really took.
func TestV2NestedSelectGroupsHoldTheStrictRule(t *testing.T) {
	echo, accepted := echoServer(t)
	echoUDP := newUDPEcho(t, "127.0.0.1")
	node, relayed := socksServer(t, echo)
	udpLess, _ := socksServer(t, 0)
	prof := Profile{Groups: []ProfileGroup{
		{Name: "R5Outer", Type: "select", Members: []string{"R5Inner"}},
		{Name: "R5Inner", Type: "select", Members: []string{"DIRECT", "N", "NoUDP"}},
	}}
	cport, secret := startR1Core(t, socksLink(node, "N")+"\n"+socksLink(udpLess, "NoUDP"),
		policyBlock("IN-USER,com.example.udp,R5Outer")+"MATCH,DIRECT", prof)
	events := collectEvents(t)
	selectNode(t, cport, secret, "R5Inner", "DIRECT")
	id := Identity{Process: "p", User: "com.example.udp"}

	// TCP: strict is refused (nothing reaches the destination), a non-strict flow connects.
	strict := dialFlags(t, "127.0.0.1", echo, id, 48150, FlagStrict)
	_, _ = strict.Write([]byte("x"))
	_ = strict.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(strict)
	ev := events.endWithin(t, 48150, 5*time.Second)
	if ev.Failure != "strict-direct" || accepted.Load() != 0 {
		t.Fatalf("strict TCP through DIRECT: failure %q, %d reached the destination", ev.Failure, accepted.Load())
	}
	if got := fmt.Sprint(ev.Chain); got != "[R5Outer R5Inner DIRECT]" {
		t.Errorf("the refused flow's chain = %s", got)
	}
	plain := dialFlags(t, "127.0.0.1", echo, id, 48151, 0)
	if _, err := tryEcho(plain, 5*time.Second); err != nil {
		t.Fatalf("non-strict TCP through DIRECT: %v", err)
	}

	// UDP: strict is refused at the DIRECT dial, a non-strict datagram goes.
	sflow := openUDPFlow(t, id, 52150, FlagStrict)
	sflow.sendTo(lo(echoUDP.port), []byte("s"))
	if r := sflow.read(3 * time.Second); !r.closed || r.reason != udpCloseUnreachable {
		t.Fatalf("strict UDP reply %+v, want a close with reason unreachable", r)
	}
	if n := len(echoUDP.sources()); n != 0 {
		t.Fatalf("a strict datagram reached the destination (%d)", n)
	}
	pflow := openUDPFlow(t, id, 52151, 0)
	pflow.expectEcho(lo(echoUDP.port), []byte("p"))

	// A node: strict TCP goes through it, with the whole chain on the event.
	selectNode(t, cport, secret, "R5Inner", "N")
	viaNode := dialFlags(t, "127.0.0.1", echo, id, 48152, FlagStrict)
	if _, err := tryEcho(viaNode, 5*time.Second); err != nil {
		t.Fatalf("strict TCP through a node: %v", err)
	}
	if relayed.Load() == 0 {
		t.Error("the node did not carry the flow")
	}
	_ = viaNode.Close()
	evs := events.end(t, 48152)
	if got := fmt.Sprint(evs[len(evs)-1].Chain); got != "[R5Outer R5Inner N]" {
		t.Errorf("chain through the node = %s", got)
	}

	// A node without UDP is unsupported, never DIRECT.
	selectNode(t, cport, secret, "R5Inner", "NoUDP")
	nflow := openUDPFlow(t, id, 52152, 0)
	nflow.sendTo(lo(echoUDP.port), []byte("n"))
	nflow.expectSilence(400 * time.Millisecond)
	nflow.send([]byte{udpControl})
	nevs := events.end(t, 52152)
	if last := nevs[len(nevs)-1]; last.Failure != FailureUDPUnsupported {
		t.Errorf("UDP through a node without UDP: %+v", last)
	}
	if n := len(echoUDP.sources()); n != 1 {
		t.Errorf("%d datagrams reached the destination, want only the non-strict one", n)
	}
}

// An Apply that rebuilds the groups gives the new V2 groups the choices the old ones had, also for a profile group, and
// leaves no provider behind for them; a Stop and Start restores the choices from the stored ones.
func TestV2SelectGroupsKeepChoicesThroughApplyAndRestart(t *testing.T) {
	links := socksLink(freePort(t), "N1") + "\n" + socksLink(freePort(t), "N2")
	prof := Profile{Groups: []ProfileGroup{{Name: "R5Pick", Type: "select", Members: []string{"N1", "N2", "DIRECT"}}}}
	home := testHome(t)
	localProbes(t)
	o := Options{HomeDir: home, ShareLinks: links, Rules: "MATCH,R5Pick", Profile: profileJSON(t, prof)}
	start := func() (int, string) {
		o.ControllerPort, o.ControllerSecret = freePort(t), "test-secret"
		if _, err := Start(o); err != nil {
			t.Fatal(err)
		}
		return o.ControllerPort, o.ControllerSecret
	}
	port, secret := start()
	t.Cleanup(Stop)
	selectNode(t, port, secret, SelectGroup, "N2")
	selectNode(t, port, secret, "R5Pick", "N2")

	more := links + "\n" + socksLink(freePort(t), "N3")
	if _, err := Apply(more, o.Rules, o.Profile); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{SelectGroup, "R5Pick"} {
		if got := currentChoice(t, name); got != "N2" {
			t.Errorf("%s after Apply: %q, want N2", name, got)
		}
		if _, ok := cur.Load().exits[name].(*nativeSelect); !ok {
			t.Errorf("%s is not a native group", name)
		}
	}
	if members := groupMembers(t, "R5Pick"); !reflect.DeepEqual(members, []string{"N1", "N2", "DIRECT"}) {
		t.Errorf("members %v", members)
	}

	// A choice for a member the group no longer has falls back to the first one, as before.
	Stop()
	o.ShareLinks = socksLink(freePort(t), "N1")
	start()
	if got := currentChoice(t, "R5Pick"); got != "N1" {
		t.Errorf("R5Pick after a restart without its stored member: %q, want the first member", got)
	}
	Stop()
	o.ShareLinks = links
	start()
	selectNode(t, o.ControllerPort, o.ControllerSecret, "R5Pick", "N2")
	Stop()
	start()
	if got := currentChoice(t, "R5Pick"); got != "N2" {
		t.Errorf("R5Pick after a restart: %q, want N2", got)
	}
}

// The choices made while AppRoute was off (UX10) reach a V2 group.
func TestV2SelectGroupTakesAPendingSelection(t *testing.T) {
	prof := Profile{Groups: []ProfileGroup{{Name: "R5Pick", Type: "select", Members: []string{"N1", "N2"}}}}
	SetPendingSelections(map[string]string{"R5Pick": "N2"})
	t.Cleanup(func() { SetPendingSelections(nil) })
	startR1Core(t, socksLink(freePort(t), "N1")+"\n"+socksLink(freePort(t), "N2"), "MATCH,R5Pick", prof)
	if got := currentChoice(t, "R5Pick"); got != "N2" {
		t.Errorf("R5Pick = %q, want the pending N2", got)
	}
}
