package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// V2-R5b (docs/specs/V2-R5-groups.md): url-test and fallback groups served by V2/group. The tests here are the seam's own;
// the group tests of the other files (fast failover, strict, UDP, choices, all-dead recheck, network policy) run on V2.

func histLen(n measuredHealth, url string) int {
	return len(n.Info().History)
}

func r5bProfile() Profile {
	return Profile{Groups: []ProfileGroup{
		{Name: "R5Auto", Type: "url-test", Members: []string{"A", "B"}, Interval: 3600},
		{Name: "R5Fall", Type: "fallback", Members: []string{"A", "B", "DIRECT"}, Interval: 3600},
	}}
}

// The controller shows a V2 url-test / fallback group as it showed mihomo's, on either implementation: type, members, current
// member; PUT fixes a member (and stores it), an unknown member is refused and changes nothing.
func TestV2AutoGroupsAreShownAndPickedThroughTheController(t *testing.T) {
	socks, _ := socksServer(t, 0)
	port, secret := startR1Core(t, socksLink(socks, "A")+"\n"+socksLink(socks, "B"), "MATCH,R5Auto", r5bProfile())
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
	all := get("/proxies")["proxies"].(map[string]any)
	for name, wantType := range map[string]string{"R5Auto": "urltest", "R5Fall": "fallback", AutoGroup: "urltest"} {
		one := get("/proxies/" + url.PathEscape(name))
		if !reflect.DeepEqual(one["all"], all[name].(map[string]any)["all"]) || one["type"] != wantType || one["name"] != name {
			t.Errorf("%s: /proxies/%s is %v, its entry in /proxies %v", name, name, one, all[name])
		}
	}
	if got := all["R5Fall"].(map[string]any)["all"]; !reflect.DeepEqual(got, []any{"A", "B", "DIRECT"}) {
		t.Errorf("fallback members %v", got)
	}
	now := func() any { return get("/proxies/R5Auto")["now"] }
	selectNode(t, port, secret, "R5Auto", "B")
	if now() != "B" {
		t.Errorf("after PUT: now %v", now())
	}
	if storedSelection(t, "R5Auto") != "B" {
		t.Error("the pick was not stored")
	}
	if code, _ := controllerDo(t, port, secret, http.MethodPut, "/proxies/R5Auto", `{"name":"nope"}`); code != 400 {
		t.Errorf("an unknown member answered %d, want 400", code)
	}
	if now() != "B" {
		t.Errorf("a refused pick changed the group: %v", now())
	}
	if code, _ := controllerDo(t, port, secret, http.MethodPut, "/proxies/A", `{"name":"B"}`); code != 400 {
		t.Errorf("a pick on a node answered %d, want 400", code)
	}
}

// One health record per node: a background check by the group, the controller's single-node test and the group's delay test all
// write the node's own history (history in /proxies), and the group chooses from it. A manual test does not obey the switch
// that stops the automatic checks.
func TestV2AutoHealthIsOneRecordAndManualTestsIgnoreTheBackgroundSwitch(t *testing.T) {
	socks, _ := socksServer(t, 0)
	port, secret := startR1Core(t, socksLink(socks, "A"), "MATCH,DIRECT", Profile{})
	node := measuredNode(t, "A")
	checks, ok := checkedGroups()[AutoGroup]
	if !ok {
		t.Fatal("自动选择 is not a checked group")
	}
	probeURL := checks.URL()
	waitUntil(t, 3*time.Second, "the start check", func() bool { return histLen(node, probeURL) >= 1 && node.Health(probeURL).Delay != 0xffff })
	time.Sleep(100 * time.Millisecond)
	base := histLen(node, probeURL)

	setBackgroundChecks(false)
	t.Cleanup(func() { setBackgroundChecks(true) })
	checks.CheckFresh() // an automatic check: nothing while the switch is off
	if got := histLen(node, probeURL); got != base {
		t.Fatalf("an automatic check ran with the switch off (%d records, was %d)", got, base)
	}
	// The controller's test of one node is manual: it runs and records.
	code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies/A/delay?timeout=3000&url="+url.QueryEscape(probeURL), "")
	if code != 200 || histLen(node, probeURL) != base+1 {
		t.Fatalf("manual test: %d %s (%d records)", code, body, histLen(node, probeURL))
	}
	if !node.Health(probeURL).Alive || node.Health(probeURL).Delay == 0xffff {
		t.Fatal("the manual test did not leave a delay on the node")
	}
	// The group's own delay test (a manual one too) adds to the same history.
	if _, err := probeNativeMembers(context.Background(), checks.Members(), probeURL, ""); err != nil {
		t.Fatalf("group test: %v", err)
	}
	if got := histLen(node, probeURL); got != base+2 {
		t.Fatalf("history has %d records, want %d: the tests write one place", got, base+2)
	}
}

// A group the apply replaces or the core stops no longer checks: V2's checker is ended with it (mihomo's providers are closed
// the same way).
func TestV2AutoGroupsStopCheckingWhenReplacedOrStopped(t *testing.T) {
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	oldURL, oldInterval := autoTestURL, autoCheckInterval
	t.Cleanup(func() { autoTestURL, autoCheckInterval = oldURL, oldInterval })
	autoTestURL, autoCheckInterval = srv.URL+"/204", 3600
	port := freePort(t)
	socks, _ := socksServer(t, 0)
	if _, err := Start(Options{HomeDir: testHome(t), ShareLinks: socksLink(socks, "A"), Rules: "MATCH,DIRECT", ControllerPort: port, ControllerSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	g, _ := cur.Load().exits[AutoGroup].(*nativeAuto)
	if g == nil {
		t.Fatal("自动选择 is not served by V2")
	}
	waitUntil(t, 3*time.Second, "the group's start check", func() bool { return probes.Load() > 0 })
	// An apply rebuilds the groups: the previous group is ended, the new one starts.
	n := probes.Load()
	if _, err := UpdateNodes(socksLink(socks, "A") + "\n" + socksLink(socks, "B")); err != nil {
		t.Fatal(err)
	}
	liveGroup, _ := cur.Load().exits[AutoGroup].(*nativeAuto)
	if liveGroup == nil || liveGroup == g {
		t.Fatal("the group was not rebuilt")
	}
	waitUntil(t, 3*time.Second, "the new group's start check", func() bool { return probes.Load() > n })
	time.Sleep(100 * time.Millisecond)
	n = probes.Load()
	g.CheckFresh()
	if probes.Load() != n {
		t.Fatal("a group the apply replaced still measures")
	}
	liveGroup.CheckFresh()
	if probes.Load() == n {
		t.Fatal("the group that is in use does not measure")
	}
	// Stop ends the current one.
	Stop()
	time.Sleep(100 * time.Millisecond)
	n = probes.Load()
	liveGroup.CheckFresh()
	if probes.Load() != n {
		t.Fatal("a group of a stopped core still measures")
	}
}

// A V2 group that moved its own choice after a check says so (reason Auto): the connections through the member it left are
// closed at once, without waiting for the watch's next tick; the same notice in the offline window waits for the network, as
// the watch does, and a manual one never does.
func TestV2AutoCheckMovingTheChoiceClosesWithoutTheWatchTickAndWaitsForTheNetwork(t *testing.T) {
	echo, _ := echoServer(t)
	n1, kill1 := killableNode(t, echo)
	n2, _ := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "R1FB", Type: "fallback", Members: []string{"N1", "N2"}, Interval: 3600}}}
	startR1Core(t, socksLink(n1, "N1")+"\n"+socksLink(n2, "N2"), "IN-USER,com.example.foo,R1FB\nMATCH,DIRECT", prof)
	stopRecheckWatch() // from here only the group's own notice can cut a connection
	conn := dialFrom(t, "127.0.0.1", echo, r1Foo, 42901)
	expectAlive(t, conn)
	waitMeasured(t, "N1", "N2")
	group := checkedGroups()["R1FB"]

	// Offline window: the notice is held back (the check itself would not run, so measure by hand and notify).
	network.mu.Lock()
	network.state = NetOffline
	network.mu.Unlock()
	kill1()
	measure(t, "N1")
	kickChoices(false)
	time.Sleep(200 * time.Millisecond)
	expectAlive(t, conn)
	network.mu.Lock()
	network.state = NetOnline
	network.mu.Unlock()

	// Online, a finished check that moves the choice cuts the connection through N1 by itself.
	group.CheckFresh()
	expectCutWithin(t, conn, 3*time.Second)
	expectAlive(t, dialFrom(t, "127.0.0.1", echo, r1Foo, 42902))
}

func expectCutWithin(t *testing.T, conn net.Conn, within time.Duration) {
	t.Helper()
	waitUntil(t, within, "the connection to be cut", func() bool {
		_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = conn.Write([]byte("x"))
		_, err := conn.Read(make([]byte, 8))
		if err == nil {
			return false
		}
		ne, timeout := err.(net.Error)
		return !(timeout && ne.Timeout())
	})
}
