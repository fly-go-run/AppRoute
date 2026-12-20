//go:build !approute_no_tailscale

package engine

import (
	"os"
	"strings"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

// A full profile with groups and a subscription, as the app stores it, with the 仅 Tailscale mode on or off.
func tsOnlyProfile(t testing.TB, only bool, forwards ...ProfileForward) string {
	return profileJSON(t, Profile{
		Groups:    []ProfileGroup{{Name: "Streaming", Type: "select", Members: []string{"节点选择", "DIRECT"}}},
		Tailscale: &ProfileTailscale{Enabled: true, Hostname: "approute-mac", Only: only, Forwards: forwards},
	})
}

func TestTailscaleOnlyProfileKeepsOnlyTheTailnet(t *testing.T) {
	p, err := ParseProfile(tsOnlyProfile(t, true, ProfileForward{Port: 7656, Target: "127.0.0.1:7656"}))
	if err != nil {
		t.Fatal(err)
	}
	// Groups and sets go (the subscriptions stay by name, below).
	if len(p.Groups) != 0 || len(p.RuleSets) != 0 || p.Tailscale == nil || len(p.Tailscale.Forwards) != 1 {
		t.Errorf("only profile %+v", p)
	}
	withSub := Profile{Subscriptions: []ProfileSubscription{{ID: "s1", Name: "sub"}}, Tailscale: &ProfileTailscale{Enabled: true, Only: true}}
	if p, err := ParseProfile(profileJSON(t, withSub)); err != nil || len(p.Subscriptions) != 1 {
		t.Errorf("the subscriptions must stay by name for their caches: %v %v", p, err)
	}
	// Off or not enabled: the profile is kept whole.
	p, _ = ParseProfile(tsOnlyProfile(t, false))
	if len(p.Groups) != 1 {
		t.Errorf("full profile %+v", p)
	}
	p, _ = ParseProfile(profileJSON(t, Profile{Groups: []ProfileGroup{{Name: "A", Type: "select", Members: []string{"DIRECT"}}}, Tailscale: &ProfileTailscale{Only: true}}))
	if len(p.Groups) != 1 {
		t.Error("the only flag counted with the switch off")
	}
}

// The core in the 仅 Tailscale mode: no share links needed, no node or group, the tailnet to the node and everything else
// DIRECT whatever the rules say; the mode can be entered and left by an apply and the node is the same object throughout.
func TestTailscaleOnlyMode(t *testing.T) {
	socks, _ := socksServer(t, 0)
	fake := &fakeForwarding{fakeTailscale: fakeTailscale{raw: V2T.Raw{Started: true, BackendState: "Running"}}}
	oldLookup := tailscaleNodeLookup
	t.Cleanup(func() { tailscaleNodeLookup = oldLookup })
	tsStandIn(t, socks, nil)
	tailscaleNodeLookup = oldLookup

	rules := "DOMAIN-SUFFIX,example.com,REJECT\nDOMAIN-SUFFIX,blocked.test,Streaming\nMATCH,节点选择"
	o := Options{HomeDir: t.TempDir(), ShareLinks: "", Rules: rules, ControllerPort: freePort(t), ControllerSecret: "s",
		Profile: tsOnlyProfile(t, true, ProfileForward{Port: 7656, Target: "127.0.0.1:7656"})}
	if _, err := Start(o); err != nil {
		t.Fatalf("start without nodes: %v", err)
	}
	t.Cleanup(Stop)
	_ = fake
	node := tsProxyObject(t)
	if node == nil {
		t.Fatal("no Tailscale outbound")
	}
	if _, _, target := matchRoute(t, "100.101.1.5", nil); target != TailscaleName {
		t.Errorf("the tailnet goes to %s", target)
	}
	for _, host := range []string{"example.com", "blocked.test", "8.8.8.8", "www.apple.com"} {
		if _, _, target := matchRoute(t, host, nil); target != "DIRECT" {
			t.Errorf("%s goes to %s", host, target)
		}
	}
	if len(liveNodes) != 1 || liveNodes[TailscaleName] == nil {
		t.Errorf("exits in the only mode: %d", len(liveNodes))
	}

	// Leave the mode: nodes and rules apply, the node stays.
	if _, err := Apply(testLinks, rules, tsOnlyProfile(t, false, ProfileForward{Port: 7656, Target: "127.0.0.1:7656"})); err != nil {
		t.Fatal(err)
	}
	if tsProxyObject(t) != node {
		t.Error("leaving the only mode replaced the Tailscale node")
	}
	if _, _, target := matchRoute(t, "example.com", nil); target != "REJECT" {
		t.Errorf("the rules are not back: example.com goes to %s", target)
	}
	// Enter it again.
	if _, err := Apply(testLinks, rules, tsOnlyProfile(t, true, ProfileForward{Port: 7656, Target: "127.0.0.1:7656"})); err != nil {
		t.Fatal(err)
	}
	if tsProxyObject(t) != node {
		t.Error("entering the only mode replaced the Tailscale node")
	}
	if _, _, target := matchRoute(t, "example.com", nil); target != "DIRECT" {
		t.Errorf("example.com goes to %s in the only mode", target)
	}
	if !strings.Contains(Status(), `"running":true`) {
		t.Error("core not running")
	}
}

// Entering the mode keeps what the way back needs: the subscription cache and the owner's choice in 节点选择; nothing is
// downloaded while it lasts, and leaving needs no download.
func TestTailscaleOnlyKeepsSubscriptionsAndChoices(t *testing.T) {
	socks, _ := socksServer(t, 0)
	tsStandIn(t, socks, nil)
	echo, _ := echoServer(t)
	nodeA, _ := socksServer(t, echo)
	nodeB, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("S1", nodeA), socksYAML("S2", nodeB)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	prof := func(only bool) string {
		return profileJSON(t, Profile{Subscriptions: []ProfileSubscription{{ID: "s1", Name: "Main", Interval: 3600}},
			Tailscale: &ProfileTailscale{Enabled: true, Hostname: "approute-mac", Only: only}})
	}
	old := subDormantRecheck
	subDormantRecheck = 20 * time.Millisecond
	t.Cleanup(func() { subDormantRecheck = old })
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(echo, "Live"), Rules: "MATCH," + SelectGroup, Profile: prof(false),
		SecretURLs: map[string]string{"s1": srv.url()}})
	waitFor(t, func() bool { return len(cacheOf(home, "s1")) > 0 })
	// The owner's choice, stored the way the controller's PUT stores it.
	vals := copyMap(selections.values)
	vals[SelectGroup] = "S2 · s1"
	if err := selections.commit(vals, func() { cur.Load().exits[SelectGroup].(V2X.Chooser).ForceSet("S2 · s1") }); err != nil {
		t.Fatal(err)
	}
	hits := srv.hits.Load()

	if _, err := ApplyWithSecrets(currentLinks(), "MATCH,"+SelectGroup, prof(true), nil); err != nil {
		t.Fatal(err)
	}
	if cacheOf(home, "s1") == nil {
		t.Fatal("entering the mode deleted the subscription cache")
	}
	time.Sleep(300 * time.Millisecond)
	if srv.hits.Load() != hits {
		t.Error("a subscription was downloaded while the mode is on")
	}
	if _, ok := cur.Load().exits["S1 · s1"]; ok {
		t.Error("a subscription node is built in the mode")
	}
	if _, ok := cur.Load().exits[SelectGroup]; ok {
		t.Error("the standard group is built in the mode")
	}
	// The way back: from the cache, the choice as it was.
	if _, err := ApplyWithSecrets(currentLinks(), "MATCH,"+SelectGroup, prof(false), nil); err != nil {
		t.Fatalf("leaving the mode: %v", err)
	}
	if _, ok := cur.Load().exits["S1 · s1"]; !ok {
		t.Fatal("the subscription nodes did not come back")
	}
	if now := cur.Load().exits[SelectGroup].(V2X.Chooser).Now(); now != "S2 · s1" {
		t.Errorf("the choice in 节点选择 became %q", now)
	}
	if srv.hits.Load() != hits {
		t.Error("leaving the mode downloaded the subscription")
	}
}
