package engine

import (
	"context"
	"encoding/json"
	"errors"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// oneSet is the usual fixture: a domain set "a" served by a local server (interval seconds), bundled in a snapshot.
type oneSet struct {
	srv  *setServer
	set  snapSet
	snap string
}

func newOneSet(t *testing.T, interval int, domain string) *oneSet {
	t.Helper()
	srv := newSetServer(t)
	s := snapSet{name: "a", url: srv.URL + "/a.mrs", behavior: "domain", format: "mrs", interval: interval, content: mrsBytes(t, V2S.Domain, "+."+domain)}
	return &oneSet{srv: srv, set: s, snap: writeSnapshot(t, s)}
}

func apply(t *testing.T, links, rules string, p Profile) (ApplyResult, error) {
	t.Helper()
	return Apply(links, rules, profileJSON(t, p))
}

func currentLinks() string { mu.Lock(); defer mu.Unlock(); return current.ShareLinks }

func ruleSetStatus(t *testing.T, name string) RuleSetStatus {
	t.Helper()
	var st struct {
		RuleSets []RuleSetStatus `json:"ruleSets"`
	}
	if err := json.Unmarshal([]byte(Status()), &st); err != nil {
		t.Fatal(err)
	}
	for _, s := range st.RuleSets {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no status for rule set %q in %s", name, Status())
	return RuleSetStatus{}
}

// --- snapshot and cache ---

// A first start with no network and no cache: the bundled snapshot is used, nothing is downloaded before start returns
// (the server would answer 404 anyway), and the set is not empty.
func TestStartWithoutNetworkUsesSnapshot(t *testing.T) {
	o := newOneSet(t, 3600, "a.example")
	home := testHome(t)
	startProfile(t, Options{HomeDir: home, Rules: "RULE-SET,a,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}), SnapshotDir: o.snap})
	if n := o.srv.totalHits(); n != 0 {
		t.Fatalf("%d downloads were attempted before start returned", n)
	}
	if _, payload, target := matchRoute(t, "www.a.example", nil); payload != "a" || target != "DIRECT" {
		t.Fatalf("route = %q %q", payload, target)
	}
	if st := ruleSetStatus(t, "a"); st.Entries != 1 || st.Error != "" || st.UpdatedAt == 0 {
		t.Fatalf("status = %+v", st)
	}
	def := ruleSetDef{Name: "a", URL: o.set.url, Behavior: "domain", Format: "mrs"}
	if _, err := os.Stat(cachePath(home, def)); err != nil {
		t.Fatalf("the cache file was not seeded: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := o.srv.totalHits(); n != 0 {
		t.Fatalf("%d downloads shortly after start (a fresh snapshot needs none)", n)
	}
}

// A snapshot older than the set's interval is seeded with its own modification time, so the set refreshes right after
// start instead of staying on an old snapshot for another interval.
func TestOldSnapshotRefreshesRightAfterStart(t *testing.T) {
	o := newOneSet(t, 3600, "a.example")
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(o.snap, "set0.mrs"), old, old); err != nil {
		t.Fatal(err)
	}
	o.srv.set("/a.mrs", mrsBytes(t, V2S.Domain, "+.newer.example"))
	startProfile(t, Options{Rules: "RULE-SET,a,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}), SnapshotDir: o.snap})
	// Usable at once (from the snapshot), then replaced by the download.
	waitUntil(t, 10*time.Second, "the stale snapshot to be refreshed", func() bool {
		_, payload, _ := matchRoute(t, "www.newer.example", nil)
		return payload == "a"
	})
	if _, payload, _ := matchRoute(t, "www.a.example", nil); payload != "" {
		t.Errorf("the old snapshot content is still matched after the refresh")
	}
}

func TestCorruptCacheFallsBackToSnapshot(t *testing.T) {
	o := newOneSet(t, 3600, "a.example")
	home := testHome(t)
	opts := Options{HomeDir: home, Rules: "RULE-SET,a,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}), SnapshotDir: o.snap}
	startProfile(t, opts)
	Stop()
	def := ruleSetDef{Name: "a", URL: o.set.url, Behavior: "domain", Format: "mrs"}
	path := cachePath(home, def)
	for name, garbage := range map[string][]byte{"garbage": []byte("this is not a rule set"), "empty": nil, "truncated": o.set.content[:len(o.set.content)/2]} {
		if err := os.WriteFile(path, garbage, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Start(startOptions(t, opts)); err != nil {
			t.Fatalf("%s cache: start failed: %v", name, err)
		}
		if _, payload, _ := matchRoute(t, "www.a.example", nil); payload != "a" {
			t.Errorf("%s cache: the set is empty after start", name)
		}
		if err := checkRuleSetFile(path, ruleSetDefFor(def, path)); err != nil {
			t.Errorf("%s cache: not repaired: %v", name, err)
		}
		Stop()
	}
	if n := o.srv.totalHits(); n != 0 {
		t.Fatalf("%d downloads: a corrupt cache must be repaired from the snapshot, not the network", n)
	}
}

func ruleSetDefFor(d ruleSetDef, path string) ruleSetDef { d.path = path; return d }

func startOptions(t *testing.T, o Options) Options {
	t.Helper()
	o.ControllerPort, o.ControllerSecret = freePort(t), "test-secret"
	if o.ShareLinks == "" {
		nodePort, _ := socksServer(t, 0)
		o.ShareLinks = socksLink(nodePort, "Live")
	}
	return o
}

// A set whose URL changed never loads the old source's data; without data of its own (not built in) it is refused.
func TestChangedURLDoesNotLoadOldData(t *testing.T) {
	srv := newSetServer(t)
	first := snapSet{name: "x", url: srv.URL + "/old.mrs", behavior: "domain", format: "mrs", interval: 3600, content: mrsBytes(t, V2S.Domain, "+.old.example")}
	second := snapSet{name: "x", url: srv.URL + "/new.mrs", behavior: "domain", format: "mrs", interval: 3600, content: mrsBytes(t, V2S.Domain, "+.new.example")}
	third := snapSet{name: "x", url: srv.URL + "/elsewhere.mrs?token=hunter2", behavior: "domain", format: "mrs", interval: 3600}
	snap := writeSnapshot(t, first, second)
	rules := "RULE-SET,x,DIRECT\nMATCH," + SelectGroup
	startProfile(t, Options{Rules: rules, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{first.ruleSet()}}), SnapshotDir: snap})
	if _, payload, _ := matchRoute(t, "www.old.example", nil); payload != "x" {
		t.Fatal("the first source is not loaded")
	}

	// Same name, built-in URL: the new source's data, not the old.
	if _, err := Apply(currentLinks(), rules, profileJSON(t, Profile{RuleSets: []ProfileRuleSet{second.ruleSet()}})); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, payload, _ := matchRoute(t, "www.old.example", nil); payload != "" {
		t.Error("the old source's data is still matched")
	}
	if _, payload, _ := matchRoute(t, "www.new.example", nil); payload != "x" {
		t.Error("the new source's data is not loaded")
	}

	// A URL with no local data (not built in) and nothing to download there (IMP1: Apply fetches a set it has no data for
	// first, and this server answers 404): refused, redacted, and the running version stays.
	_, err := Apply(currentLinks(), rules, profileJSON(t, Profile{RuleSets: []ProfileRuleSet{third.ruleSet()}}))
	if err == nil || !strings.Contains(err.Error(), `rule set "x"`) {
		t.Fatalf("err = %v, want a refusal naming the set", err)
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "elsewhere") {
		t.Errorf("the error quotes the URL: %v", err)
	}
	if _, payload, _ := matchRoute(t, "www.new.example", nil); payload != "x" {
		t.Error("a refused apply changed the running rule set")
	}
	// The same at start: no old data for a changed URL.
	Stop()
	opts := startOptions(t, Options{HomeDir: testHome(t), Rules: rules, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{third.ruleSet()}}), SnapshotDir: snap})
	if _, err := Start(opts); !errors.Is(err, ErrNoRuleSetData) {
		t.Fatalf("start with an unusable set: %v", err)
	}
	if got := Status(); !strings.Contains(got, `"running":false`) || strings.Contains(got, "hunter2") {
		t.Errorf("status = %s", got)
	}
}

// A refresh that fails (server error, then garbage) keeps the running set; the next good one replaces it.
func TestFailedRefreshKeepsTheOldSet(t *testing.T) {
	o := newOneSet(t, 1, "v1.example")
	o.srv.fail("/a.mrs", http.StatusInternalServerError)
	startProfile(t, Options{Rules: "RULE-SET,a,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}), SnapshotDir: o.snap})

	waitUntil(t, 10*time.Second, "a failed refresh", func() bool { return o.srv.hitCount("/a.mrs") >= 2 && ruleSetStatus(t, "a").Error == "download" })
	if _, payload, _ := matchRoute(t, "www.v1.example", nil); payload != "a" {
		t.Fatal("a failed refresh emptied the set")
	}
	if st := ruleSetStatus(t, "a"); st.Entries != 1 {
		t.Fatalf("status after a failed download = %+v", st)
	}

	o.srv.set("/a.mrs", []byte("200 but not a rule set"))
	waitUntil(t, 10*time.Second, "a refresh with unparsable content", func() bool { return ruleSetStatus(t, "a").Error == "parse" })
	if _, payload, _ := matchRoute(t, "www.v1.example", nil); payload != "a" {
		t.Fatal("an unparsable refresh emptied the set")
	}

	o.srv.set("/a.mrs", mrsBytes(t, V2S.Domain, "+.v2.example"))
	waitUntil(t, 10*time.Second, "a good refresh", func() bool {
		_, payload, _ := matchRoute(t, "www.v2.example", nil)
		return payload == "a"
	})
	if st := ruleSetStatus(t, "a"); st.Error != "" || st.Entries != 1 {
		t.Fatalf("status after the good refresh = %+v", st)
	}
	if _, payload, _ := matchRoute(t, "www.v1.example", nil); payload != "" {
		t.Error("the replaced content is still matched")
	}
}

// --- Apply ---

// Repeated Apply with the same set starts no second update loop: the provider is the same object, and the server sees
// about one request per interval, not one per Apply.
func TestRepeatedApplyStartsNoSecondUpdateLoop(t *testing.T) {
	o := newOneSet(t, 1, "a.example")
	o.srv.set("/a.mrs", o.set.content)
	prof := Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}
	startProfile(t, Options{Rules: "RULE-SET,a,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, prof), SnapshotDir: o.snap})
	provider := currentRuleSets()["a"]
	groupBefore := proxyObject(SelectGroup)
	for i := 0; i < 8; i++ {
		rules := "RULE-SET,a,DIRECT\n# round " + string(rune('a'+i)) + "\nMATCH," + SelectGroup
		if _, err := apply(t, currentLinks(), rules, prof); err != nil {
			t.Fatal(err)
		}
	}
	if currentRuleSets()["a"] != provider {
		t.Fatal("an unchanged rule set was rebuilt")
	}
	if proxyObject(SelectGroup) != groupBefore {
		t.Fatal("a rules-only apply rebuilt the groups")
	}
	start := o.srv.hitCount("/a.mrs")
	time.Sleep(3500 * time.Millisecond)
	// One loop at a 1 s interval: 3 or 4 requests. Nine loops would be three times that.
	if n := o.srv.hitCount("/a.mrs") - start; n > 6 {
		t.Fatalf("%d refreshes in 3.5 s at a 1 s interval: more than one update loop", n)
	}
}

// A retired provider is closed (its loop stops) and so is one removed from the profile; the new definition runs.
func TestApplyRetiresProviders(t *testing.T) {
	o := newOneSet(t, 1, "a.example")
	o.srv.set("/a.mrs", o.set.content)
	prof := Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}
	rules := "RULE-SET,a,DIRECT\nMATCH," + SelectGroup
	startProfile(t, Options{Rules: rules, Profile: profileJSON(t, prof), SnapshotDir: o.snap})
	waitUntil(t, 10*time.Second, "the 1 s refresh loop", func() bool { return o.srv.hitCount("/a.mrs") >= 2 })
	old := currentRuleSets()["a"]

	// Same name, longer interval: a new definition, a new provider; the old loop stops.
	longer := o.set
	longer.interval = 3600
	res, err := apply(t, currentLinks(), rules, Profile{RuleSets: []ProfileRuleSet{longer.ruleSet()}})
	if err != nil || len(res.RuleSets) != 1 || res.RuleSets[0].Entries != 1 {
		t.Fatalf("apply: %+v %v", res, err)
	}
	if currentRuleSets()["a"] == old {
		t.Fatal("a changed definition kept the old provider")
	}
	time.Sleep(300 * time.Millisecond)
	settled := o.srv.hitCount("/a.mrs")
	time.Sleep(2500 * time.Millisecond)
	if n := o.srv.hitCount("/a.mrs"); n != settled {
		t.Fatalf("the retired provider kept refreshing (%d -> %d requests)", settled, n)
	}

	// Removing the set closes its provider too, and a rule that named it is refused.
	if _, err := apply(t, currentLinks(), rules, Profile{}); err == nil {
		t.Fatal("a rule naming a removed set was accepted")
	}
	if _, payload, _ := matchRoute(t, "www.a.example", nil); payload != "a" {
		t.Fatal("a refused apply changed the running rules")
	}
	if _, err := apply(t, currentLinks(), "MATCH,"+SelectGroup, Profile{}); err != nil {
		t.Fatal(err)
	}
	if len(currentRuleSets()) != 0 {
		t.Fatalf("providers after removing the set: %v", currentRuleSets())
	}
}

// A candidate that fails keeps the running version, and its providers never start: nothing is requested for them.
func TestFailedApplyKeepsRunningAndStartsNothing(t *testing.T) {
	o := newOneSet(t, 3600, "a.example")
	prof := Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}
	rules := "RULE-SET,a,DIRECT\nMATCH," + SelectGroup
	startProfile(t, Options{Rules: rules, Profile: profileJSON(t, prof), SnapshotDir: o.snap})
	provider, group := currentRuleSets()["a"], proxyObject(SelectGroup)
	missingData := snapSet{name: "b", url: o.srv.URL + "/b.mrs?token=hunter2", behavior: "domain", format: "mrs", interval: 1}
	bad := map[string]struct {
		rules   string
		profile string
	}{
		"profile json":      {rules, `{"version":`},
		"unknown set":       {"RULE-SET,nope,DIRECT\nMATCH," + SelectGroup, profileJSON(t, prof)},
		"invalid rule":      {"NOT-A-RULE,hunter2,DIRECT", profileJSON(t, prof)},
		"set without data":  {rules, profileJSON(t, Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet(), missingData.ruleSet()}})},
		"list format":       {rules, profileJSON(t, Profile{RuleSets: []ProfileRuleSet{{Name: "l", URL: "https://x.example/l.txt", Behavior: "domain", Format: "list"}}})},
		"rule on bad group": {"IN-USER,x,Gone\nMATCH,Gone", profileJSON(t, prof)},
	}
	for name, c := range bad {
		_, err := Apply(currentLinks(), c.rules, c.profile)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
	if currentRuleSets()["a"] != provider || proxyObject(SelectGroup) != group || len(currentRuleSets()) != 1 {
		t.Fatal("a failed apply changed the running version")
	}
	if _, payload, _ := matchRoute(t, "www.a.example", nil); payload != "a" {
		t.Fatal("the running rules changed")
	}
	// Apply fetches a set it has no data for once, before anything else (IMP1; the 404 refuses the candidate): a provider
	// that had started would ask again at its 1 s interval.
	asked := o.srv.hitCount("/b.mrs")
	time.Sleep(1500 * time.Millisecond)
	if n := o.srv.hitCount("/b.mrs"); n != asked || asked > 1 {
		t.Fatalf("a rejected candidate's provider requested its set again (%d after the apply, %d later)", asked, n)
	}
}

// Rules-only keeps groups and providers; a node change rebuilds the groups and keeps the providers and the unchanged
// nodes; adding a set to the profile keeps the groups and the existing provider.
func TestApplyKeepsAndRebuilds(t *testing.T) {
	srv := newSetServer(t)
	a := snapSet{name: "a", url: srv.URL + "/a.mrs", behavior: "domain", format: "mrs", interval: 3600, content: mrsBytes(t, V2S.Domain, "+.a.example")}
	b := snapSet{name: "b", url: srv.URL + "/b.mrs", behavior: "domain", format: "mrs", interval: 3600, content: mrsBytes(t, V2S.Domain, "+.b.example")}
	snap := writeSnapshot(t, a, b)
	n1, _ := socksServer(t, 0)
	n2, _ := socksServer(t, 0)
	links2 := socksLink(n1, "HK one") + "\n" + socksLink(n2, "JP two")
	links3 := links2 + "\n" + socksLink(freePort(t), "HK three") // never dialled
	prof := Profile{
		Groups:   []ProfileGroup{{Name: "KeepHK", Type: groupTypeURLTest, Filter: "HK"}, {Name: "KeepPick", Type: groupTypeSelect, Members: []string{SelectGroup, "KeepHK"}, Initial: SelectGroup}},
		RuleSets: []ProfileRuleSet{a.ruleSet()},
	}
	rules := "RULE-SET,a,KeepPick\nMATCH," + SelectGroup
	startProfile(t, Options{ShareLinks: links2, Rules: rules, Profile: profileJSON(t, prof), SnapshotDir: snap})
	pick, hk, node, prov := proxyObject("KeepPick"), proxyObject("KeepHK"), proxyObject("HK one"), currentRuleSets()["a"]
	if got := groupMembers(t, "KeepHK"); !reflect.DeepEqual(got, []string{"HK one"}) {
		t.Fatalf("KeepHK = %v", got)
	}

	// Rules only.
	res, err := apply(t, links2, rules+"\n# changed", prof)
	if err != nil || proxyObject("KeepPick") != pick || proxyObject("KeepHK") != hk || currentRuleSets()["a"] != prov {
		t.Fatalf("rules-only apply rebuilt something (err %v)", err)
	}
	if len(res.MissingTargets) != 0 || res.DNSAtNextStart || len(res.RuleSets) != 1 || res.RuleSets[0].Name != "a" {
		t.Fatalf("result = %+v", res)
	}

	// A new node that matches a region: groups rebuilt over it, the unchanged node and the provider kept.
	if _, err := apply(t, links3, rules, prof); err != nil {
		t.Fatal(err)
	}
	if proxyObject("KeepPick") == pick || proxyObject("KeepHK") == hk {
		t.Fatal("the groups were not rebuilt over the new node")
	}
	if proxyObject("HK one") != node || currentRuleSets()["a"] != prov {
		t.Fatal("an unchanged node or provider was recreated")
	}
	if got := groupMembers(t, "KeepHK"); !reflect.DeepEqual(got, []string{"HK one", "HK three"}) {
		t.Fatalf("KeepHK = %v", got)
	}

	// A set added to the profile: the groups are the same configuration (no rebuild after the update group exists),
	// the existing provider stays, the new one is running.
	pick, hk = proxyObject("KeepPick"), proxyObject("KeepHK")
	prof2 := prof
	prof2.RuleSets = []ProfileRuleSet{a.ruleSet(), b.ruleSet()}
	res, err = apply(t, links3, "RULE-SET,a,KeepPick\nRULE-SET,b,DIRECT\nMATCH,"+SelectGroup, prof2)
	if err != nil || len(res.RuleSets) != 2 {
		t.Fatalf("apply: %+v %v", res, err)
	}
	if currentRuleSets()["a"] != prov {
		t.Fatal("the existing provider was replaced when a set was added")
	}
	if _, payload, target := matchRoute(t, "www.b.example", nil); payload != "b" || target != "DIRECT" {
		t.Fatalf("the new set does not route: %q %q", payload, target)
	}
	// Adding the second set was the first with rule sets plus the update group... already present: groups unchanged.
	if proxyObject("KeepPick") != pick || proxyObject("KeepHK") != hk {
		t.Fatal("adding a set rebuilt the groups")
	}
}

// A nested select keeps its choice across a node change; an invalid choice falls back to the initial one, which is
// also written to mihomo's cache file; a stored choice beats the initial at start.
func TestNestedSelectKeepsItsChoice(t *testing.T) {
	n1, _ := socksServer(t, 0)
	n2, _ := socksServer(t, 0)
	hk := socksLink(n1, "HK one")
	jp := socksLink(n2, "JP two")
	prof := Profile{Groups: []ProfileGroup{
		{Name: "NestR", Type: groupTypeURLTest, Filter: "HK"},
		{Name: "NestG", Type: groupTypeSelect, Members: []string{SelectGroup, "NestR"}, Initial: SelectGroup},
	}}
	startProfile(t, Options{ShareLinks: hk + "\n" + jp, Rules: "MATCH,NestG", Profile: profileJSON(t, prof)})
	// No stored choice: the initial one is applied and persisted.
	if got := storedSelection(t, "NestG"); got != SelectGroup {
		t.Fatalf("stored choice after the first start = %q, want the initial %q", got, SelectGroup)
	}
	port, secret := currentControllerPort(), "test-secret"
	selectNode(t, port, secret, "NestG", "NestR")
	nowOf := func() string { return currentChoice(t, "NestG") }
	if nowOf() != "NestR" {
		t.Fatalf("Now = %q", nowOf())
	}

	// A node change rebuilds the groups and keeps the choice.
	if _, err := apply(t, hk+"\n"+jp+"\n"+socksLink(freePort(t), "HK three"), "MATCH,NestG", prof); err != nil {
		t.Fatal(err)
	}
	if nowOf() != "NestR" {
		t.Fatalf("the choice was lost across a node change: %q", nowOf())
	}
	// The region loses its last node: it is hollow and gone from the select's list, the choice falls to the initial
	// one and is persisted.
	if _, err := apply(t, jp, "MATCH,NestG", prof); err != nil {
		t.Fatal(err)
	}
	if got := groupMembers(t, "NestG"); !reflect.DeepEqual(got, []string{SelectGroup}) {
		t.Fatalf("NestG = %v", got)
	}
	if nowOf() != SelectGroup || storedSelection(t, "NestG") != SelectGroup {
		t.Fatalf("Now = %q stored %q, want the initial choice", nowOf(), storedSelection(t, "NestG"))
	}
	// The region comes back; choose it, restart: the stored choice beats the initial one.
	if _, err := apply(t, hk+"\n"+jp, "MATCH,NestG", prof); err != nil {
		t.Fatal(err)
	}
	selectNode(t, port, secret, "NestG", "NestR")
	Stop()
	opts := startOptions(t, Options{HomeDir: testHome(t), ShareLinks: hk + "\n" + jp, Rules: "MATCH,NestG", Profile: profileJSON(t, prof)})
	localProbes(t)
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if nowOf() != "NestR" {
		t.Fatalf("after a restart Now = %q, want the stored NestR (not the initial)", nowOf())
	}
}

func currentControllerPort() int { mu.Lock(); defer mu.Unlock(); return current.ControllerPort }

// A group with a bad regex and one with no node are empty and hidden, nothing panics, a rule or app policy pointed at
// them is blocked, and they are reported.
func TestBadAndEmptyGroupsBlockAndAreReported(t *testing.T) {
	echo, accepted := echoServer(t)
	prof := Profile{Groups: []ProfileGroup{
		{Name: "BadRe", Type: groupTypeURLTest, Filter: "(["},
		{Name: "NoNode", Type: groupTypeFallback, Filter: "Nowhere"},
		{Name: "Menu", Type: groupTypeSelect, Members: []string{"BadRe", "NoNode", SelectGroup}},
		{Name: "ToDirect", Type: groupTypeSelect, Members: []string{"DIRECT"}, Initial: "DIRECT"},
	}}
	rules := policyBlock("IN-USER,com.example.bad,BadRe", "IN-USER,com.example.none,NoNode", "IN-USER,com.example.strict,ToDirect") + "MATCH,DIRECT"
	port, secret := startProfile(t, Options{Rules: rules, Profile: profileJSON(t, prof)})
	events := collectEvents(t)

	if got := MissingTargets(); len(got) != 0 {
		t.Fatalf("profile groups are valid policy targets, missing = %v", got)
	}
	if got := groupMembers(t, "Menu"); !reflect.DeepEqual(got, []string{SelectGroup}) {
		t.Fatalf("Menu = %v", got)
	}
	var st struct {
		Issues []GroupIssue `json:"groupIssues"`
	}
	_ = json.Unmarshal([]byte(Status()), &st)
	if !reflect.DeepEqual(st.Issues, []GroupIssue{{"BadRe", "bad-filter"}, {"NoNode", "no-match"}}) {
		t.Fatalf("issues = %v (status %s)", st.Issues, Status())
	}
	for _, name := range []string{"BadRe", "NoNode"} {
		code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies/"+url.PathEscape(name), "")
		var v struct {
			Hidden bool `json:"hidden"`
		}
		if code != 200 || json.Unmarshal(body, &v) != nil || !v.Hidden {
			t.Errorf("%s: %d %s, want a hidden group", name, code, body)
		}
	}

	// Blocked without the strict flag too: the group's only member is REJECT, never DIRECT.
	for i, user := range []string{"com.example.bad", "com.example.none"} {
		ev := endOf(t, events, "127.0.0.1", echo, Identity{Process: "p", User: user}, uint16(49100+i))
		if ev.Failure != "rejected" || chainLast(ev) != "REJECT" {
			t.Errorf("%s: failure %q chain %v, want rejected on REJECT", user, ev.Failure, ev.Chain)
		}
	}
	// A strict app whose group resolves to DIRECT is blocked by the DIRECT adapter (K2).
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.strict"}, 49110, FlagStrict)
	_, _ = conn.Write([]byte("x"))
	if ev := events.endWithin(t, 49110, 8*time.Second); ev.Failure != "strict-direct" {
		t.Errorf("strict flow on a DIRECT group: failure %q", ev.Failure)
	}
	// And a strict app on a hollow group is rejected.
	conn = dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.bad"}, 49111, FlagStrict)
	_, _ = conn.Write([]byte("x"))
	if ev := events.endWithin(t, 49111, 8*time.Second); ev.Failure != "rejected" {
		t.Errorf("strict flow on a hollow group: failure %q", ev.Failure)
	}
	if accepted.Load() != 0 {
		t.Fatalf("%d flows reached the destination", accepted.Load())
	}
}

// systemDNSDomains apply at start; a change through Apply is reported, not applied.
func TestSystemDNSDomainsApplyAtNextStart(t *testing.T) {
	prof := Profile{SystemDNSDomains: []string{"+.apple.com"}}
	startProfile(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, prof)})
	if strings.Contains(Status(), "dnsAtNextStart") {
		t.Fatalf("status = %s", Status())
	}
	res, err := apply(t, currentLinks(), "MATCH,DIRECT", prof)
	if err != nil || res.DNSAtNextStart {
		t.Fatalf("unchanged: %+v %v", res, err)
	}
	prof.SystemDNSDomains = []string{"+.apple.com", "+.icloud.com"}
	res, err = apply(t, currentLinks(), "MATCH,DIRECT", prof)
	if err != nil || !res.DNSAtNextStart || !strings.Contains(Status(), `"dnsAtNextStart":true`) {
		t.Fatalf("changed: %+v %v status %s", res, err, Status())
	}
	// The next start picks it up.
	Stop()
	if _, err := Start(startOptions(t, Options{HomeDir: testHome(t), Rules: "MATCH,DIRECT", Profile: profileJSON(t, prof)})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if strings.Contains(Status(), "dnsAtNextStart") {
		t.Fatalf("status after the restart = %s", Status())
	}
}

// --- logs ---

// The fetcher's error log names scheme and host only: a rule-set URL may carry a token in its path or query.
func TestFetcherLogNeverContainsURLPathOrQuery(t *testing.T) {
	dead := freePort(t) // refused: every refresh fails with a transport error that quotes the URL
	secretURL := "http://127.0.0.1:" + strconv.Itoa(dead) + "/rules/secret-path-xyz/list.mrs?token=hunter2"
	s := snapSet{name: "tok", url: secretURL, behavior: "domain", format: "mrs", interval: 1, content: mrsBytes(t, V2S.Domain, "+.tok.example")}
	snap := writeSnapshot(t, s)
	prof := Profile{RuleSets: []ProfileRuleSet{s.ruleSet()}}
	var startErr error
	logged := captureLog(t, func() {
		localProbes(t)
		nodePort, _ := socksServer(t, 0)
		_, startErr = Start(Options{HomeDir: testHome(t), ShareLinks: socksLink(nodePort, "Live"), Rules: "RULE-SET,tok,DIRECT\nMATCH,DIRECT", Profile: profileJSON(t, prof), SnapshotDir: snap, ControllerPort: freePort(t), ControllerSecret: "x"})
		if startErr == nil {
			waitUntil(t, 10*time.Second, "a failed refresh", func() bool { return ruleSetStatus(t, "tok").Error == "download" })
		}
	})
	t.Cleanup(Stop)
	if startErr != nil {
		t.Fatal(startErr)
	}
	if st := ruleSetStatus(t, "tok"); st.Error != "download" {
		t.Fatalf("no failed refresh observed: %+v", st)
	}
	for _, leak := range []string{"secret-path-xyz", "hunter2", "list.mrs", "token="} {
		if strings.Contains(logged, leak) {
			t.Errorf("the log contains %q:\n%s", leak, logged)
		}
	}
	if st := Status(); strings.Contains(st, "secret") || strings.Contains(st, "hunter2") || strings.Contains(st, "127.0.0.1") {
		t.Errorf("status = %s", st)
	}
}

// --- speed ---

// The in-memory match of an unmatched domain against the default's sets stays under 10 microseconds (the benchmark
// above reports the number; this guards it). The final resolving CN-IP set is not measured: it does a DNS lookup by design.
func TestUnmatchedDomainMatchIsFast(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	profileText, rulesText := readDefaultProfile(t)
	startProfile(t, Options{Rules: rulesText, Profile: profileText, SnapshotDir: freshCopy(t, committedSnapshot)})
	res := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			matchRoute(b, "unmatched-site-12345.org", nil)
		}
	})
	t.Logf("unmatched domain: %v per match over %d rules", time.Duration(res.NsPerOp()), len(cur.Load().rules))
	if res.NsPerOp() > 10_000 {
		t.Fatalf("%d ns per match, want under 10 µs", res.NsPerOp())
	}
}

// The profile's systemDNSDomains reach mihomo's nameserver-policy: a name under them is resolved by the system
// resolver (here a local server standing for the network's DNS), not by the configured public servers.
func TestSystemDNSDomainsUseTheSystemResolver(t *testing.T) {
	dnsPort, queries := fakeDNS(t, "udp4", "127.0.0.1:0", "192.0.2.77")
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setSystemDNSSource(t, conf, dnsPort)
	startProfile(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, Profile{SystemDNSDomains: []string{"+.sysdns.test"}})})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ip, err := (snapshotResolver{cur.Load()}).Lookup(ctx, "host.sysdns.test")
	if err != nil || ip.String() != "192.0.2.77" || queries.Load() == 0 {
		t.Fatalf("resolved %v (err %v) with %d queries to the system resolver", ip, err, queries.Load())
	}
}

// --- the Apply swap is one step ---

// Old rules `MATCH,G` with G = [REJECT] and new rules `MATCH,REJECT` with G = [DIRECT]: both versions block, but new groups
// under the old rules (or the reverse) would send traffic direct. Flows that run while Apply alternates between the two
// never reach the destination.
func TestApplyNeverShowsNewGroupsUnderOldRules(t *testing.T) {
	echo, accepted := echoServer(t)
	versionA := Profile{Groups: []ProfileGroup{{Name: "SwapG", Type: groupTypeSelect, Members: []string{"REJECT"}}}}
	versionB := Profile{Groups: []ProfileGroup{{Name: "SwapG", Type: groupTypeSelect, Members: []string{"DIRECT"}}}}
	startProfile(t, Options{Rules: "MATCH,SwapG", Profile: profileJSON(t, versionA)})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				fd, err := OpenTCP("127.0.0.1", uint16(echo), fooApp)
				if err != nil {
					continue
				}
				f := os.NewFile(uintptr(fd), "swift-side")
				conn, err := net.FileConn(f)
				_ = f.Close()
				if err != nil {
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
				_, _ = conn.Write([]byte("x"))
				_, _ = conn.Read(make([]byte, 1))
				_ = conn.Close()
			}
		}()
	}
	for i := 0; i < 60; i++ {
		var err error
		if i%2 == 0 {
			_, err = apply(t, currentLinks(), "MATCH,REJECT", versionB)
		} else {
			_, err = apply(t, currentLinks(), "MATCH,SwapG", versionA)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if n := accepted.Load(); n != 0 {
		t.Fatalf("%d flows reached the destination while Apply swapped between two blocking configurations", n)
	}
}

// --- same-name targets ---

// An existing node `AI` and a new profile group `AI`: the node is renamed, the group stays registered (the old node's
// name is no longer a reason to delete it), and `MATCH,AI` still routes through the group to a node, never DIRECT.
func TestNodeNamedLikeANewGroup(t *testing.T) {
	echo, _ := echoServer(t)
	backend, relayed := socksServer(t, echo)
	links := socksLink(backend, "AI")
	startProfile(t, Options{ShareLinks: links, Rules: "MATCH,AI"})
	expectEcho(t, dial(t, "127.0.0.1", echo, fooApp))
	if relayed.Load() != 1 {
		t.Fatalf("control: the flow did not go through node AI (%d)", relayed.Load())
	}
	open := dial(t, "127.0.0.1", echo, fooApp) // an old connection through node AI, to be closed with it
	expectEcho(t, open)

	prof := Profile{Groups: []ProfileGroup{{Name: "AI", Type: groupTypeSelect, Members: []string{SelectGroup}}}}
	if _, err := apply(t, links, "MATCH,AI", prof); err != nil {
		t.Fatal(err)
	}
	if _, isGroup := proxyObject("AI").(V2X.Chooser); !isGroup {
		t.Fatal("the new group AI was deleted with the old node of the same name")
	}
	if proxyObject("AI-2") == nil {
		t.Fatal("the renamed node is not registered")
	}
	expectClosed(t, open) // it went through the old node object
	before := relayed.Load()
	conn := dial(t, "127.0.0.1", echo, fooApp)
	expectEcho(t, conn)
	if relayed.Load() != before+1 {
		t.Fatal("the flow did not go through the node (it must not fall to DIRECT)")
	}
	// A connection the new group carries is not closed by the cleanup that follows the swap.
	expectEcho(t, conn)
}

// The reverse: a group `AI` removed and a node `AI` added keeps the node.
func TestGroupNamedLikeANewNode(t *testing.T) {
	echo, _ := echoServer(t)
	backend, relayed := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "AI", Type: groupTypeSelect, Members: []string{SelectGroup}}}}
	startProfile(t, Options{ShareLinks: socksLink(backend, "AI"), Rules: "MATCH,AI", Profile: profileJSON(t, prof)})
	if _, isGroup := proxyObject("AI").(V2X.Chooser); !isGroup || proxyObject("AI-2") == nil {
		t.Fatal("control: the group AI and the renamed node AI-2 are expected at start")
	}
	if _, err := apply(t, socksLink(backend, "AI"), "MATCH,AI", Profile{}); err != nil {
		t.Fatal(err)
	}
	node := proxyObject("AI")
	if node == nil {
		t.Fatal("the new node AI was deleted with the old group of the same name")
	}
	if _, isGroup := node.(V2X.Chooser); isGroup {
		t.Fatal("AI is still the old group")
	}
	if proxyObject("AI-2") != nil {
		t.Fatal("the old renamed node is still registered")
	}

	conn := dial(t, "127.0.0.1", echo, fooApp)
	expectEcho(t, conn)
	if relayed.Load() != 1 {
		t.Fatalf("the flow did not go through node AI (%d)", relayed.Load())
	}
}

// --- empty and noisy content ---

// A refresh whose body is empty or only comments parses as a text set but holds nothing: it is a parse error, the running
// set and the cache keep their data.
func TestEmptyRefreshKeepsTheSet(t *testing.T) {
	srv := newSetServer(t)
	s := snapSet{name: "txt", url: srv.URL + "/t.txt", behavior: "domain", format: "text", interval: 1, content: []byte("+.v1.example\n")}
	snap := writeSnapshot(t, s)
	home := testHome(t)
	startProfile(t, Options{HomeDir: home, Rules: "RULE-SET,txt,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{s.ruleSet()}}), SnapshotDir: snap})
	for name, body := range map[string][]byte{"empty": {}, "comments only": []byte("# nothing here\n\n// really\n")} {
		srv.set("/t.txt", body)
		before := srv.hitCount("/t.txt")
		waitUntil(t, 10*time.Second, name+" refresh", func() bool { return srv.hitCount("/t.txt") > before && ruleSetStatus(t, "txt").Error == "parse" })
		if _, payload, _ := matchRoute(t, "www.v1.example", nil); payload != "txt" {
			t.Fatalf("%s: the refresh emptied the running set", name)
		}
		def := ruleSetDef{Name: "txt", URL: s.url, Behavior: "domain", Format: "text"}
		if err := checkRuleSetFile(cachePath(home, def), ruleSetDefFor(def, cachePath(home, def))); err != nil {
			t.Fatalf("%s: the cache was overwritten: %v", name, err)
		}
	}
	// A local file with nothing in it is not usable data either (Start and Apply would replace it from the snapshot).
	empty := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(empty, []byte("# x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkRuleSetFile(empty, ruleSetDef{Behavior: "domain", Format: "text"}); err == nil {
		t.Fatal("an empty set passed the check")
	}
}

// Invalid entries are logged as a count, never as the line: a cache file and a refresh response with a token URL in
// every parser (domain, ipcidr, classical) leave no trace of it in the logs.
func TestParserWarningsNeverLogContent(t *testing.T) {
	const token = "https://tracker.example/path/secret-token-xyz?key=hunter2"
	srv := newSetServer(t)
	mk := func(name, behavior, valid string) (snapSet, []byte) {
		cache := []byte(valid + "\n" + token + "\n")
		return snapSet{name: name, url: srv.URL + "/" + name, behavior: behavior, format: "text", interval: 1, content: cache}, cache
	}
	d, _ := mk("dom", "domain", "+.ok.example")
	c, _ := mk("cidr", "ipcidr", "10.0.0.0/8")
	k, _ := mk("cls", "classical", "DOMAIN-SUFFIX,ok.example")
	for _, s := range []snapSet{d, c, k} {
		srv.set("/"+s.name, []byte("later-valid.example\n"+token+"\nDOMAIN-KEYWORD,"+token+"\n"))
	}
	srv.set("/dom", []byte("+.later.example\n"+token+"\n"))
	srv.set("/cidr", []byte("203.0.113.0/24\n"+token+"\n")) // not the local network: the built-in block (LAN1) would answer first
	srv.set("/cls", []byte("DOMAIN-SUFFIX,later.example\nDOMAIN-SUFFIX,"+token+" extra,junk\nNOT-A-RULE,"+token+"\n"))
	snap := writeSnapshot(t, d, c, k)
	var startErr error
	logged := captureLog(t, func() {
		localProbes(t)
		nodePort, _ := socksServer(t, 0)
		prof := Profile{RuleSets: []ProfileRuleSet{d.ruleSet(), c.ruleSet(), k.ruleSet()}}
		_, startErr = Start(Options{HomeDir: testHome(t), ShareLinks: socksLink(nodePort, "Live"), Rules: "RULE-SET,dom,DIRECT\nRULE-SET,cidr,DIRECT\nRULE-SET,cls,DIRECT\nMATCH,DIRECT", Profile: profileJSON(t, prof), SnapshotDir: snap, ControllerPort: freePort(t), ControllerSecret: "x"})
		if startErr == nil {
			// The refreshes of all three sets have run once the later content matches.
			waitUntil(t, 15*time.Second, "the refreshed sets", func() bool {
				_, p1, _ := matchRoute(t, "www.later.example", nil)
				_, p2, _ := matchRoute(t, "203.0.113.5", nil)
				return p1 != "" && p2 == "cidr"
			})
		}
	})
	t.Cleanup(Stop)
	if startErr != nil {
		t.Fatal(startErr)
	}
	for _, name := range []string{"dom", "cidr", "cls"} {
		if st := ruleSetStatus(t, name); st.Skipped == 0 {
			t.Fatalf("skipped-entry count absent: %+v", st)
		}
	}
	for _, leak := range []string{"secret-token", "hunter2", "tracker.example", "path/"} {
		if strings.Contains(logged, leak) {
			t.Errorf("the log contains %q:\n%s", leak, logged)
		}
	}
}

// A connection that opens through node A after Apply took its snapshot of the connections to close, but before the swap, is
// closed once A is removed (a SOCKS node's own Close does nothing). A same-name new object's connections are left alone.
func TestConnectionOpenedDuringTheSwapWindowIsClosed(t *testing.T) {
	echo, _ := echoServer(t)
	backA, relayA := socksServer(t, echo)
	backB, _ := socksServer(t, echo)
	linksAB := socksLink(backA, "WinA") + "\n" + socksLink(backB, "WinB")
	startProfile(t, Options{ShareLinks: linksAB, Rules: "MATCH,WinA"})

	var late net.Conn
	applyBeforeSwap = func() {
		late = dial(t, "127.0.0.1", echo, fooApp) // matched by the old rules: through WinA
		expectEcho(t, late)
	}
	t.Cleanup(func() { applyBeforeSwap = nil })
	if _, err := apply(t, socksLink(backB, "WinB"), "MATCH,WinB", Profile{}); err != nil {
		t.Fatal(err)
	}
	applyBeforeSwap = nil
	if late == nil || relayA.Load() != 1 {
		t.Fatalf("the window connection did not go through WinA (relayed %d)", relayA.Load())
	}
	expectClosed(t, late)
	// New flows use WinB and work.
	expectEcho(t, dial(t, "127.0.0.1", echo, fooApp))
}
