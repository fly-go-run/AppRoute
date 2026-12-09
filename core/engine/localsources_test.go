package engine

import (
	"encoding/json"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// IMP1: local YAML sources, groups drawn from sources, `secret:` rule-set URLs, yaml rule sets and their prefetch.

const importApp = "com.example.imported"

func localProfile(groups ...ProfileGroup) Profile {
	return Profile{
		LocalSources: []ProfileLocalSource{{ID: "l1", Name: "sample.yaml"}},
		Groups:       groups,
	}
}

func localSecrets(entries ...string) map[string]string {
	return map[string]string{"l1": string(clashBody(entries...))}
}

func TestLocalSourceNodesGroupsAndStatus(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	secrets := localSecrets(socksYAML("HK 01", node), socksYAML("HK 02", node), socksYAML("JP 01", node), socksYAML("过期", node))
	prof := localProfile(
		ProfileGroup{Name: "Pick", Type: "select", Sources: []string{"l1"}, Filter: "HK|JP", ExcludeFilter: "02"},
		ProfileGroup{Name: "Auto", Type: "url-test", Sources: []string{"l1"}, ExcludeFilter: "过期"},
		ProfileGroup{Name: "Wide", Type: "url-test", Filter: "HK"}, // no sources: every node, as before
		ProfileGroup{Name: "Both", Type: "select", Members: []string{"Local", "DIRECT"}, Sources: []string{"l1"}, Filter: "JP"},
	)
	startSubCore(t, Options{ShareLinks: socksLink(node, "Local"), Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, prof), SecretURLs: secrets})

	if got := groupMembers(t, "Pick"); strings.Join(got, "|") != "HK 01 · l1|JP 01 · l1" {
		t.Errorf("Pick = %v", got)
	}
	if got := groupMembers(t, "Auto"); strings.Join(got, "|") != "HK 01 · l1|HK 02 · l1|JP 01 · l1" {
		t.Errorf("Auto (exclude-filter) = %v", got)
	}
	if got := groupMembers(t, "Wide"); strings.Join(got, "|") != "HK 01 · l1|HK 02 · l1" {
		t.Errorf("Wide = %v", got)
	}
	if got := groupMembers(t, "Both"); strings.Join(got, "|") != "Local|DIRECT|JP 01 · l1" {
		t.Errorf("Both = %v (listed members first, then the source's matches)", got)
	}
	if !hasMemberNamed(groupMembers(t, SelectGroup), "HK 01 · l1") || !hasMemberNamed(groupMembers(t, AutoGroup), "JP 01 · l1") {
		t.Error("the local source's nodes are part of 节点选择 and 自动选择 like a subscription's")
	}

	st := subStatusOf(t, "l1")
	if st.Nodes != 4 || st.Error != "" || len(st.NodeList) != 4 || st.NodeList[0].Name != "HK 01" || st.NodeList[0].Type != "socks5" {
		t.Fatalf("status = %+v", st)
	}
	data, _ := json.Marshal(st)
	if strings.Contains(string(data), "secretpw") {
		t.Errorf("status: %s", data)
	}
}

// A source's content is replaced through Apply like any change; a source the profile drops leaves no node behind.
func TestApplyAddsReplacesAndRemovesALocalSource(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	rules := policyBlock("IN-USER,"+importApp+",A · l1") + "MATCH,DIRECT"
	startSubCore(t, Options{ShareLinks: socksLink(node, "Live"), Rules: rules, Profile: profileJSON(t, Profile{})})
	links := currentLinks()

	res, err := ApplyWithSecrets(links, rules, profileJSON(t, localProfile()), localSecrets(socksYAML("A", node), socksYAML("B", node)))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.MissingTargets) != 0 || len(res.Subscriptions) != 1 || res.Subscriptions[0].ID != "l1" || res.Subscriptions[0].Nodes != 2 {
		t.Fatalf("result = %+v", res)
	}
	if _, ok := cur.Load().exits["A · l1"]; !ok {
		t.Fatal("the node is not registered")
	}

	// Replaced content: B goes, C comes.
	if _, err := ApplyWithSecrets(links, rules, profileJSON(t, localProfile()), localSecrets(socksYAML("A", node), socksYAML("C", node))); err != nil {
		t.Fatal(err)
	}
	if _, ok := cur.Load().exits["B · l1"]; ok {
		t.Error("a node the new content lacks is still registered")
	}
	if _, ok := cur.Load().exits["C · l1"]; !ok {
		t.Error("a new node is not registered")
	}

	// Dropped: the policy that named A loses its target (REJECT), nothing stays registered, the status is gone.
	res, err = ApplyWithSecrets(links, rules, profileJSON(t, Profile{}), map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.MissingTargets) != 1 || res.MissingTargets[0] != "A · l1" {
		t.Fatalf("missing = %v", res.MissingTargets)
	}
	if _, ok := cur.Load().exits["A · l1"]; ok || strings.Contains(Status(), `"subscriptions"`) {
		t.Errorf("the dropped source is still there: %s", Status())
	}
}

// A source without content, or with nothing usable, is empty: the start and the apply go on, what points at it is blocked.
func TestLocalSourceWithoutUsableContentIsEmptyAndFailsClosed(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	prof := localProfile(ProfileGroup{Name: "Pick", Type: "select", Sources: []string{"l1"}}, ProfileGroup{Name: "Auto", Type: "url-test", Sources: []string{"l1"}})
	rules := policyBlock("IN-USER,"+importApp+",Pick") + "MATCH,DIRECT"
	for name, secrets := range map[string]map[string]string{
		"missing":  {},
		"garbage":  {"l1": "<html>nope</html>"},
		"no nodes": {"l1": "proxies:\n  - {name: x, type: ss, port: 1, cipher: aes-128-gcm, password: sekret-local}\n"},
	} {
		startSubCore(t, Options{ShareLinks: socksLink(node, "Live"), Rules: rules, Profile: profileJSON(t, prof), SecretURLs: secrets})
		st := subStatusOf(t, "l1")
		if st.Nodes != 0 || st.Error != "parse" || strings.Contains(st.Reason, "sekret-local") {
			t.Fatalf("%s: status = %+v", name, st)
		}
		// Hollow, both kinds: no public members, an internal reject exit. A select group with sources must not fall back to 节点选择.
		for _, g := range []string{"Pick", "Auto"} {
			if got := groupMembers(t, g); len(got) != 0 {
				t.Errorf("%s: %s = %v, want no public members", name, g, got)
			}
		}
		// A strict flow to the app whose policy names the hollow group is closed, never direct.
		port := uint16(49300)
		conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: importApp}, port, FlagStrict)
		if _, err := tryEcho(conn, 3*time.Second); err == nil {
			t.Errorf("%s: a flow through a hollow group got through", name)
		}
		_ = conn.Close()
		Stop()
	}
}

func TestLocalUnsupportedNodeKeepsIdentityAndFailsClosed(t *testing.T) {
	echo, accepted := echoServer(t)
	node, _ := socksServer(t, echo)
	prof := localProfile(ProfileGroup{Name: "Pick", Type: "select", Sources: []string{"l1"}}, ProfileGroup{Name: "Auto", Type: "url-test", Sources: []string{"l1"}})
	rules := policyBlock("IN-USER,"+importApp+",Pick") + "MATCH,DIRECT"
	secrets := map[string]string{"l1": "proxies:\n  - {name: x, type: ss, server: a.example.com, port: 1, cipher: nope, password: sekret-local}\n"}
	startSubCore(t, Options{ShareLinks: socksLink(node, "Live"), Rules: rules, Profile: profileJSON(t, prof), SecretURLs: secrets})
	st := subStatusOf(t, "l1")
	if st.Nodes != 1 || st.Error != "" {
		t.Fatalf("unsupported node was discarded: %+v", st)
	}
	if got := groupMembers(t, "Pick"); len(got) != 1 || got[0] != "x · l1" {
		t.Fatalf("manual group lost unsupported identity: %v", got)
	}
	if got := groupMembers(t, "Auto"); len(got) != 0 {
		t.Fatalf("automatic group can select unsupported node: %v", got)
	}
	x, ok := exitNamed("x · l1")
	if !ok || len(x.(*nodeExit).Info().Unsupported) == 0 {
		t.Fatal("unsupported node has no visible reason")
	}
	before := accepted.Load()
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: importApp}, 49301, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Error("strict flow through unsupported node got through")
	}
	_ = conn.Close()
	if accepted.Load() != before {
		t.Error("unsupported node fell back to direct")
	}
}

// Strict: a node of a local source that vanishes while a strict app names it is a missing target, never another exit.
func TestStrictLocalSourceNodeRemoved(t *testing.T) {
	echo, accepted := echoServer(t)
	node, relays := socksServer(t, echo)
	rules := policyBlock("IN-USER,"+importApp+",A · l1") + "MATCH,DIRECT"
	startSubCore(t, Options{ShareLinks: socksLink(node, "Live"), Rules: rules, Profile: profileJSON(t, localProfile()), SecretURLs: localSecrets(socksYAML("A", node), socksYAML("B", node))})
	events := collectEvents(t)

	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: importApp}, 49310, FlagStrict)
	if _, err := tryEcho(conn, 5*time.Second); err != nil {
		t.Fatalf("through the node: %v", err)
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 49310, 5*time.Second); chainLast(ev) != "A · l1" || relays.Load() != 1 {
		t.Fatalf("event %+v relays %d", ev, relays.Load())
	}

	before := accepted.Load()
	if _, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, localProfile()), localSecrets(socksYAML("B", node))); err != nil {
		t.Fatal(err)
	}
	if got := MissingTargets(); len(got) != 1 || got[0] != "A · l1" {
		t.Fatalf("missing = %v", got)
	}
	conn = dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: importApp}, 49311, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatal("a strict flow got through after its node left")
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 49311, 5*time.Second); ev.Failure == "" || chainLast(ev) == "DIRECT" {
		t.Errorf("event %+v, want a failure that is not DIRECT", ev)
	}
	if accepted.Load() != before {
		t.Error("the blocked flow reached the destination")
	}
}

// A source that holds only the record of an import (providers and groups, no nodes) is empty without an error.
func TestLocalSourceWithEmptyContentHasNoError(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	startSubCore(t, Options{ShareLinks: socksLink(node, "Live"), Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, localProfile()), SecretURLs: map[string]string{"l1": ""}})
	if st := subStatusOf(t, "l1"); st.Nodes != 0 || st.Error != "" {
		t.Fatalf("status = %+v", st)
	}
}

func TestProfileValidationOfSourcesAndSecretSets(t *testing.T) {
	bad := map[string]Profile{
		"bad id":         {LocalSources: []ProfileLocalSource{{ID: "no good", Name: "x"}}},
		"empty name":     {LocalSources: []ProfileLocalSource{{ID: "l1", Name: " "}}},
		"duplicate":      {LocalSources: []ProfileLocalSource{{ID: "l1", Name: "x"}, {ID: "l1", Name: "y"}}},
		"clash with sub": {Subscriptions: []ProfileSubscription{{ID: "l1", Name: "s"}}, LocalSources: []ProfileLocalSource{{ID: "l1", Name: "x"}}},
		"bad source id":  {Groups: []ProfileGroup{{Name: "G", Type: "select", Sources: []string{"no good"}}}},
		"bad secret ref": {RuleSets: []ProfileRuleSet{{Name: "r", URL: "secret:no good", Behavior: "domain", Format: "yaml"}}},
	}
	for name, p := range bad {
		if _, err := ParseProfile(profileJSON(t, p)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := Profile{
		LocalSources:  []ProfileLocalSource{{ID: "l1", Name: "x", Groups: []string{"G"}}},
		Subscriptions: []ProfileSubscription{{ID: "s1", Name: "s"}},
		Groups:        []ProfileGroup{{Name: "G", Type: "url-test", Sources: []string{"l1", "s1"}, Filter: "HK", ExcludeFilter: "x"}},
		RuleSets:      []ProfileRuleSet{{Name: "r", URL: "secret:l1-r1", Behavior: "classical", Format: "yaml"}},
	}
	if _, err := ParseProfile(profileJSON(t, good)); err != nil {
		t.Errorf("a valid profile: %v", err)
	}
	// The old contract still decodes: no localSources, no sources.
	if _, err := ParseProfile(specExample); err != nil {
		t.Fatal(err)
	}
}

// A group that lists a source the profile no longer has (a subscription deleted after an import) is accepted and hollow: it
// draws nothing, so a strict app that points at it is blocked, never sent anywhere else.
func TestGroupWithAMissingSourceIsHollowAndBlocksStrict(t *testing.T) {
	echo, accepted := echoServer(t)
	node, _ := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "Gone", Type: "url-test", Sources: []string{"nosuchsub"}}, {Name: "Pick", Type: "select", Sources: []string{"nosuchsub"}}}}
	rules := policyBlock("IN-USER,"+importApp+",Gone") + "MATCH,DIRECT"
	startSubCore(t, Options{ShareLinks: socksLink(node, "Live"), Rules: rules, Profile: profileJSON(t, prof)})
	for _, g := range []string{"Gone", "Pick"} {
		if got := groupMembers(t, g); len(got) != 0 {
			t.Errorf("%s = %v, want no public members", g, got)
		}
	}
	events := collectEvents(t)
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: importApp}, 49320, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatal("a strict flow got through a hollow group")
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 49320, 5*time.Second); ev.Failure == "" || chainLast(ev) == "DIRECT" || accepted.Load() != 0 {
		t.Errorf("event %+v accepted %d", ev, accepted.Load())
	}
	// An apply that drops a subscription the group listed goes through too.
	withSub := Profile{Subscriptions: []ProfileSubscription{{ID: "s1", Name: "s"}}, Groups: []ProfileGroup{{Name: "Gone", Type: "url-test", Sources: []string{"s1"}}}}
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	if _, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, withSub), map[string]string{"s1": srv.url()}); err != nil {
		t.Fatal(err)
	}
	if got := groupMembers(t, "Gone"); len(got) != 1 || got[0] != "A · s1" {
		t.Fatalf("Gone = %v", got)
	}
	without := Profile{Groups: withSub.Groups}
	if _, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, without), map[string]string{}); err != nil {
		t.Fatalf("dropping the subscription must not be refused: %v", err)
	}
	if got := groupMembers(t, "Gone"); len(got) != 0 {
		t.Fatalf("Gone after the subscription left = %v", got)
	}
}

// --- rule sets: secret URLs, yaml format, prefetch ---

// A start whose rule sets have no cache (the first import on a core that was not running) fetches them first; a set that
// cannot be fetched still refuses the start naming the set.
func TestStartFetchesRuleSetsThatHaveNoCache(t *testing.T) {
	srv := newSetServer(t)
	srv.set("/dom.yaml", []byte(ruleSetYAML))
	srv.set("/cls.yaml", []byte(classicalYML))
	prof := secretSetProfile()
	secrets := map[string]string{"l1-r1": srv.URL + "/dom.yaml?key=" + ruleSetKey, "l1-r2": srv.URL + "/cls.yaml?key=" + ruleSetKey}
	home := testHome(t)
	_ = os.RemoveAll(home)
	startProfile(t, Options{HomeDir: home, Rules: "RULE-SET,dom,DIRECT\nRULE-SET,cls,REJECT\nMATCH," + SelectGroup, Profile: profileJSON(t, prof), SecretURLs: secrets})
	if _, payload, target := matchRoute(t, "www.yaml.example", nil); payload != "dom" || target != "DIRECT" {
		t.Errorf("domain set: %q %q", payload, target)
	}
	Stop()
	_ = os.RemoveAll(home)
	srv.fail("/dom.yaml", http.StatusInternalServerError)
	_, err := Start(Options{HomeDir: home, ShareLinks: socksLink(1, "Live"), Rules: "RULE-SET,dom,DIRECT\nMATCH,DIRECT", Profile: profileJSON(t, prof), SecretURLs: secrets, ControllerPort: freePort(t), ControllerSecret: "x"})
	if err == nil || !strings.Contains(err.Error(), `rule set "dom"`) || strings.Contains(err.Error(), ruleSetKey) {
		t.Fatalf("start with an unreachable set: %v", err)
	}
}

const (
	ruleSetKey   = "key-ruleset-secret"
	ruleSetYAML  = "payload:\n  - '+.yaml.example'\n"
	classicalYML = "payload:\n  - DOMAIN-SUFFIX,classic.example\n  - IP-CIDR,10.9.0.0/16,no-resolve\n"
)

func secretSetProfile() Profile {
	return Profile{RuleSets: []ProfileRuleSet{
		{Name: "dom", URL: secretPrefix + "l1-r1", Behavior: "domain", Format: "yaml", Interval: 3600},
		{Name: "cls", URL: secretPrefix + "l1-r2", Behavior: "classical", Format: "yaml", Interval: 3600},
	}}
}

func TestApplyPrefetchesSecretYAMLRuleSets(t *testing.T) {
	srv := newSetServer(t)
	srv.set("/dom.yaml", []byte(ruleSetYAML))
	srv.set("/cls.yaml", []byte(classicalYML))
	secrets := map[string]string{"l1-r1": srv.URL + "/dom.yaml?key=" + ruleSetKey, "l1-r2": srv.URL + "/cls.yaml?key=" + ruleSetKey}
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	rules := "RULE-SET,dom,DIRECT\nRULE-SET,cls,REJECT\nMATCH," + SelectGroup

	res, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, secretSetProfile()), secrets)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RuleSets) != 2 || res.RuleSets[0].Entries != 1 || res.RuleSets[1].Entries != 2 {
		t.Fatalf("rule sets = %+v", res.RuleSets)
	}
	if _, payload, target := matchRoute(t, "www.yaml.example", nil); payload != "dom" || target != "DIRECT" {
		t.Errorf("domain set: %q %q", payload, target)
	}
	if _, payload, target := matchRoute(t, "a.classic.example", nil); payload != "cls" || target != "REJECT" {
		t.Errorf("classical set: %q %q", payload, target)
	}
	// Nothing of the secret is in the profile the core holds or in what it reports.
	if strings.Contains(currentProfile(), ruleSetKey) || strings.Contains(Status(), ruleSetKey) {
		t.Error("the secret URL reached the stored profile or the status")
	}
	// A later apply with the sets in place downloads nothing again.
	hits := srv.totalHits()
	if _, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, secretSetProfile()), secrets); err != nil {
		t.Fatal(err)
	}
	if srv.totalHits() != hits {
		t.Errorf("a set that is live was downloaded again (%d -> %d)", hits, srv.totalHits())
	}
}

func TestApplyRefusesAnUnreachableOrBrokenRuleSetWithoutTheURL(t *testing.T) {
	srv := newSetServer(t)
	srv.set("/dom.yaml", []byte(ruleSetYAML))
	srv.set("/cls.yaml", []byte("payload: []\n"))
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	before := currentProfile()
	rules := "RULE-SET,dom,DIRECT\nRULE-SET,cls,REJECT\nMATCH," + SelectGroup
	secrets := map[string]string{"l1-r1": srv.URL + "/dom.yaml?key=" + ruleSetKey, "l1-r2": srv.URL + "/cls.yaml?key=" + ruleSetKey}
	for name, mutate := range map[string]func(){
		"server error": func() {
			srv.fail("/dom.yaml", http.StatusInternalServerError)
			srv.fail("/cls.yaml", http.StatusInternalServerError)
		},
		"empty set":   func() { srv.set("/dom.yaml", []byte(ruleSetYAML)); srv.set("/cls.yaml", []byte("payload: []\n")) },
		"unknown ref": func() { delete(secrets, "l1-r1"); srv.set("/cls.yaml", []byte(classicalYML)) },
	} {
		mutate()
		_, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, secretSetProfile()), secrets)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		for _, leak := range []string{ruleSetKey, "dom.yaml", "cls.yaml", "127.0.0.1", "?key"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the error leaks %q: %v", name, leak, err)
			}
		}
		if !strings.Contains(err.Error(), `rule set "`) {
			t.Errorf("%s: the error does not name the set: %v", name, err)
		}
		if currentProfile() != before {
			t.Fatalf("%s: the running profile changed", name)
		}
	}
}

// A secret URL's failed refresh logs scheme and host only (the fetcher's own redaction applies to the real URL).
func TestSecretRuleSetRefreshNeverLogsTheURL(t *testing.T) {
	dead := freePort(t)
	real := "http://127.0.0.1:" + strconv.Itoa(dead) + "/rules/secret-path-xyz/list.mrs?key=" + ruleSetKey
	s := snapSet{name: "tok", url: real, behavior: "domain", format: "mrs", interval: 1, content: mrsBytes(t, V2S.Domain, "+.tok.example")}
	snap := writeSnapshot(t, s)
	prof := Profile{RuleSets: []ProfileRuleSet{{Name: "tok", URL: secretPrefix + "l1-r1", Behavior: "domain", Format: "mrs", Interval: 1}}}
	var startErr error
	logged := captureLog(t, func() {
		localProbes(t)
		nodePort, _ := socksServer(t, 0)
		_, startErr = Start(Options{HomeDir: testHome(t), ShareLinks: socksLink(nodePort, "Live"), Rules: "RULE-SET,tok,DIRECT\nMATCH,DIRECT", Profile: profileJSON(t, prof),
			SecretURLs: map[string]string{"l1-r1": real}, SnapshotDir: snap, ControllerPort: freePort(t), ControllerSecret: "x"})
		if startErr == nil {
			waitUntil(t, 10*time.Second, "a failed refresh", func() bool { return ruleSetStatus(t, "tok").Error == "download" })
		}
	})
	t.Cleanup(Stop)
	if startErr != nil {
		t.Fatal(startErr)
	}
	if st := ruleSetStatus(t, "tok"); st.Error != "download" || st.Entries != 1 {
		t.Fatalf("status after the failed refresh = %+v", st)
	}
	if _, payload, _ := matchRoute(t, "www.tok.example", nil); payload != "tok" {
		t.Fatal("failed refresh discarded the cached rules")
	}
	// Native updates expose the redacted failure through status, without logging network causes.
	for _, leak := range []string{"secret-path-xyz", ruleSetKey, "list.mrs", "key="} {
		if strings.Contains(logged, leak) {
			t.Errorf("the log contains %q:\n%s", leak, logged)
		}
	}
}
