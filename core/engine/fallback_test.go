package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	deadGroup    = "Dead" + FallbackSuffix
	selectFallbk = SelectGroup + FallbackSuffix
)

// A share link for a node whose port is closed: every dial through it is refused. (ss, aes-256-gcm / "secretpw".)
func deadNodeLink(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("ss://YWVzLTI1Ni1nY206c2VjcmV0cHc@127.0.0.1:%d#Dead", freePort(t))
}

// shortHealthCheck points the fallback groups' probe at a local 200 server and checks every second, restoring the
// production values (gstatic, 30 s) when the test ends.
func shortHealthCheck(t *testing.T) {
	t.Helper()
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	oldURL, oldInterval := fallbackProbeURL, fallbackCheckInterval
	fallbackProbeURL, fallbackCheckInterval = probe.URL, 1
	t.Cleanup(func() {
		fallbackProbeURL, fallbackCheckInterval = oldURL, oldInterval
		probe.Close()
	})
}

func startCoreWithLinks(t *testing.T, links, rules string) (port int, secret string) {
	t.Helper()
	port, secret = freePort(t), "test-secret"
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: links, Rules: rules, ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	return port, secret
}

// echoOnce runs one round trip through the core; nil when the bytes came back.
func echoOnce(port int, id Identity) error {
	fd, err := OpenTCP("127.0.0.1", uint16(port), id)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "swift-side")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	msg := []byte("hello through the core")
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != string(msg) {
		return fmt.Errorf("echo mismatch %q", buf)
	}
	return nil
}

// eventually retries echoOnce until it works or the (generous, bounded) deadline passes. A dead node fails the first
// flows until the health check marks it down, so the number of attempts is not fixed.
func eventuallyEcho(t *testing.T, port int, id Identity, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	var err error
	for {
		if err = echoOnce(port, id); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no connection got through within %v: %v", within, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// userRules returns a parse result without the built-in captive entries (they have no source line).
func userRules(p parsedRules) (rules []string, lines []int) {
	for i, r := range p.rules {
		if p.lines[i] != 0 {
			rules = append(rules, r)
			lines = append(lines, p.lines[i])
		}
	}
	return rules, lines
}

func groupExists(name string) bool {
	_, ok := cur.Load().exits[name]
	return ok
}

func providerExists(name string) bool {
	_, ok := checkedGroups()[name]
	return ok
}

func TestParseRulesFallbackTargets(t *testing.T) {
	targets := map[string]bool{"DIRECT": true, "REJECT": true, SelectGroup: true, "HK": true}
	text := policyBlock(
		"IN-USER,com.a,HK"+FallbackSuffix,
		"IN-USER,com.b,HK"+FallbackSuffix, // same base: one group
		"IN-USER,com.c,"+SelectGroup+FallbackSuffix,
		"IN-USER,com.d,HK", // strict: plain target, no group
		"IN-USER,com.e,Gone"+FallbackSuffix,
		"PROCESS-PATH,/x/y,REJECT"+FallbackSuffix, // a block must never get a way out to DIRECT
		"IN-USER,com.f,DIRECT"+FallbackSuffix,
	) + "MATCH,DIRECT"
	p := parseRules(text, targets, nil)
	p.rules, _ = userRules(p)
	want := []string{
		"IN-USER,com.a,HK" + FallbackSuffix,
		"IN-USER,com.b,HK" + FallbackSuffix,
		"IN-USER,com.c," + SelectGroup + FallbackSuffix,
		"IN-USER,com.d,HK",
		"IN-USER,com.e,Gone" + FallbackSuffix, // R1: a non-strict app keeps its fallback group, built without the missing target
		"PROCESS-PATH,/x/y,REJECT",
		"IN-USER,com.f,DIRECT",
		"MATCH,DIRECT",
	}
	if !reflect.DeepEqual(p.rules, want) {
		t.Fatalf("rules = %v", p.rules)
	}
	if !reflect.DeepEqual(p.fallbacks, []string{"Gone" + FallbackSuffix, "HK" + FallbackSuffix, selectFallbk}) {
		t.Fatalf("fallbacks = %v", p.fallbacks)
	}
	// The missing target is the base name, not the wrapped one.
	if !reflect.DeepEqual(p.missing, []string{"Gone"}) {
		t.Fatalf("missing = %v", p.missing)
	}
}

// The suffix is only special inside the policy block, and only when the full name is not a real target.
func TestFallbackSuffixOutsidePolicyBlockIsPlain(t *testing.T) {
	targets := map[string]bool{"DIRECT": true, "HK": true, "HK" + FallbackSuffix: true}
	p := parseRules("IN-USER,com.a,HK"+FallbackSuffix+"\nMATCH,DIRECT", targets, nil)
	p.rules, _ = userRules(p)
	if len(p.fallbacks) != 0 || p.rules[0] != "IN-USER,com.a,HK"+FallbackSuffix {
		t.Fatalf("rules=%v fallbacks=%v", p.rules, p.fallbacks)
	}
	// A node really named with the suffix is a plain target even inside the block.
	p = parseRules(policyBlock("IN-USER,com.a,HK"+FallbackSuffix)+"MATCH,DIRECT", targets, nil)
	if len(p.fallbacks) != 0 || len(p.missing) != 0 {
		t.Fatalf("fallbacks=%v missing=%v", p.fallbacks, p.missing)
	}
}

// nativeGroupsOf are the groups the engine builds exits for: the node set's and the policy fallback groups.
func nativeGroupsOf(t *testing.T, o Options) map[string]groupSpec {
	t.Helper()
	ns, info, err := buildNodeSet(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.MissingTargets) != 0 {
		t.Fatalf("missing = %v", info.MissingTargets)
	}
	out := map[string]groupSpec{}
	for _, g := range append(append([]groupSpec(nil), ns.groups...), fallbackGroupConfigs(info.fallbackGroups, ns.targets)...) {
		out[g.Name] = g
	}
	return out
}

func TestFallbackGroupIsBuiltOncePerTarget(t *testing.T) {
	rules := policyBlock(
		"IN-USER,com.a,"+SelectGroup+FallbackSuffix,
		"IN-USER,com.b,"+SelectGroup+FallbackSuffix,
		"IN-USER,com.c,JP-Hy2", // strict
	) + "MATCH,DIRECT"
	groups := nativeGroupsOf(t, Options{ShareLinks: testLinks, Rules: rules, ControllerPort: 19190, ControllerSecret: "s"})
	g, ok := groups[selectFallbk]
	if !ok {
		t.Fatalf("no fallback group in %v", groupNames(groups))
	}
	if g.Kind != kindFallback || g.URL != fallbackProbeURL || g.Expected != "200" || g.Interval != 30 || !g.Hidden {
		t.Fatalf("group = %v", g)
	}
	if !reflect.DeepEqual(g.Members, []string{SelectGroup, AutoGroup, "DIRECT"}) {
		t.Fatalf("proxies = %v", g.Members)
	}
	if len(groups) != 3 { // 节点选择, 自动选择 and exactly one fallback group for two rules
		t.Fatalf("groups = %v", groupNames(groups))
	}

	// Strict only: no fallback group at all.
	groups = nativeGroupsOf(t, Options{ShareLinks: testLinks, Rules: policyBlock("IN-USER,com.c,JP-Hy2") + "MATCH,DIRECT", ControllerPort: 19190, ControllerSecret: "s"})
	if got := groupNames(groups); len(got) != 2 {
		t.Fatalf("strict policy created groups: %v", got)
	}
}

// R1: a non-strict 代理 app whose target is gone keeps its hidden fallback group, built without the target (自动选择, then
// DIRECT), and the target is still reported missing; a strict app (no suffix) is blocked by REJECT.
func TestMissingFallbackBaseFallsBackWithoutTheTarget(t *testing.T) {
	shortHealthCheck(t)
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)
	rules := policyBlock(
		"IN-USER,com.example.foo,Deleted Group"+FallbackSuffix,
		"IN-USER,com.example.bar,Deleted Group", // strict
	) + "MATCH,DIRECT"
	missing, err := Reload(rules)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(missing, []string{"Deleted Group"}) {
		t.Fatalf("missing = %v", missing)
	}
	if !groupExists("Deleted Group" + FallbackSuffix) {
		t.Fatal("no fallback group for the app whose target is gone")
	}
	if got := groupMembers(t, "Deleted Group"+FallbackSuffix); strings.Join(got, "|") != AutoGroup+"|DIRECT" {
		t.Fatalf("members = %v, want 自动选择 then DIRECT", got)
	}
	eventuallyEcho(t, port, fooApp, 15*time.Second)
	before := accepted.Load()
	if err := echoOnce(port, barApp); err == nil || accepted.Load() != before {
		t.Fatalf("a strict app whose target is gone got through (err %v)", err)
	}
}

// A block (or a fallback of a block) never has a way out to DIRECT.
func TestRejectWithFallbackSuffixStaysRejected(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)
	if _, err := Reload(policyBlock("IN-USER,com.example.foo,REJECT"+FallbackSuffix) + "MATCH,DIRECT"); err != nil {
		t.Fatal(err)
	}
	expectRefused(t, dial(t, "127.0.0.1", port, fooApp), accepted)
	if groupExists("REJECT" + FallbackSuffix) {
		t.Fatal("REJECT must not get a fallback group")
	}
}

// A non-strict 代理 app whose node is down ends up DIRECT after the health check; a strict one never does.
// Same assertions for a core started with the rule and for a rule reloaded into a running core.
func TestDeadNodeFallsBackToDirectOnlyWhenNotStrict(t *testing.T) {
	for _, mode := range []string{"start", "reload"} {
		t.Run(mode, func(t *testing.T) {
			shortHealthCheck(t)
			rules := policyBlock(
				"IN-USER,com.example.foo,"+deadGroup, // non-strict
				"IN-USER,com.example.bar,Dead",       // strict
			) + "MATCH,DIRECT"
			links := deadNodeLink(t)
			if mode == "start" {
				startCoreWithLinks(t, links, rules)
			} else {
				startCoreWithLinks(t, links, "MATCH,DIRECT")
				if _, err := Reload(rules); err != nil {
					t.Fatal(err)
				}
			}
			if !groupExists(deadGroup) || !providerExists(deadGroup) {
				t.Fatal("the fallback group is not registered")
			}
			port, accepted := echoServer(t)

			eventuallyEcho(t, port, fooApp, 15*time.Second)
			// Once the dead node is marked down, new flows keep working.
			for i := 0; i < 3; i++ {
				if err := echoOnce(port, fooApp); err != nil {
					t.Fatalf("flow %d after fallback: %v", i, err)
				}
			}

			// The strict app targets the dead node itself: its flows fail, none reaches the destination.
			before := accepted.Load()
			if err := echoOnce(port, barApp); err == nil {
				t.Fatal("a strict app's flow got through a dead node")
			}
			if accepted.Load() != before {
				t.Fatal("a strict app's flow reached the destination")
			}
		})
	}
}

func TestStrictFlowNeverReachesDestinationThroughDeadNode(t *testing.T) {
	shortHealthCheck(t)
	startCoreWithLinks(t, deadNodeLink(t), policyBlock("IN-USER,com.example.bar,Dead")+"MATCH,DIRECT")
	port, accepted := echoServer(t)
	// Whatever the health state of the node, the policy's target has no DIRECT member.
	expectRefused(t, dial(t, "127.0.0.1", port, barApp), accepted)
}

// Changing strictness at reload adds and removes the fallback groups; open connections and the Selector's choice
// are untouched, and a group that stays keeps its object (and health state).
func TestReloadAddsAndRemovesFallbackGroups(t *testing.T) {
	cport, secret := startCore(t, "MATCH,DIRECT")
	port, _ := echoServer(t)
	if code, body := controllerDo(t, cport, secret, http.MethodPut, "/proxies/"+SelectGroup, `{"name":"JP-Hy2"}`); code != 204 {
		t.Fatalf("select: %d %s", code, body)
	}
	open := dial(t, "127.0.0.1", port, fooApp)
	expectEcho(t, open)
	selectBefore := cur.Load().exits[SelectGroup]
	nodeBefore := cur.Load().exits["JP-Hy2"]

	nonStrict := policyBlock("IN-USER,com.example.foo,"+selectFallbk) + "MATCH,DIRECT"
	strict := policyBlock("IN-USER,com.example.foo,"+SelectGroup) + "MATCH,DIRECT"

	if _, err := Reload(nonStrict); err != nil {
		t.Fatal(err)
	}
	if !groupExists(selectFallbk) || !providerExists(selectFallbk) {
		t.Fatal("fallback group not added")
	}
	groupObject := cur.Load().exits[selectFallbk]
	expectEcho(t, open)

	// Same set again: nothing is rebuilt.
	if _, err := Reload(nonStrict); err != nil {
		t.Fatal(err)
	}
	if cur.Load().exits[selectFallbk] != groupObject {
		t.Fatal("an unchanged fallback group was recreated")
	}

	// Strict: the group goes away. (The test nodes are fake, so only apps without a policy are probed with traffic.)
	if _, err := Reload(strict); err != nil {
		t.Fatal(err)
	}
	if groupExists(selectFallbk) || providerExists(selectFallbk) {
		t.Fatal("fallback group not removed")
	}
	expectEcho(t, open)
	expectEcho(t, dial(t, "127.0.0.1", port, barApp))

	// And back to non-strict: a fresh group, working.
	if _, err := Reload(nonStrict); err != nil {
		t.Fatal(err)
	}
	if !groupExists(selectFallbk) {
		t.Fatal("fallback group not re-added")
	}
	expectEcho(t, dial(t, "127.0.0.1", port, barApp))

	if got := selectedNode(t, cport, secret); got != "JP-Hy2" {
		t.Fatalf("selected %q after reloads, want JP-Hy2", got)
	}
	if cur.Load().exits[SelectGroup] != selectBefore || cur.Load().exits["JP-Hy2"] != nodeBefore {
		t.Fatal("reloads replaced the proxy objects")
	}
	expectEcho(t, open)
}

// A reload that fails to parse leaves both the rules and the groups as they were.
func TestFailedReloadKeepsFallbackGroups(t *testing.T) {
	startCore(t, policyBlock("IN-USER,com.example.foo,"+selectFallbk)+"MATCH,DIRECT")
	port, _ := echoServer(t)
	if !groupExists(selectFallbk) {
		t.Fatal("group missing after start")
	}
	if _, err := Reload("NOT-A-RULE,x,DIRECT"); err == nil {
		t.Fatal("reload must fail")
	}
	if !groupExists(selectFallbk) {
		t.Fatal("a failed reload removed the group")
	}
	expectEcho(t, dial(t, "127.0.0.1", port, barApp))
}

// The controller lists the fallback group as hidden, so the app can keep it out of the user's group list.
func TestFallbackGroupIsHiddenInController(t *testing.T) {
	cport, secret := startCore(t, policyBlock("IN-USER,com.example.foo,"+selectFallbk)+"MATCH,DIRECT")
	code, body := controllerDo(t, cport, secret, http.MethodGet, "/proxies", "")
	if code != 200 {
		t.Fatalf("GET /proxies: %d", code)
	}
	var v struct {
		Proxies map[string]struct {
			Type   string `json:"type"`
			Hidden bool   `json:"hidden"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	g, ok := v.Proxies[selectFallbk]
	if !ok || g.Type != "fallback" || !g.Hidden {
		t.Fatalf("fallback group in controller = %+v (present %v)", g, ok)
	}
	if v.Proxies[SelectGroup].Hidden {
		t.Fatal("the user's group must not be hidden")
	}
}

func groupNames(groups map[string]groupSpec) []string {
	var names []string
	for name := range groups {
		names = append(names, name)
	}
	return names
}

// A target that already carries the suffix (an internal fallback group stored as a policy target) never becomes a
// fallback group over a fallback group, nor a way out to DIRECT: the base ("X · 可回退") is no real node or group, so
// the rule is REJECT and the base is reported missing. (A single suffix over a name that is no node is R1's case: the app's
// fallback group, built without the target.)
func TestSuffixedTargetThatIsNotARealGroupBecomesReject(t *testing.T) {
	targets := map[string]bool{"DIRECT": true, "REJECT": true, SelectGroup: true, "HK": true}
	p := parseRules(policyBlock(
		"IN-USER,com.a,HK"+FallbackSuffix+FallbackSuffix,
		"IN-USER,com.b,"+FallbackSuffix, // the suffix alone is no wrapped target
		"IN-USER,com.c,Nope"+FallbackSuffix,
	)+"MATCH,DIRECT", targets, nil)
	p.rules, _ = userRules(p)
	want := []string{"IN-USER,com.a,REJECT", "IN-USER,com.b,REJECT", "IN-USER,com.c,Nope" + FallbackSuffix, "MATCH,DIRECT"}
	if !reflect.DeepEqual(p.rules, want) || !reflect.DeepEqual(p.fallbacks, []string{"Nope" + FallbackSuffix}) {
		t.Fatalf("rules=%v fallbacks=%v", p.rules, p.fallbacks)
	}
	// (The rule text is trimmed, so the bare suffix loses its leading space and is simply an unknown target.)
	if !reflect.DeepEqual(p.missing, []string{"HK" + FallbackSuffix, "Nope", strings.TrimSpace(FallbackSuffix)}) {
		t.Fatalf("missing = %v", p.missing)
	}
}

func TestDoubleSuffixedTargetRejectsAtRuntime(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)
	name := "HK" + FallbackSuffix + FallbackSuffix
	if _, err := Reload(policyBlock("IN-USER,com.example.foo,"+name) + "MATCH,DIRECT"); err != nil {
		t.Fatal(err)
	}
	if groupExists(name) || groupExists("HK"+FallbackSuffix) {
		t.Fatal("a fallback group was created for a suffixed target")
	}
	expectRefused(t, dial(t, "127.0.0.1", port, fooApp), accepted)
}

// AP3: a path pattern policy (PROCESS-PATH-WILDCARD) is a policy rule like the others: a non-strict one gets its hidden fallback
// group, built without a missing target, and a strict one whose target is gone is rewritten to REJECT (never DIRECT).
func TestPathPatternPolicyRulesAreMissingTargetAware(t *testing.T) {
	targets := map[string]bool{"DIRECT": true, "REJECT": true, SelectGroup: true, "HK": true}
	text := policyBlock(
		"PROCESS-PATH-WILDCARD,/private/tmp/ok/*,HK"+FallbackSuffix,
		"PROCESS-PATH-WILDCARD,/private/tmp/loose/*,Gone"+FallbackSuffix,
		"PROCESS-PATH-WILDCARD,/private/tmp/strict/*,Gone",
		"PROCESS-PATH-WILDCARD,/private/tmp/block/*,REJECT"+FallbackSuffix,
	) + "MATCH,DIRECT"
	p := parseRules(text, targets, nil)
	p.rules, _ = userRules(p)
	want := []string{
		"PROCESS-PATH-WILDCARD,/private/tmp/ok/*,HK" + FallbackSuffix,
		"PROCESS-PATH-WILDCARD,/private/tmp/loose/*,Gone" + FallbackSuffix,
		"PROCESS-PATH-WILDCARD,/private/tmp/strict/*,REJECT",
		"PROCESS-PATH-WILDCARD,/private/tmp/block/*,REJECT",
		"MATCH,DIRECT",
	}
	if !reflect.DeepEqual(p.rules, want) {
		t.Fatalf("rules = %v", p.rules)
	}
	if !reflect.DeepEqual(p.fallbacks, []string{"Gone" + FallbackSuffix, "HK" + FallbackSuffix}) {
		t.Fatalf("fallbacks = %v", p.fallbacks)
	}
	if !reflect.DeepEqual(p.missing, []string{"Gone"}) {
		t.Fatalf("missing = %v", p.missing)
	}
}

// The same through a running core (the path the app's rules take): the target is reported missing, the non-strict pattern
// keeps a fallback group (自动选择, then DIRECT) and its flows go through, the strict one is closed.
func TestPathPatternPolicyWithAMissingTargetThroughTheCore(t *testing.T) {
	shortHealthCheck(t)
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)
	loose := Identity{Process: "tool", ProcessPath: "/private/tmp/.loose/ver1/tool", User: "a.out"}
	strict := Identity{Process: "tool", ProcessPath: "/private/tmp/.strict/ver1/tool", User: "a.out"}
	rules := policyBlock(
		"PROCESS-PATH-WILDCARD,/private/tmp/.loose/*,Deleted Group"+FallbackSuffix,
		"PROCESS-PATH-WILDCARD,/private/tmp/.strict/*,Deleted Group",
	) + "MATCH,DIRECT"
	missing, err := Reload(rules)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(missing, []string{"Deleted Group"}) {
		t.Fatalf("missing = %v", missing)
	}
	if got := groupMembers(t, "Deleted Group"+FallbackSuffix); strings.Join(got, "|") != AutoGroup+"|DIRECT" {
		t.Fatalf("members = %v, want 自动选择 then DIRECT", got)
	}
	eventuallyEcho(t, port, loose, 15*time.Second)
	before := accepted.Load()
	if err := echoOnce(port, strict); err == nil || accepted.Load() != before {
		t.Fatalf("a strict pattern policy whose target is gone got through (err %v)", err)
	}
}
