package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// UX8 (docs/specs/UX8-outbound-mode-and-home.md): the outbound mode replaces the user rules area with one MATCH, below every
// built-in block and the app policies.

func modeBlock(match string) string { return ModeHeader + "\n" + match + "\n" + ModeFooter + "\n" }

func TestModeOfRules(t *testing.T) {
	for name, tc := range map[string]struct{ rules, want string }{
		"global":              {modeBlock("MATCH,节点选择"), ModeGlobal},
		"direct":              {modeBlock("MATCH,DIRECT"), ModeDirect},
		"after a policy":      {policyBlock("IN-USER,a,DIRECT") + modeBlock("MATCH,DIRECT"), ModeDirect},
		"crlf":                {strings.ReplaceAll(modeBlock("MATCH,节点选择"), "\n", "\r\n"), ModeGlobal},
		"stored rules":        {"DOMAIN,a.com,REJECT\nMATCH,节点选择", ""},
		"empty":               {"", ""},
		"unknown match":       {modeBlock("MATCH,REJECT"), ""},
		"two rules":           {ModeHeader + "\nDOMAIN,a.com,REJECT\nMATCH,DIRECT\n" + ModeFooter, ""},
		"no footer":           {ModeHeader + "\nMATCH,DIRECT\n", ""},
		"footer without head": {"MATCH,DIRECT\n" + ModeFooter, ""},
	} {
		if got := ModeOfRules(tc.rules); got != tc.want {
			t.Errorf("%s: mode %q, want %q", name, got, tc.want)
		}
	}
}

// The mode block keeps every built-in block and the policy block above it and holds no RULE-SET line.
func TestRenderWithModeBlockKeepsBuiltinBlocksAbove(t *testing.T) {
	policy := policyBlock("IN-USER,com.example.a,"+SelectGroup, "IN-USER,com.example.b,REJECT")
	for _, tailscale := range []bool{false, true} {
		if tailscale && !testHasTailscale {
			continue
		}
		for _, mc := range []struct{ match, mode string }{{"MATCH,节点选择", ModeGlobal}, {"MATCH,DIRECT", ModeDirect}} {
			profile := ""
			if tailscale {
				profile = tsProfile(t, "approute-mac")
			}
			cfg := tsConfig(t, tsOptions(t, profile, policy+modeBlock(mc.match)))
			var rules []string
			for _, r := range cfg["rules"].([]any) {
				rules = append(rules, r.(string))
			}
			// Order: [Tailscale] local network, intranet (IN1), policy, captive, system, then the mode's MATCH, last and alone.
			i := 0
			if tailscale {
				if !strings.Contains(rules[0], TailscaleName) || !strings.Contains(rules[1], TailscaleName) {
					t.Fatalf("Tailscale block not first: %v", rules[:2])
				}
				i = 2
			}
			for _, want := range localNetworkRules {
				if rules[i] != want {
					t.Fatalf("local-network rule %q at %d, got %q", want, i, rules[i])
				}
				i++
			}
			for _, want := range intranetRules(nil) {
				if rules[i] != want {
					t.Fatalf("intranet rule %q at %d, got %q", want, i, rules[i])
				}
				i++
			}
			if rules[i] != "IN-USER,com.example.a,"+SelectGroup+FallbackSuffix && rules[i] != "IN-USER,com.example.a,"+SelectGroup {
				t.Fatalf("policy rule not after the local-network block: %q", rules[i])
			}
			if rules[i+1] != "IN-USER,com.example.b,REJECT" {
				t.Fatalf("second policy rule: %q", rules[i+1])
			}
			i += 2
			for _, want := range append(captiveRulesForTest(), systemRules...) {
				if rules[i] != want {
					t.Fatalf("built-in rule %q at %d, got %q", want, i, rules[i])
				}
				i++
			}
			if i != len(rules)-1 || rules[i] != mc.match {
				t.Fatalf("the mode's MATCH must be the last and only remaining rule: %v", rules[i:])
			}
			for _, r := range rules {
				if strings.HasPrefix(r, "RULE-SET") {
					t.Errorf("a RULE-SET line in %s mode: %q", mc.mode, r)
				}
			}
		}
	}
}

func captiveRulesForTest() []string {
	var out []string
	for _, h := range captiveHosts {
		out = append(out, "DOMAIN,"+h+",DIRECT")
	}
	return out
}

func TestEventJSONCarriesModeOnlyWhenSet(t *testing.T) {
	var with map[string]any
	if err := json.Unmarshal([]byte(Event{Port: 1, At: time.UnixMilli(1), HasDecision: true, Rule: "Match", Mode: ModeGlobal}.JSON()), &with); err != nil {
		t.Fatal(err)
	}
	if with["mode"] != "global" {
		t.Errorf("mode %v, want global", with["mode"])
	}
	if strings.Contains(Event{Port: 1, At: time.UnixMilli(1), HasDecision: true, Rule: "InUser"}.JSON(), `"mode"`) {
		t.Error("the mode field must be omitted when empty")
	}
}

// A flow that hits the mode's MATCH carries the mode, from the first event on; a policy hit and a built-in block do not.
// 直连: a 跟随默认 flow reaches the local echo server directly, the strict app still never exits DIRECT.
func TestDirectModeDecisionsAndStrictGuard(t *testing.T) {
	localProbes(t)
	echo, accepted := echoServer(t)
	live, relayed := socksServer(t, echo)
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup, "IN-USER,com.example.loose,"+SelectGroup) + modeBlock("MATCH,DIRECT")
	port, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, port, secret, SelectGroup, "Live")
	events := collectEvents(t)

	// No policy: direct, through the mode.
	conn := dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.free"}, 54001, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	evs := events.end(t, 54001)
	for _, ev := range evs {
		if ev.Mode != ModeDirect || ev.Rule != "Match" || chainLast(ev) != "DIRECT" {
			t.Errorf("free flow event %+v, want mode direct on Match to DIRECT", ev)
		}
	}
	if accepted.Load() != 1 || relayed.Load() != 0 {
		t.Fatalf("accepted %d relayed %d, want 1 and 0", accepted.Load(), relayed.Load())
	}

	// A policy hit: the node relays it, no mode on any of its events.
	conn = dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.loose"}, 54002, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	for _, ev := range events.end(t, 54002) {
		if ev.Mode != "" || ev.Rule != "InUser" {
			t.Errorf("policy flow event %+v, want no mode", ev)
		}
	}
	if relayed.Load() != 1 {
		t.Fatalf("relayed %d, want 1", relayed.Load())
	}

	// A strict app with 节点选择 set to DIRECT by hand is still refused; the mode is not involved.
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	acceptedBefore := accepted.Load() // the node's relay reached the echo server once as well
	conn = dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.strict"}, 54003, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatal("a strict flow got through under the 直连 mode")
	}
	if ev := events.endWithin(t, 54003, 3*time.Second); ev.Failure != "strict-direct" || ev.Mode != "" {
		t.Errorf("strict flow event: failure %q mode %q", ev.Failure, ev.Mode)
	}
	if accepted.Load() != acceptedBefore {
		t.Errorf("accepted %d, the strict flow reached the destination", accepted.Load())
	}

	// The local network is a built-in block: direct, and not the mode's.
	lport, laccepted := linkLocalEcho(t)
	conn = dialFlags(t, linkLocalHost, lport, Identity{User: "com.example.free"}, 54004, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	for _, ev := range events.end(t, 54004) {
		if ev.Mode != "" || ev.Rule != "AND" || laccepted.Load() != 1 {
			t.Errorf("local-network event %+v, want no mode", ev)
		}
	}
}

// 全局 follows 节点选择 as it stands, and a failed dial through the mode's MATCH carries the mode as well.
func TestGlobalModeFollowsTheSelectionAndStampsFailures(t *testing.T) {
	echo, accepted := echoServer(t)
	live, relayed := socksServer(t, echo)
	port, secret := startCoreWithLinks(t, socksLink(live, "Live"), policyBlock("IN-USER,com.example.d,DIRECT")+modeBlock("MATCH,节点选择"))
	events := collectEvents(t)

	selectNode(t, port, secret, SelectGroup, "Live")
	conn := dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.free"}, 54010, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	for _, ev := range events.end(t, 54010) {
		if ev.Mode != ModeGlobal || chainLast(ev) != "Live" || len(ev.Chain) != 2 {
			t.Errorf("global flow event %+v, want mode global through 节点选择 to the node", ev)
		}
	}
	if relayed.Load() != 1 {
		t.Fatalf("relayed %d, want 1", relayed.Load())
	}

	// 节点选择 set to DIRECT by hand: global traffic is direct.
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	conn = dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.free"}, 54011, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	if ev := lastEvent(events.end(t, 54011)); ev.Mode != ModeGlobal || chainLast(ev) != "DIRECT" {
		t.Errorf("event %+v, want global to DIRECT", ev)
	}

	// The policy app is untouched by the mode.
	conn = dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.d"}, 54012, 0)
	expectEcho(t, conn)
	_ = conn.Close()
	if ev := lastEvent(events.end(t, 54012)); ev.Mode != "" || ev.Rule != "InUser" {
		t.Errorf("policy event %+v, want no mode", ev)
	}
	if accepted.Load() != 3 {
		t.Errorf("accepted %d, want 3", accepted.Load())
	}

	// A refused dial (nothing listens): the failure event still carries the mode.
	conn = dialFlags(t, "127.0.0.1", 1, Identity{User: "com.example.free"}, 54013, 0)
	_, _ = tryEcho(conn, 3*time.Second)
	if ev := events.endWithin(t, 54013, 3*time.Second); ev.Failure == "" || ev.Mode != ModeGlobal {
		t.Errorf("failed dial event %+v, want a failure with mode global", ev)
	}
}

// The mode is read from the published config: a reload back to the stored rules drops it, an event made before the
// switch keeps the mode it was decided under.
func TestModeFollowsTheApplyAndOldEventsKeepTheirMode(t *testing.T) {
	echo, _ := echoServer(t)
	startCore(t, modeBlock("MATCH,DIRECT"))
	events := collectEvents(t)

	conn := dialFrom(t, "127.0.0.1", echo, barApp, 54020)
	expectEcho(t, conn)
	waitFor(t, func() bool { return len(events.forPort(54020)) == 1 })

	// Back to 规则 while the connection is open: it ends carrying the mode it was decided under.
	if _, err := Reload("MATCH,DIRECT"); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	for _, ev := range events.end(t, 54020) {
		if ev.Mode != ModeDirect {
			t.Errorf("event %+v, want mode direct as decided", ev)
		}
	}
	conn = dialFrom(t, "127.0.0.1", echo, barApp, 54021)
	expectEcho(t, conn)
	_ = conn.Close()
	for _, ev := range events.end(t, 54021) {
		if ev.Mode != "" || ev.Rule != "Match" {
			t.Errorf("after the reload event %+v, want the stored rules' MATCH without a mode", ev)
		}
	}

	// And into global again.
	if _, err := Reload(modeBlock("MATCH,DIRECT")); err != nil {
		t.Fatal(err)
	}
	conn = dialFrom(t, "127.0.0.1", echo, barApp, 54022)
	expectEcho(t, conn)
	_ = conn.Close()
	if ev := lastEvent(events.end(t, 54022)); ev.Mode != ModeDirect {
		t.Errorf("event %+v, want mode direct", ev)
	}
}

// UDP: the destination that hits the mode's MATCH carries it; rule-managed DIRECT still goes through the core.
func TestUDPDirectModeCarriesTheMode(t *testing.T) {
	startCore(t, policyBlock("IN-USER,com.example.d,DIRECT")+modeBlock("MATCH,DIRECT"))
	events := collectEvents(t)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, Identity{User: "com.example.free"}, 54030, 0)
	app.expectEcho(lo(echo.port), []byte("hello udp"))
	app.send([]byte{udpControl})
	for _, ev := range events.end(t, 54030) {
		if ev.HasDecision && (ev.Mode != ModeDirect || ev.Rule != "Match") {
			t.Errorf("UDP event %+v, want mode direct", ev)
		}
	}

	policyApp := openUDPFlow(t, Identity{User: "com.example.d"}, 54031, 0)
	policyApp.expectEcho(lo(echo.port), []byte("hello"))
	policyApp.send([]byte{udpControl})
	for _, ev := range events.end(t, 54031) {
		if ev.Mode != "" {
			t.Errorf("UDP policy event %+v, want no mode", ev)
		}
	}
}

// Rule sets stay configured in every mode: the mode's rules text has no RULE-SET line, yet the provider is kept (same object,
// still listed), and the stored rules come back exactly when the mode returns to 规则.
func TestRuleSetsStayConfiguredUnderAMode(t *testing.T) {
	o := newOneSet(t, 3600, "a.example")
	o.srv.set("/a.mrs", o.set.content)
	prof := Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}
	stored := "RULE-SET,a,REJECT\nMATCH," + SelectGroup
	startProfile(t, Options{Rules: stored, Profile: profileJSON(t, prof), SnapshotDir: o.snap})
	provider := currentRuleSets()["a"]
	if rule, _, target := matchRoute(t, "www.a.example", nil); rule != "RuleSet" || target != "REJECT" {
		t.Fatalf("stored rules: %s -> %s", rule, target)
	}

	res, err := apply(t, currentLinks(), modeBlock("MATCH,DIRECT"), prof)
	if err != nil || len(res.RuleSets) != 1 {
		t.Fatalf("apply the mode: %+v %v", res, err)
	}
	if currentRuleSets()["a"] != provider {
		t.Error("the provider was rebuilt for a mode change")
	}
	if rule, _, target := matchRoute(t, "www.a.example", nil); rule != "Match" || target != "DIRECT" {
		t.Errorf("under 直连: %s -> %s, want Match -> DIRECT", rule, target)
	}
	if got := liveMode.Load(); got != ModeDirect {
		t.Errorf("live mode %v", got)
	}

	if _, err := apply(t, currentLinks(), stored, prof); err != nil {
		t.Fatal(err)
	}
	if rule, _, target := matchRoute(t, "www.a.example", nil); rule != "RuleSet" || target != "REJECT" {
		t.Errorf("back on 规则: %s -> %s, want the stored rule set again", rule, target)
	}
	if got := liveMode.Load(); got != "" {
		t.Errorf("live mode %v after 规则", got)
	}
}

// A decision is stamped only when its chain agrees with the live mode: a switch while a connection was being set up must
// not label a proxied connection 直连, nor a direct one 全局.
func TestModeIsStampedOnlyWhenTheChainAgrees(t *testing.T) {
	t.Cleanup(func() { setLiveMode("") })
	for name, tc := range map[string]struct {
		live  string
		rule  string
		chain []string
		want  string
	}{
		"direct, direct exit":         {ModeDirect, "Match", []string{"DIRECT"}, ModeDirect},
		"direct, decided via proxy":   {ModeDirect, "Match", []string{SelectGroup, "Live"}, ""},
		"direct, group to direct":     {ModeDirect, "Match", []string{SelectGroup, "DIRECT"}, ""},
		"direct, no chain":            {ModeDirect, "Match", nil, ""},
		"global, through the group":   {ModeGlobal, "Match", []string{SelectGroup, "Live"}, ModeGlobal},
		"global, group set to DIRECT": {ModeGlobal, "Match", []string{SelectGroup, "DIRECT"}, ModeGlobal},
		"global, decided as direct":   {ModeGlobal, "Match", []string{"DIRECT"}, ""},
		"global, no chain":            {ModeGlobal, "Match", nil, ""},
		"rule mode":                   {"", "Match", []string{"DIRECT"}, ""},
		"a policy rule":               {ModeDirect, "InUser", []string{"DIRECT"}, ""},
	} {
		liveMode.Store(tc.live)
		if got := modeOf(tc.rule, tc.chain); got != tc.want {
			t.Errorf("%s: mode %q, want %q", name, got, tc.want)
		}
	}
}
