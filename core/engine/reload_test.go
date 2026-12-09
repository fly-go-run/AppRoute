package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	fooApp = Identity{Process: "Foo", ProcessPath: "/Applications/Foo.app/Contents/MacOS/Foo", User: "com.example.foo"}
	barApp = Identity{Process: "Bar", ProcessPath: "/Applications/Bar.app/Contents/MacOS/Bar", User: "com.example.bar"}
)

// policyBlock wraps rule lines the way RoutingRules.compose does.
func policyBlock(lines ...string) string {
	return PolicyHeader + "\n" + strings.Join(lines, "\n") + "\n" + PolicyFooter + "\n"
}

func controllerDo(t *testing.T, port int, secret, method, path, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func selectedNode(t *testing.T, port int, secret string) string {
	t.Helper()
	code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies/"+url.PathEscape(SelectGroup), "")
	if code != 200 {
		t.Fatalf("GET proxies: %d %s", code, body)
	}
	var v struct {
		Now string `json:"now"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	return v.Now
}

func TestReloadSwapsRulesAndKeepsOpenConnections(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)

	open := dial(t, "127.0.0.1", port, fooApp)
	expectEcho(t, open)

	missing, err := Reload("IN-USER,com.example.foo,REJECT\nMATCH,DIRECT")
	if err != nil || len(missing) != 0 {
		t.Fatalf("reload: missing=%v err=%v", missing, err)
	}
	// The connection opened before the reload keeps working...
	expectEcho(t, open)
	// ...a new one from the same app is now rejected, other apps are unaffected.
	before := accepted.Load()
	conn := dial(t, "127.0.0.1", port, fooApp)
	expectRefusedSince(t, conn, accepted, before)
	expectEcho(t, dial(t, "127.0.0.1", port, barApp))

	// And back: the next reload lifts the block for new connections.
	if _, err := Reload("MATCH,DIRECT"); err != nil {
		t.Fatal(err)
	}
	expectEcho(t, dial(t, "127.0.0.1", port, fooApp))
	expectEcho(t, open)
}

// expectRefusedSince is expectRefused for a destination that already accepted other connections.
func expectRefusedSince(t *testing.T, conn net.Conn, accepted *atomic.Int32, before int32) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("hello"))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("expected the connection to be closed, read %d bytes err %v", n, err)
	}
	if accepted.Load() != before {
		t.Fatalf("a rejected flow reached the destination")
	}
}

func TestReloadKeepsSelectedNodeAndProxies(t *testing.T) {
	port, secret := startCore(t, "MATCH,"+SelectGroup)
	code, body := controllerDo(t, port, secret, http.MethodPut, "/proxies/"+url.PathEscape(SelectGroup), `{"name":"JP-Hy2"}`)
	if code != 204 {
		t.Fatalf("select node: %d %s", code, body)
	}
	if got := selectedNode(t, port, secret); got != "JP-Hy2" {
		t.Fatalf("selected %q before reload", got)
	}
	groupBefore := cur.Load().exits[SelectGroup]
	nodeBefore := cur.Load().exits["JP-Hy2"]

	if _, err := Reload(policyBlock("IN-USER,com.example.foo,"+SelectGroup) + "MATCH," + SelectGroup); err != nil {
		t.Fatal(err)
	}
	if got := selectedNode(t, port, secret); got != "JP-Hy2" {
		t.Fatalf("selected %q after reload, want JP-Hy2", got)
	}
	// Same objects: nothing was rebuilt (ApplyConfig would create new proxy objects).
	if cur.Load().exits[SelectGroup] != groupBefore || cur.Load().exits["JP-Hy2"] != nodeBefore {
		t.Fatal("reload replaced the proxy objects")
	}
	if got := controllerStatus(t, port, "Bearer "+secret); got != 200 {
		t.Fatalf("controller after reload: %d", got)
	}
}

func TestReloadMissingTargetBecomesReject(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)

	rules := policyBlock(
		"IN-USER,com.example.foo,Deleted Group",
		"IN-USER,com.example.bar,DIRECT",
		"PROCESS-PATH,/usr/local/bin/tool,Deleted Group",
	) + "MATCH,DIRECT"
	missing, err := Reload(rules)
	if err != nil {
		t.Fatalf("a missing policy target must not fail the reload: %v", err)
	}
	if !reflect.DeepEqual(missing, []string{"Deleted Group"}) {
		t.Fatalf("missing = %v", missing)
	}
	if got := MissingTargets(); !reflect.DeepEqual(got, []string{"Deleted Group"}) {
		t.Fatalf("MissingTargets = %v", got)
	}
	// Fail closed: REJECT, not DIRECT.
	expectRefused(t, dial(t, "127.0.0.1", port, fooApp), accepted)
	expectRefused(t, dial(t, "127.0.0.1", port, Identity{Process: "tool", ProcessPath: "/usr/local/bin/tool"}), accepted)
	expectEcho(t, dial(t, "127.0.0.1", port, barApp))

	// A reload without missing targets clears the report.
	if missing, err := Reload("MATCH,DIRECT"); err != nil || len(missing) != 0 || len(MissingTargets()) != 0 {
		t.Fatalf("missing=%v err=%v now=%v", missing, err, MissingTargets())
	}
}

func TestStartWithMissingPolicyTarget(t *testing.T) {
	port, secret := freePort(t), "test-secret"
	rules := policyBlock("IN-USER,com.example.foo,Gone") + "MATCH,DIRECT"
	info, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: rules, ControllerPort: port, ControllerSecret: secret})
	if err != nil {
		t.Fatalf("start must not fail: %v", err)
	}
	t.Cleanup(Stop)
	if !reflect.DeepEqual(info.MissingTargets, []string{"Gone"}) || !reflect.DeepEqual(MissingTargets(), []string{"Gone"}) {
		t.Fatalf("info=%v last=%v", info.MissingTargets, MissingTargets())
	}
	echo, accepted := echoServer(t)
	expectRefused(t, dial(t, "127.0.0.1", echo, fooApp), accepted)
}

func TestBadReloadKeepsPreviousRules(t *testing.T) {
	startCore(t, "IN-USER,com.example.foo,REJECT\nMATCH,DIRECT")
	port, accepted := echoServer(t)

	for _, bad := range []string{
		"NOT-A-RULE,x,DIRECT",
		"IN-USER,com.example.bar,Unknown Target\nMATCH,DIRECT", // user rules (no policy header) keep mihomo's strict check
		"IN-USER,com.example.bar",
	} {
		if _, err := Reload(bad); err == nil {
			t.Fatalf("reload of %q must fail", bad)
		}
	}
	// Previous rules still apply.
	expectRefused(t, dial(t, "127.0.0.1", port, fooApp), accepted)
	expectEcho(t, dial(t, "127.0.0.1", port, barApp))
}

func TestReloadRequiresRunningCore(t *testing.T) {
	Stop()
	if _, err := Reload("MATCH,DIRECT"); err == nil {
		t.Fatal("reload must fail while the core is stopped")
	}
}

// The extension pre-fills InUser with the outer app's bundle id, so one IN-USER policy covers helper processes.
func TestInUserBundleIDCoversHelpers(t *testing.T) {
	startCore(t, "IN-USER,com.google.Chrome,REJECT\nMATCH,DIRECT")
	port, accepted := echoServer(t)

	helper := Identity{
		Process:     "Google Chrome Helper",
		ProcessPath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
		User:        "com.google.Chrome",
	}
	expectRefused(t, dial(t, "127.0.0.1", port, helper), accepted)
	expectEcho(t, dial(t, "127.0.0.1", port, Identity{Process: "Other", User: "com.google.Chrome.canary"}))
}

// The exact text RoutingRules.compose produces (see Tests/RoutingRulesTests.swift), followed by a user rule whose
// target is not a node or group of this config: only the policy lines are rewritten.
func TestParseRulesPolicyBlockIsBoundedByMarkers(t *testing.T) {
	targets := map[string]bool{"DIRECT": true, "REJECT": true, SelectGroup: true, "HK": true}
	text := "# 应用策略（由 AppRoute 生成）\nIN-USER,com.a,HK\nIN-USER,com.b,Gone\nPROCESS-PATH,/x/y,Gone2\nIN-USER,com.c,Gone\n# 应用策略结束\n" +
		"IN-USER,com.d,GLOBAL\nPROCESS-PATH,/u/v,GLOBAL\nMATCH,DIRECT"
	p := parseRules(text, targets, nil)
	p.rules, p.lines = userRules(p)
	want := []string{"IN-USER,com.a,HK", "IN-USER,com.b,REJECT", "PROCESS-PATH,/x/y,REJECT", "IN-USER,com.c,REJECT",
		"IN-USER,com.d,GLOBAL", "PROCESS-PATH,/u/v,GLOBAL", "MATCH,DIRECT"}
	if !reflect.DeepEqual(p.rules, want) || !p.hasMatch || !reflect.DeepEqual(p.missing, []string{"Gone", "Gone2"}) {
		t.Fatalf("rules=%v hasMatch=%v missing=%v", p.rules, p.hasMatch, p.missing)
	}
	if !reflect.DeepEqual(p.lines, []int{2, 3, 4, 5, 7, 8, 9}) {
		t.Fatalf("lines=%v", p.lines)
	}
}

func TestParseRulesWithoutCompleteMarkerPairHasNoPolicyBlock(t *testing.T) {
	targets := map[string]bool{"DIRECT": true}
	for _, text := range []string{
		"IN-USER,com.a,Unknown",
		PolicyHeader + "\nIN-USER,com.a,Unknown",                  // header without footer
		PolicyFooter + "\nIN-USER,com.a,Unknown\n" + PolicyHeader, // footer before header
	} {
		p := parseRules(text, targets, nil)
		p.rules, _ = userRules(p)
		if len(p.missing) != 0 || p.rules[0] != "IN-USER,com.a,Unknown" {
			t.Fatalf("%q: rules=%v missing=%v", text, p.rules, p.missing)
		}
	}
}

// A user rule right after the generated block that names an unknown target is not rewritten to REJECT: mihomo's
// parser rejects it, so the reload fails and the previous rules stay.
func TestUserRuleAfterPolicyBlockKeepsStrictCheck(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, accepted := echoServer(t)
	rules := policyBlock("IN-USER,com.example.foo,"+SelectGroup) + "IN-USER,com.example.bar,Unknown Target\nMATCH,DIRECT"
	if _, err := Reload(rules); err == nil {
		t.Fatal("a user rule with an unknown target must fail the reload, not become REJECT")
	}
	expectEcho(t, dial(t, "127.0.0.1", port, fooApp))
	_ = accepted
}

// mihomo's parse errors quote the rule line; a pasted credential must not reach the error (log or reply).
func TestParseErrorsNeverQuoteRuleText(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	secret := "vless://11111111-2222-3333-4444-555555555555@secret-host.example.com:443"
	for _, rules := range []string{
		"MATCH,DIRECT\n" + secret,                        // not a rule: line 2
		"# c\n\n" + secret + "\nMATCH,DIRECT",            // line 3
		"DOMAIN,x.com," + secret + "\nMATCH,DIRECT",      // unknown target
		"IN-USER," + secret + ",Unknown\nMATCH,DIRECT",   // unknown target
		"NOT-A-RULE," + secret + ",DIRECT\nMATCH,DIRECT", // unknown rule type
	} {
		_, err := Reload(rules)
		if err == nil {
			t.Fatalf("reload of %q must fail", rules)
		}
		for _, leak := range []string{"vless", "11111111", "secret-host", "@"} {
			if strings.Contains(err.Error(), leak) {
				t.Fatalf("error %q leaks %q", err, leak)
			}
		}
		var ruleErr *RuleError
		if !errors.As(err, &ruleErr) {
			t.Fatalf("error %q is not a RuleError", err)
		}
	}
	_, err := Reload("# c\n\nMATCH,DIRECT\n" + secret)
	var ruleErr *RuleError
	if !errors.As(err, &ruleErr) || ruleErr.Line != 4 {
		t.Fatalf("want line 4, got %v", err)
	}
}

func TestStartParseErrorNeverQuotesRuleText(t *testing.T) {
	secret := "vless://11111111-2222-3333-4444-555555555555@secret-host.example.com:443"
	_, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "MATCH,DIRECT\n" + secret, ControllerPort: freePort(t), ControllerSecret: "x"})
	if err == nil {
		t.Fatal("expected an error")
	}
	t.Cleanup(Stop)
	if strings.Contains(err.Error(), "vless") || strings.Contains(err.Error(), "secret-host") || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error %q", err)
	}
}
