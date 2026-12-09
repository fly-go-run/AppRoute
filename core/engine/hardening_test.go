package engine

import (
	V2Dns "github.com/fly-go-run/AppRoute/V2/dns"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"

	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// socksServer is a minimal no-auth SOCKS5 server (CONNECT only) that counts the connections it relays to destination
// port `only` (every connection when 0; health checks also pass through it, so tests count the echo port). Nodes
// defined as socks5 links to it carry real traffic in tests without any external service.
func socksServer(t *testing.T, only int) (port int, relayed *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	relayed = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 262)
				if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 {
					return
				}
				if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 1 {
					return
				}
				var host string
				switch buf[3] {
				case 1:
					if _, err := io.ReadFull(c, buf[:4]); err != nil {
						return
					}
					host = net.IP(append([]byte(nil), buf[:4]...)).String()
				case 3:
					if _, err := io.ReadFull(c, buf[:1]); err != nil {
						return
					}
					n := int(buf[0])
					if _, err := io.ReadFull(c, buf[:n]); err != nil {
						return
					}
					host = string(buf[:n])
				case 4:
					if _, err := io.ReadFull(c, buf[:16]); err != nil {
						return
					}
					host = net.IP(append([]byte(nil), buf[:16]...)).String()
				default:
					return
				}
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				dst, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(buf[:2]))))
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				if only == 0 || int(binary.BigEndian.Uint16(buf[:2])) == only {
					relayed.Add(1)
				}
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
				_, _ = io.Copy(c, dst)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, relayed
}

func socksLink(port int, name string) string {
	return fmt.Sprintf("socks5://127.0.0.1:%d#%s", port, name)
}

// localProbes serves the three health-check URLs the core uses: 204 for 自动选择, 200 for the fallback groups, and
// restores the production values at the end. Everything runs on loopback, so DIRECT reaches it and so does a SOCKS node.
func localProbes(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// mihomo records delays in whole milliseconds and treats 0 as "unknown": a loopback answer must take a while.
		time.Sleep(20 * time.Millisecond)
		if r.URL.Path == "/204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	oldFB, oldFBI, oldAuto, oldAutoI := fallbackProbeURL, fallbackCheckInterval, autoTestURL, autoCheckInterval
	fallbackProbeURL, fallbackCheckInterval = srv.URL+"/", 1
	autoTestURL, autoCheckInterval = srv.URL+"/204", 1
	t.Cleanup(func() {
		fallbackProbeURL, fallbackCheckInterval, autoTestURL, autoCheckInterval = oldFB, oldFBI, oldAuto, oldAutoI
		srv.Close()
	})
}

// The hidden fallback groups react after two failures (自动选择 keeps 3, see the group options test).
func TestFallbackMaxFailedTimes(t *testing.T) {
	groups := fallbackGroupConfigs([]string{"HK" + FallbackSuffix, AutoGroup + FallbackSuffix}, map[string]bool{"HK": true, AutoGroup: true})
	if len(groups) != 2 {
		t.Fatalf("groups = %v", groups)
	}
	for _, g := range groups {
		if g.MaxFailed != 2 {
			t.Errorf("group %v max-failed-times = %v, want 2", g.Name, g.MaxFailed)
		}
	}
}

func TestFallbackMembersAndOrder(t *testing.T) {
	// A normal target: [target, 自动选择, DIRECT]; 自动选择 itself: [自动选择, DIRECT] (no duplicate member).
	got := map[string][]string{}
	for _, g := range fallbackGroupConfigs([]string{"HK" + FallbackSuffix, AutoGroup + FallbackSuffix, SelectGroup + FallbackSuffix}, map[string]bool{"HK": true, AutoGroup: true, SelectGroup: true}) {
		got[g.Name] = g.Members
	}
	want := map[string][]string{
		"HK" + FallbackSuffix:        {"HK", AutoGroup, "DIRECT"},
		AutoGroup + FallbackSuffix:   {AutoGroup, "DIRECT"},
		SelectGroup + FallbackSuffix: {SelectGroup, AutoGroup, "DIRECT"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("members = %v", got)
	}

	// Same through a running core: the live group's members in the tunnel.
	startCore(t, policyBlock("IN-USER,com.example.foo,JP-Hy2"+FallbackSuffix, "IN-USER,com.example.bar,"+AutoGroup+FallbackSuffix)+"MATCH,DIRECT")
	members := func(name string) (names []string) {
		g, ok := cur.Load().exits[name].(V2X.Chooser)
		if !ok || cur.Load().exits[name].(V2X.Reporter).Info().Type != "fallback" {
			t.Fatalf("%q is not a fallback group", name)
		}
		for _, p := range g.Members() {
			names = append(names, p.Name())
		}
		return names
	}
	if got := members("JP-Hy2" + FallbackSuffix); !reflect.DeepEqual(got, []string{"JP-Hy2", AutoGroup, "DIRECT"}) {
		t.Fatalf("live members = %v", got)
	}
	if got := members(AutoGroup + FallbackSuffix); !reflect.DeepEqual(got, []string{AutoGroup, "DIRECT"}) {
		t.Fatalf("live members of the 自动选择 fallback = %v", got)
	}
}

// The probe is HTTPS, expects 200, and is not the URL 自动选择 uses (gstatic is unreachable directly on a mainland
// network, which would make DIRECT look dead).
func TestFallbackProbeWorksForDirectAndProxy(t *testing.T) {
	useProductionProbes(t)
	if !strings.HasPrefix(fallbackProbeURL, "https://") || fallbackProbeStatus != "200" || fallbackProbeURL == probeURL {
		t.Fatalf("probe %q status %q", fallbackProbeURL, fallbackProbeStatus)
	}
}

// 自动选择 has a live node but the target is dead: the app goes through that node, not DIRECT. With every node dead
// (target and 自动选择's) it ends on DIRECT, and a probe that only the live paths can answer decides.
func TestFallbackOrderTargetThenAutoThenDirect(t *testing.T) {
	localProbes(t)
	port, accepted := echoServer(t)
	live, relayed := socksServer(t, port)
	dead := freePort(t)
	links := socksLink(dead, "Dead") + "\n" + socksLink(live, "Live")
	startCoreWithLinks(t, links, policyBlock("IN-USER,com.example.foo,Dead"+FallbackSuffix)+"MATCH,DIRECT")

	// Right after the start nothing has been measured through 自动选择 yet, so flows may go DIRECT for a moment; once the
	// health checks (kept alive by this traffic, the groups are lazy) have run, the live node takes over.
	for deadline := time.Now().Add(15 * time.Second); relayed.Load() == 0; time.Sleep(100 * time.Millisecond) {
		_ = echoOnce(port, fooApp)
		if time.Now().After(deadline) {
			t.Fatal("flows never moved from DIRECT to the live node of 自动选择")
		}
	}
	beforeRelayed, beforeAccepted := relayed.Load(), accepted.Load()
	for i := 0; i < 3; i++ {
		if err := echoOnce(port, fooApp); err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
	}
	if d := relayed.Load() - beforeRelayed; d != 3 {
		t.Fatalf("%d of 3 flows used the live node of 自动选择", d)
	}
	if d := accepted.Load() - beforeAccepted; d != 3 {
		t.Fatalf("destination accepted %d flows", d)
	}
}

func TestDeadTargetAndDeadAutoEndOnDirect(t *testing.T) {
	for _, target := range []string{"Dead1", AutoGroup} {
		t.Run(target, func(t *testing.T) {
			localProbes(t)
			links := socksLink(freePort(t), "Dead1") + "\n" + socksLink(freePort(t), "Dead2")
			startCoreWithLinks(t, links, policyBlock("IN-USER,com.example.foo,"+target+FallbackSuffix, "IN-USER,com.example.bar,"+target)+"MATCH,DIRECT")
			port, accepted := echoServer(t)

			eventuallyEcho(t, port, fooApp, 15*time.Second)
			for i := 0; i < 3; i++ {
				if err := echoOnce(port, fooApp); err != nil {
					t.Fatalf("flow %d after fallback: %v", i, err)
				}
			}
			// The strict app keeps failing: nothing of it reaches the destination.
			before := accepted.Load()
			if err := echoOnce(port, barApp); err == nil {
				t.Fatal("a strict app's flow got through dead nodes")
			}
			if accepted.Load() != before {
				t.Fatal("a strict app's flow reached the destination")
			}
		})
	}
}

// The 自动选择 tuning, the fallback groups and the DNS defaults are what the native runtime is built from, and the live
// groups have members.
func TestGeneratedGroupOptions(t *testing.T) {
	useProductionProbes(t)
	rules := policyBlock("IN-USER,com.a,"+SelectGroup+FallbackSuffix, "IN-USER,com.b,"+AutoGroup+FallbackSuffix, "IN-USER,com.c,JP-Hy2"+FallbackSuffix) + "MATCH,DIRECT"
	o := Options{ShareLinks: testLinks, Rules: rules, ControllerPort: 19190, ControllerSecret: "s"}
	groups := nativeGroupsOf(t, o)
	if len(groups) != 5 {
		t.Fatalf("groups = %v", groupNames(groups))
	}
	auto := groups[AutoGroup]
	if auto.Tolerance != 100 || auto.Expected != "204" || auto.MaxFailed != 3 || auto.URL != probeURL {
		t.Errorf("自动选择 options = %v", auto)
	}
	dns := nativeDNSConfig(nodeSet{})
	if !reflect.DeepEqual(dns.Direct, []V2Dns.Server{{Kind: V2Dns.System}}) {
		t.Errorf("direct nameservers = %v", dns.Direct)
	}
	if len(dns.Main) == 0 {
		t.Error("the public resolvers for proxied lookups are gone")
	}

	startCore(t, rules)
	for _, name := range []string{SelectGroup, AutoGroup, SelectGroup + FallbackSuffix, AutoGroup + FallbackSuffix, "JP-Hy2" + FallbackSuffix} {
		g, ok := cur.Load().exits[name].(V2X.Chooser)
		if !ok {
			t.Fatalf("%q is not a group", name)
		}
		if len(g.Members()) == 0 {
			t.Fatal("configured group has no members")
		}
	}
}

// An empty group refuses instead of dialling direct.
func TestEmptyGroupRefusesInsteadOfDirect(t *testing.T) {
	port, accepted := echoServer(t)
	for _, kind := range []groupKind{kindSelect, kindURLTest, kindFallback} {
		g, err := nativeGroup(groupSpec{Name: "Empty", Kind: kind, Empty: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r, err := g.DialTCP(t.Context(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: uint16(port)}})
		if err == nil {
			_, writeErr := r.Conn.Write([]byte("must be rejected"))
			r.Conn.Close()
			if writeErr == nil {
				t.Fatal("empty group accepted traffic")
			}
		}
		g.Close()
	}
	if accepted.Load() != 0 {
		t.Fatal("empty group dialed direct")
	}
}

// builtinRuleLines are the rules the core inserts after the policy block: the captive hosts, then the system services.
func builtinRuleLines() []string {
	var out []string
	for _, h := range captiveHosts {
		out = append(out, "DOMAIN,"+h+",DIRECT")
	}
	return append(out, systemRules...)
}

func TestCaptiveRulesBetweenPolicyAndUserRules(t *testing.T) {
	targets := map[string]bool{"DIRECT": true, "REJECT": true, SelectGroup: true, "HK": true}
	text := policyBlock("IN-USER,com.a,HK", "IN-USER,com.b,Gone") + "PROCESS-NAME,curl,REJECT\nMATCH,DIRECT"
	p := parseRules(text, targets, nil)
	captive := builtinRuleLines()
	// The local-network block is the very first thing (LAN1), the intranet block (IN1) right after it, above the policies.
	want := append(append(append(append([]string(nil), localNetworkRules...), intranetRules(nil)...), "IN-USER,com.a,HK", "IN-USER,com.b,REJECT"), captive...)
	want = append(want, "PROCESS-NAME,curl,REJECT", "MATCH,DIRECT")
	if !reflect.DeepEqual(p.rules, want) {
		t.Fatalf("rules = %v", p.rules)
	}
	// Source lines: policy lines and user lines keep theirs; the built-in blocks have none.
	var wantLines []int
	for range localNetworkRules {
		wantLines = append(wantLines, 0)
	}
	for range intranetRules(nil) {
		wantLines = append(wantLines, 0)
	}
	wantLines = append(wantLines, 2, 3)
	for range captive {
		wantLines = append(wantLines, 0)
	}
	wantLines = append(wantLines, 5, 6)
	if !reflect.DeepEqual(p.lines, wantLines) {
		t.Fatalf("lines = %v", p.lines)
	}
	// Not policy lines: nothing of the block is reported missing or rewritten.
	if !reflect.DeepEqual(p.missing, []string{"Gone"}) {
		t.Fatalf("missing = %v", p.missing)
	}
	for _, h := range []string{"captive.apple.com", "www.apple.com", "connectivitycheck.gstatic.com", "www.msftconnecttest.com", "detectportal.firefox.com", "nmcheck.gnome.org"} {
		if !strings.Contains(strings.Join(p.rules, "\n"), "DOMAIN,"+h+",DIRECT") {
			t.Errorf("no captive rule for %s", h)
		}
	}

	// Without a policy block they come right after the local-network block (captive hosts, then the system services).
	local := len(localNetworkRules) + len(intranetRules(nil)) // the 内网域名 block (IN1) follows the local-network block
	p = parseRules("PROCESS-NAME,curl,REJECT\nMATCH,DIRECT", targets, nil)
	if len(p.rules) != local+len(captive)+2 || p.rules[local] != captive[0] || p.rules[local+len(captive)] != "PROCESS-NAME,curl,REJECT" {
		t.Fatalf("rules = %v", p.rules)
	}

	// A captive or system-services block already in the text (re-composed rules) is replaced, never duplicated; other
	// lines keep their source line numbers.
	again := PolicyHeader + "\nIN-USER,com.a,HK\n" + PolicyFooter + "\n" + CaptiveHeader + "\nDOMAIN,old.example,DIRECT\n" + CaptiveFooter + "\n" +
		SystemHeader + "\nDOMAIN-SUFFIX,old-system.example,DIRECT\n" + SystemFooter + "\nPROCESS-NAME,curl,REJECT\n"
	p = parseRules(again, targets, nil)
	if joined := strings.Join(p.rules, "\n"); strings.Contains(joined, "old.example") || strings.Contains(joined, "old-system.example") || len(p.rules) != local+1+len(captive)+1 {
		t.Fatalf("rules = %v", p.rules)
	}
	if last := p.lines[len(p.lines)-1]; last != 10 {
		t.Fatalf("source line of the user rule = %d, want 10", last)
	}
}

// At runtime the order is what mihomo matches: an app's policy first, then the captive hosts, then the user's rules.
func TestCaptiveRulesLiveOrder(t *testing.T) {
	startCore(t, policyBlock("IN-USER,com.example.foo,REJECT")+"PROCESS-NAME,curl,REJECT\nMATCH,DIRECT")
	var got []string
	for _, r := range cur.Load().rules {
		if r.Type == "AND" { // the local-network block (LAN1); its payloads are pinned in TestLocalNetworkPreviewRoutes
			got = append(got, "AND,")
			continue
		}
		got = append(got, r.Type+","+r.Payload)
	}
	var want []string
	for range localNetworkRules {
		want = append(want, "AND,")
	}
	for range intranetRules(nil) {
		want = append(want, "AND,") // the 内网域名 block (IN1)
	}
	want = append(want, "InUser,com.example.foo")
	for _, h := range captiveHosts {
		want = append(want, "Domain,"+h)
	}
	for _, r := range systemRules {
		parts := strings.Split(r, ",")
		kind := map[string]string{"DOMAIN-SUFFIX": "DomainSuffix", "PROCESS-PATH": "ProcessPath"}[parts[0]]
		want = append(want, kind+","+parts[1])
	}
	want = append(want, "ProcessName,curl", "Match,")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("live rules = %v", got)
	}
}

func TestStatus(t *testing.T) {
	Stop()
	if got := Status(); !strings.Contains(got, `"running":false`) {
		t.Fatalf("stopped status = %s", got)
	}
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: "garbage", ControllerPort: freePort(t), ControllerSecret: "x"}); err == nil {
		t.Fatal("start must fail")
	}
	if got := Status(); !strings.Contains(got, `"running":false`) || !strings.Contains(got, `"error":"no valid proxy nodes`) {
		t.Fatalf("status after a failed start = %s", got)
	}
	// A rule error is reported by line only, never with the rule text.
	secretRule := "NOT-A-RULE,hunter2-secret,DIRECT"
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: secretRule, ControllerPort: freePort(t), ControllerSecret: "x"}); err == nil {
		t.Fatal("start must fail")
	}
	if got := Status(); strings.Contains(got, "hunter2") || !strings.Contains(got, "line 1") {
		t.Fatalf("status after a rule error = %s", got)
	}
	startCore(t, "MATCH,DIRECT")
	// Today's traffic is part of a running status (OV1b); the rest of it is just the network and the flag.
	var running map[string]json.RawMessage
	if err := json.Unmarshal([]byte(Status()), &running); err != nil {
		t.Fatal(err)
	}
	traffic := running["traffic"]
	delete(running, "traffic")
	if len(traffic) == 0 {
		t.Fatal("a running status has no traffic")
	}
	if len(running["v2"]) == 0 { // the V2 summary line has its own test (TestStatusCarriesTheV2SummaryAndLeaksNothing)
		t.Fatal("a running status has no V2 summary")
	}
	delete(running, "v2")
	if rest, _ := json.Marshal(running); string(rest) != `{"network":"online","running":true}` {
		t.Fatalf("running status = %s", Status())
	}
}
