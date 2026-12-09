package engine

import (
	"reflect"
	"testing"
	"time"
)

// BP1 (docs/specs/BP1-rule-direct-tcp-to-the-system.md): MatchDirect says yes only for a route that is literal DIRECT or select
// groups on DIRECT, from the name the app used and the address the system gave it, without a lookup, sniffing or a wait.

var matchApp = Identity{User: "com.example.free"}

func TestMatchDirectLiteralDirect(t *testing.T) {
	startCore(t, "DOMAIN-SUFFIX,example.test,DIRECT\nDOMAIN-SUFFIX,blocked.test,REJECT\nDOMAIN-SUFFIX,node.test,"+SelectGroup+"\nMATCH,"+SelectGroup)
	selectNode(t, currentControllerPort(), "test-secret", SelectGroup, "US-SS")

	got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp)
	if !ok || got.Rule != "DomainSuffix" || got.Payload != "example.test" || !reflect.DeepEqual(got.Chain, []string{"DIRECT"}) || got.Mode != "" {
		t.Fatalf("literal DIRECT: %+v %v", got, ok)
	}
	// Without the address too: a domain rule needs none.
	if _, ok := MatchDirect("tcp", "a.example.test", "", 443, matchApp); !ok {
		t.Error("no address given: want yes for a domain rule")
	}
	// REJECT is not direct; a node is not; the final MATCH through 节点选择 on a node is not.
	for _, host := range []string{"a.blocked.test", "a.node.test", "elsewhere.test"} {
		if got, ok := MatchDirect("tcp", host, "203.0.113.7", 443, matchApp); ok {
			t.Errorf("%s: %+v, want no", host, got)
		}
	}
}

func TestMatchDirectSelectGroupFollowsTheChoice(t *testing.T) {
	startCore(t, "DOMAIN-SUFFIX,example.test,"+SelectGroup+"\nMATCH,REJECT")
	port, secret := currentControllerPort(), "test-secret"

	selectNode(t, port, secret, SelectGroup, "DIRECT")
	got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp)
	if !ok || !reflect.DeepEqual(got.Chain, []string{SelectGroup, "DIRECT"}) {
		t.Fatalf("select on DIRECT: %+v %v", got, ok)
	}
	selectNode(t, port, secret, SelectGroup, "US-SS")
	if got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); ok {
		t.Fatalf("select switched to a node: %+v, want no", got)
	}
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	if _, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); !ok {
		t.Fatal("select back on DIRECT: want yes")
	}
}

// A select group whose pick is a url-test group is no, also when that group has DIRECT among its members: its choice can
// change at the dial.
func TestMatchDirectURLTestAndFallbackAnywhereAreNo(t *testing.T) {
	profile := profileJSON(t, Profile{Groups: []ProfileGroup{
		{Name: "测速", Type: groupTypeURLTest, Members: []string{"DIRECT", "US-SS"}},
		{Name: "回退", Type: groupTypeFallback, Members: []string{"DIRECT", "US-SS"}},
		{Name: "手选", Type: groupTypeSelect, Members: []string{"测速", "DIRECT"}},
	}})
	port, secret := freePort(t), "test-secret"
	rules := "DOMAIN-SUFFIX,urltest.test,测速\nDOMAIN-SUFFIX,fallback.test,回退\nDOMAIN-SUFFIX,nested.test,手选\nDOMAIN-SUFFIX,auto.test," + AutoGroup + "\nMATCH,DIRECT"
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: rules, Profile: profile, ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)

	for _, host := range []string{"a.urltest.test", "a.fallback.test", "a.auto.test"} {
		if got, ok := MatchDirect("tcp", host, "203.0.113.7", 443, matchApp); ok {
			t.Errorf("%s: %+v, want no", host, got)
		}
	}
	// A select group on a url-test group is no; on DIRECT it is yes.
	selectNode(t, port, secret, "手选", "测速")
	if got, ok := MatchDirect("tcp", "a.nested.test", "203.0.113.7", 443, matchApp); ok {
		t.Errorf("select -> url-test: %+v, want no", got)
	}
	selectNode(t, port, secret, "手选", "DIRECT")
	if _, ok := MatchDirect("tcp", "a.nested.test", "203.0.113.7", 443, matchApp); !ok {
		t.Error("select -> DIRECT: want yes")
	}
}

// The metadata is the real TCP path's: the system's address is only the dial hint. A resolving IP rule therefore needs a lookup
// (no, and nothing is looked up: the dispatcher level test counts the resolver's calls), and a no-resolve IP rule is skipped as on
// the real path, so a later rule decides (Codex: IP-CIDR DIRECT no-resolve before DOMAIN REJECT must not answer yes).
func TestMatchDirectIPRulesFollowTheRealPath(t *testing.T) {
	startCore(t, "IP-CIDR,203.0.113.0/24,DIRECT\nMATCH,DIRECT")
	start := time.Now()
	if got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); ok || time.Since(start) > time.Second {
		t.Errorf("resolving IP rule: %+v %v after %v, want no at once", got, ok, time.Since(start))
	}

	Stop()
	startCore(t, "IP-CIDR,203.0.113.0/24,DIRECT,no-resolve\nDOMAIN,a.example.test,REJECT\nMATCH,DIRECT")
	if got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); ok {
		t.Errorf("no-resolve IP rule before a REJECT domain rule: %+v, want no", got)
	}
	if got, ok := MatchDirect("tcp", "b.example.test", "203.0.113.7", 443, matchApp); !ok || got.Rule != "Match" {
		t.Errorf("no-resolve IP rule skipped, MATCH,DIRECT decides: %+v %v", got, ok)
	}
	// An unusable or synthetic address is never a real one.
	for _, ip := range []string{"0.0.0.0", "198.18.0.7"} {
		if got, ok := MatchDirect("tcp", "b.example.test", ip, 443, matchApp); ok {
			t.Errorf("ip %q: %+v, want no", ip, got)
		}
	}
}

func TestMatchDirectNeedsADestination(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	if _, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 0, matchApp); ok {
		t.Error("port 0: want no")
	}
	if _, ok := MatchDirect("tcp", "", "", 443, matchApp); ok {
		t.Error("no host and no address: want no")
	}
	if _, ok := MatchDirect("tcp", "", "not an address", 443, matchApp); ok {
		t.Error("no host and an unusable address: want no")
	}
	if _, ok := MatchDirect("icmp", "a.example.test", "", 443, matchApp); ok {
		t.Error("unknown network: want no")
	}
}

// On non-sniffable ports, an address still fills the IP rules (literal DIRECT or through a select group on DIRECT).
func TestMatchDirectByAddressIPRules(t *testing.T) {
	port, secret := startCore(t, "DOMAIN,a.example.test,REJECT\nIP-CIDR,203.0.113.0/24,DIRECT\nIP-CIDR,198.51.100.0/24,"+SelectGroup+"\nMATCH,"+SelectGroup)
	selectNode(t, port, secret, SelectGroup, "DIRECT")

	got, ok := MatchDirect("tcp", "", "203.0.113.7", 22, matchApp)
	if !ok || got.Rule != "IPCIDR" || got.Payload != "203.0.113.0/24" || !reflect.DeepEqual(got.Chain, []string{"DIRECT"}) {
		t.Fatalf("literal DIRECT by address: %+v %v", got, ok)
	}
	// An address literal given as the host is the same question.
	if _, ok := MatchDirect("tcp", "203.0.113.7", "203.0.113.7", 22, matchApp); !ok {
		t.Error("address literal as host: want yes")
	}
	if _, ok := MatchDirect("tcp", "[2001:db8::1]", "", 22, matchApp); !ok {
		t.Error("IPv6 literal as host, falling to MATCH on DIRECT: want yes")
	}
	got, ok = MatchDirect("tcp", "", "198.51.100.9", 22, matchApp)
	if !ok || !reflect.DeepEqual(got.Chain, []string{SelectGroup, "DIRECT"}) {
		t.Fatalf("through a select group on DIRECT: %+v %v", got, ok)
	}
	selectNode(t, port, secret, SelectGroup, "US-SS")
	if got, ok := MatchDirect("tcp", "", "198.51.100.9", 22, matchApp); ok {
		t.Errorf("select switched to a node: %+v, want no", got)
	}

	if got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 22, matchApp); ok {
		t.Errorf("with the name the REJECT rule decides: %+v, want no", got)
	}
}

func TestMatchDirectDefersToSniffedHost(t *testing.T) {
	startCore(t, "DOMAIN,sniffed.test,REJECT\nIP-CIDR,203.0.113.0/24,DIRECT\nMATCH,DIRECT")
	for _, port := range []uint16{80, 443, 8080, 8443, 8880} {
		if got, ok := MatchDirect("tcp", "", "203.0.113.7", port, matchApp); ok {
			t.Fatalf("port %d bypassed sniffing: %+v", port, got)
		}
	}
	if got, ok := MatchDirect("tcp", "203.0.113.7", "", 443, matchApp); ok {
		t.Fatalf("literal address as host bypassed sniffing: %+v", got)
	}
	events := collectEvents(t)
	conn := dialFrom(t, "203.0.113.7", 80, matchApp, 48025)
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	expectClosedWithoutData(t, conn)
	if got := events.endWithin(t, 48025, 3*time.Second); got.Host != "sniffed.test" || got.Rule != "Domain" || !reflect.DeepEqual(got.Chain, []string{"REJECT"}) {
		t.Fatalf("expected domain policy before any IP-based dial: %+v", got)
	}
}

func TestMatchDirectByAddressNoWhenNotDirect(t *testing.T) {
	// No IP rule matches and the final MATCH goes to a proxy: no. REJECT: no.
	startCore(t, "IP-CIDR,203.0.113.0/24,REJECT\nMATCH,"+SelectGroup)
	selectNode(t, currentControllerPort(), "test-secret", SelectGroup, "US-SS")
	for _, ip := range []string{"192.0.2.9", "203.0.113.7", "2001:db8::1"} {
		if got, ok := MatchDirect("tcp", "", ip, 22, matchApp); ok {
			t.Errorf("%s: %+v, want no", ip, got)
		}
	}
	Stop()

	// A url-test or fallback group anywhere in the chain: no.
	profile := profileJSON(t, Profile{Groups: []ProfileGroup{
		{Name: "测速", Type: groupTypeURLTest, Members: []string{"DIRECT", "US-SS"}},
		{Name: "回退", Type: groupTypeFallback, Members: []string{"DIRECT", "US-SS"}},
		{Name: "手选", Type: groupTypeSelect, Members: []string{"测速", "DIRECT"}},
	}})
	port, secret := freePort(t), "test-secret"
	rules := "IP-CIDR,203.0.113.0/24,测速\nIP-CIDR,198.51.100.0/24,回退\nIP-CIDR,192.0.2.0/24,手选\nMATCH,DIRECT"
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: rules, Profile: profile, ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	selectNode(t, port, secret, "手选", "测速")
	for _, ip := range []string{"203.0.113.7", "198.51.100.9", "192.0.2.9"} {
		if got, ok := MatchDirect("tcp", "", ip, 22, matchApp); ok {
			t.Errorf("%s: %+v, want no", ip, got)
		}
	}
	// The same for a UDP question: no, and the group is not asked whether it carries UDP.
	for _, ip := range []string{"203.0.113.7", "198.51.100.9", "192.0.2.9"} {
		if got, ok := MatchDirect("udp", "", ip, 53, matchApp); ok {
			t.Errorf("udp %s: %+v, want no", ip, got)
		}
	}
	selectNode(t, port, secret, "手选", "DIRECT")
	if _, ok := MatchDirect("tcp", "", "192.0.2.9", 22, matchApp); !ok {
		t.Error("select -> DIRECT: want yes")
	}
	if _, ok := MatchDirect("udp", "", "192.0.2.9", 53, matchApp); !ok {
		t.Error("udp, select -> DIRECT: want yes")
	}
}

func TestMatchDirectByAddressSyntheticAndUnspecifiedAreNo(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	for _, ip := range []string{"0.0.0.0", "::", "198.18.0.7", "198.19.255.1"} {
		if got, ok := MatchDirect("tcp", "", ip, 443, matchApp); ok {
			t.Errorf("by address %q: %+v, want no", ip, got)
		}
		if got, ok := MatchDirect("udp", "", ip, 53, matchApp); ok {
			t.Errorf("udp by address %q: %+v, want no", ip, got)
		}
	}
}

// The network is the question's: a rule restricted to UDP does not match a TCP flow and the other way round, and the answer for
// UDP is yes only when the UDP match ends at DIRECT.
func TestMatchDirectNetworkIsRespected(t *testing.T) {
	startCore(t, "AND,((NETWORK,udp),(DST-PORT,53)),DIRECT\nAND,((NETWORK,tcp),(DST-PORT,53)),REJECT\nMATCH,"+SelectGroup)
	selectNode(t, currentControllerPort(), "test-secret", SelectGroup, "US-SS")

	got, ok := MatchDirect("udp", "", "203.0.113.53", 53, matchApp)
	if !ok || got.Rule != "AND" || !reflect.DeepEqual(got.Chain, []string{"DIRECT"}) {
		t.Fatalf("udp/53 to DIRECT: %+v %v", got, ok)
	}
	if got, ok := MatchDirect("tcp", "", "203.0.113.53", 53, matchApp); ok {
		t.Errorf("tcp/53 hits the REJECT rule: %+v, want no", got)
	}
	if got, ok := MatchDirect("udp", "", "203.0.113.53", 5353, matchApp); ok {
		t.Errorf("udp, another port, falls to the node: %+v, want no", got)
	}
}

func TestMatchDirectBusyEngineAndStoppedCoreAreNoAtOnce(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	if _, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); !ok {
		t.Fatal("idle: want yes")
	}
	// A start, reload or apply holds the lock for writing: the answer is no and does not wait for it.
	mu.Lock()
	done := make(chan bool, 1)
	go func() { _, ok := MatchDirect("udp", "", "203.0.113.53", 53, matchApp); done <- ok }()
	select {
	case ok := <-done:
		if ok {
			t.Error("lock held: want no")
		}
	case <-time.After(2 * time.Second):
		t.Error("MatchDirect waited for the lock")
	}
	mu.Unlock()

	Stop()
	if got, ok := MatchDirect("udp", "", "203.0.113.53", 53, matchApp); ok {
		t.Errorf("stopped, by address: %+v, want no", got)
	}
	if got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); ok {
		t.Errorf("stopped: %+v, want no", got)
	}
}

// 直连 makes every flow DIRECT; 全局 gives DIRECT only where the select group picks it.
func TestMatchDirectOutboundModes(t *testing.T) {
	startCore(t, modeBlock("MATCH,DIRECT"))
	got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp)
	if !ok || got.Rule != "Match" || got.Mode != ModeDirect || !reflect.DeepEqual(got.Chain, []string{"DIRECT"}) {
		t.Fatalf("直连: %+v %v", got, ok)
	}
	Stop()

	port, secret := startCore(t, modeBlock("MATCH,"+SelectGroup))
	selectNode(t, port, secret, SelectGroup, "US-SS")
	if got, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); ok {
		t.Errorf("全局 on a node: %+v, want no", got)
	}
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	got, ok = MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp)
	if !ok || got.Mode != ModeGlobal || got.Chain[0] != SelectGroup {
		t.Errorf("全局 on DIRECT: %+v %v", got, ok)
	}
}

// A per-app rule above the default is honoured: the identity is the flow's.
func TestMatchDirectHonoursThePerAppRules(t *testing.T) {
	startCore(t, "IN-USER,com.example.proxied,"+SelectGroup+"\nMATCH,DIRECT")
	selectNode(t, currentControllerPort(), "test-secret", SelectGroup, "US-SS")
	if _, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, Identity{User: "com.example.proxied"}); ok {
		t.Error("an app pointed at a node: want no")
	}
	if _, ok := MatchDirect("tcp", "a.example.test", "203.0.113.7", 443, matchApp); !ok {
		t.Error("another app: want yes")
	}
}

// DNS queries with a known queried domain: proxy-routed domains are never bypassed (even to a CN or LAN system
// resolver), direct-routed domains go direct with their domain rule, and unlisted domains that reach a resolving IP
// rule fall back to deciding the resolver IP itself (or a local-network resolver).
func TestMatchDirectDNSWithQueriedHost(t *testing.T) {
	rules := "DOMAIN-SUFFIX,googleapis.com," + SelectGroup + "\n" +
		"DOMAIN-SUFFIX,cn.example.test,DIRECT\n" +
		"IP-CIDR,43.144.202.0/24,DIRECT\n" +
		"IP-CIDR,8.8.8.0/24," + SelectGroup + "\n" +
		"MATCH," + SelectGroup
	port, secret := startCore(t, rules)
	selectNode(t, port, secret, SelectGroup, "US-SS")

	for _, nw := range []string{"udp", "tcp"} {
		// Proxy-routed domain must NOT bypass to either a CN resolver or a LAN resolver.
		if got, ok := MatchDirect(nw, "daily-cloudcode-pa.googleapis.com", "43.144.202.158", 53, matchApp); ok {
			t.Errorf("%s proxy domain via CN resolver: %+v, want no", nw, got)
		}
		if got, ok := MatchDirect(nw, "daily-cloudcode-pa.googleapis.com", "192.168.100.1", 53, matchApp); ok {
			t.Errorf("%s proxy domain via LAN resolver: %+v, want no", nw, got)
		}
		// Direct-routed domain bypasses with its own domain rule.
		got, ok := MatchDirect(nw, "a.cn.example.test", "43.144.202.158", 53, matchApp)
		if !ok || got.Rule != "DomainSuffix" || got.Payload != "cn.example.test" || !reflect.DeepEqual(got.Chain, []string{"DIRECT"}) {
			t.Errorf("%s direct domain via CN resolver: %+v %v", nw, got, ok)
		}
		got, ok = MatchDirect(nw, "a.cn.example.test", "192.168.100.1", 53, matchApp)
		if !ok || got.Rule != "DomainSuffix" || got.Payload != "cn.example.test" {
			t.Errorf("%s direct domain via LAN resolver: %+v %v", nw, got, ok)
		}
		// Unlisted domain hits the resolving IP-CIDR rule (ErrUndecidable) and falls back to the resolver's IP.
		got, ok = MatchDirect(nw, "auth.corp.example", "43.144.202.158", 53, matchApp)
		if !ok || got.Rule != "IPCIDR" || got.Payload != "43.144.202.0/24" {
			t.Errorf("%s unlisted domain via CN resolver: %+v %v", nw, got, ok)
		}
		got, ok = MatchDirect(nw, "auth.corp.example", "192.168.100.1", 53, matchApp)
		if !ok {
			t.Errorf("%s unlisted domain via LAN resolver: want yes", nw)
		}
		if got, ok := MatchDirect(nw, "auth.corp.example", "8.8.8.8", 53, matchApp); ok {
			t.Errorf("%s unlisted domain via proxy resolver: %+v, want no", nw, got)
		}
		// Without a queried domain, BP2 by-address still works unchanged.
		got, ok = MatchDirect(nw, "", "43.144.202.158", 53, matchApp)
		if !ok || got.Rule != "IPCIDR" || got.Payload != "43.144.202.0/24" {
			t.Errorf("%s empty host via CN resolver: %+v %v", nw, got, ok)
		}
	}
}
