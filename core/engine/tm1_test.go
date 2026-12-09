package engine

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2Dns "github.com/fly-go-run/AppRoute/V2/dns"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// The summary line of a mixed node set: supported nodes of every share-link kind, a known type with an unsupported option
// (a VLESS over gRPC), a chained Hysteria 2 landing node (its builder refuses an entry), a known type no outbound serves
// (Hysteria 1, WireGuard) and an unknown type that the reader skips. The expected text was captured from the code before
// TM1 (docs/specs/TM1-typed-internal-model.md): the typed node model must print the same line.
func TestSummaryLineOfAMixedNodeSetIsUnchanged(t *testing.T) {
	home := testHome(t)
	dir := filepath.Join(home, subCacheDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "proxies:\n" +
		"  - {name: SubSS, type: ss, server: s.example.com, port: 8388, cipher: aes-256-gcm, password: pw}\n" +
		"  - {name: SubHy1, type: hysteria, server: h.example.com, port: 443, auth-str: x}\n" +
		"  - {name: SubWG, type: wireguard, server: w.example.com, port: 51820}\n" +
		"  - {name: SubWeird, type: quantum-proxy, server: q.example.com, port: 1}\n"
	if err := os.WriteFile(filepath.Join(dir, "sub1.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	prof := Profile{
		Groups:        []ProfileGroup{{Name: "TMPick", Type: "select", Members: []string{"HK-Reality", "DIRECT"}}, {Name: "TMAuto", Type: "url-test", Members: []string{"US-SS"}}},
		Chains:        []ProfileChain{{Node: "JP-Hy2", Via: "HK-Reality"}},
		Subscriptions: []ProfileSubscription{{ID: "sub1", Name: "Sub", Interval: 86400}},
	}
	localProbes(t)
	links := testLinks + "\nvless://11111111-1111-1111-1111-111111111111@grpc.example.com:443?type=grpc&serviceName=x&security=none#Grpc-Unsup\n"
	lastSummary.Store(nil)
	secrets := map[string]string{"sub1": "http://127.0.0.1:9/sub"}
	if _, err := Start(Options{HomeDir: home, ShareLinks: links, Rules: "MATCH,TMPick", Profile: profileJSON(t, prof), SecretURLs: secrets, ControllerPort: freePort(t), ControllerSecret: "test-secret"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	const want = "[V2] summary (start) nodes: hysteria v2=0 unavailable=1 [type=1]; hysteria2 v2=0 unavailable=1 [dialer-proxy=1]; ss v2=2 unavailable=0; trojan v2=1 unavailable=0; vless v2=1 unavailable=1 [network=1]; wireguard v2=0 unavailable=1 [type=1] | groups: fallback v2=1 unavailable=0; select v2=3 unavailable=0; url-test v2=2 unavailable=0 | fakeip=off"
	if got := lastSummaryText(t); got != want {
		t.Fatalf("summary\n got: %s\nwant: %s", got, want)
	}
}

// A group that routes REJECT because nothing is behind it shows no members over REST (自动选择 with only landing nodes, the
// hidden entry group of a chain without a usable entry, a profile group that expanded to zero members), while a user group
// whose only member really is REJECT lists it.
func TestEmptyGroupsShowNoMembersAndAUserRejectGroupKeepsItsMember(t *testing.T) {
	node, _ := socksServer(t, 0)
	prof := Profile{
		Groups: []ProfileGroup{
			{Name: "TMHollow", Type: "url-test", Filter: "^no-such-node$"},
			{Name: "TMReject", Type: "select", Members: []string{"REJECT"}},
		},
		Chains: []ProfileChain{{Node: "Landing", Via: "Gone"}}, // the only node is a landing node whose entry is missing
	}
	rules := "DOMAIN,auto.test," + AutoGroup + "\nDOMAIN,hollow.test,TMHollow\nDOMAIN,reject.test,TMReject\nMATCH,DIRECT"
	port, secret := startR1Core(t, socksLink(node, "Landing"), rules, prof)

	proxies := contractProxies(t, restGet(t, port, secret, "/proxies"))
	for _, name := range []string{AutoGroup, "TMHollow", "Landing" + EntrySuffix} {
		g, ok := proxies[name]
		if !ok || len(g.All) != 0 {
			t.Errorf("%s = %+v, want a group without members", name, g)
		}
	}
	for _, name := range []string{"TMHollow", "Landing" + EntrySuffix} {
		if !proxies[name].Hidden {
			t.Errorf("%s is not hidden", name)
		}
	}
	if g := proxies["TMReject"]; len(g.All) != 1 || g.All[0] != "REJECT" || g.Hidden {
		t.Errorf("TMReject = %+v, want [REJECT], listed", g)
	}
	for _, host := range []string{"auto.test", "hollow.test", "reject.test"} {
		p, err := PreviewRoute(host, 443, "tcp", Identity{}, 0)
		if err != nil || p.Outcome != "reject" {
			t.Errorf("%s: outcome %q (%v), want reject", host, p.Outcome, err)
		}
	}
}

// nativeNodeOf reads a Clash-schema mapping the way a node source does and builds its exit: the tests of the outbounds
// describe a node in the source's schema.
func nativeNodeOf(fields map[string]any) (*nodeExit, error) {
	d, err := V2N.Parse(fields)
	if err != nil {
		return nil, err
	}
	return newNativeNode(d)
}

// flowTo is the metadata of a flow to an address; flowToHost of one to a name.
func flowTo(network string, ip netip.Addr, port uint16) *flowMetadata {
	return &flowMetadata{Network: network, Meta: V2D.Meta{IP: ip, Port: port}}
}

func flowToHost(network, host string, port uint16) *flowMetadata {
	return &flowMetadata{Network: network, Meta: V2D.Meta{Host: host, Port: port}}
}

// defOf is the definition a source reads from a Clash-schema mapping.
func defOf(t *testing.T, fields map[string]any) V2N.Def {
	t.Helper()
	d, err := V2N.Parse(fields)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Nothing after the source read parses a node again: the node set, the chains, the groups, the node plan and the summary work
// on definitions whose source fields are gone (a re-parse of the map would find nothing and fail the checks below).
func TestNothingParsesANodeAgainAfterTheSourceRead(t *testing.T) {
	body := []byte("proxies:\n" +
		"  - {name: Entry1, type: socks5, server: 127.0.0.1, port: 1081}\n" +
		"  - {name: Entry2, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-256-gcm, password: pw}\n" +
		"  - {name: Landing, type: trojan, server: 127.0.0.1, port: 443, password: pw, sni: example.com}\n" +
		"  - {name: Weird, type: vless, server: 127.0.0.1, port: 9, uuid: 11111111-1111-1111-1111-111111111111, network: grpc}\n")
	content, err := parseSubscription("s1", body)
	if err != nil {
		t.Fatal(err)
	}
	nodes := content.nodes
	for i := range nodes {
		nodes[i].Fields = nil
	}
	prof := &Profile{
		Version:       1,
		Subscriptions: []ProfileSubscription{{ID: "s1", Name: "S"}},
		Groups:        []ProfileGroup{{Name: "Region", Type: groupTypeURLTest, Filter: ".*"}},
		Chains:        []ProfileChain{{Node: "Landing" + subNameSep + "s1", Via: "Region"}},
	}
	ns, err := importNodes("", prof, t.TempDir(), []subNodes{{id: "s1", nodes: nodes}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	landing := "Landing" + subNameSep + "s1"
	entry := landing + EntrySuffix
	if len(ns.chains) != 1 || ns.chains[0].Problem != "" || ns.chains[0].EntryGroup != entry {
		t.Fatalf("chain status %+v", ns.chains)
	}
	var entryMembers, regionMembers []string
	for _, g := range ns.groups {
		switch g.Name {
		case entry:
			entryMembers = g.Members
		case "Region":
			regionMembers = g.Members
		}
	}
	// The landing node and the unsupported one stay out of the automatic groups and the entry group.
	if want := []string{"Entry1" + subNameSep + "s1", "Entry2" + subNameSep + "s1"}; !reflect.DeepEqual(entryMembers, want) || !reflect.DeepEqual(regionMembers, want) {
		t.Fatalf("entry members %v, region members %v, want %v", entryMembers, regionMembers, want)
	}
	for _, d := range ns.nodes {
		if (d.Name == landing) != (d.DialerProxy == entry) || (d.Name != landing && d.DialerProxy != "") {
			t.Errorf("%s: dialer proxy %q", d.Name, d.DialerProxy)
		}
	}

	plan, err := prepareNodes(ns.nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.discard()
	for _, d := range ns.nodes {
		if n := plan.nodes[d.Name]; n == nil || (n.ob == nil) != !d.Supported() {
			t.Errorf("%s: exit %+v", d.Name, n)
		}
	}
	exits, order, err := buildNativeGroups(ns, nil, plan.nodes, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNativeGroups(exits, nil)
	if exits["Region"] == nil || exits[entry] == nil || len(order) < len(ns.nodes) {
		t.Fatalf("groups %v order %v", exits, order)
	}
	line := buildV2Report("start", ns.nodes, exits).String()
	for _, want := range []string{"socks5 v2=1 unavailable=0", "ss v2=1 unavailable=0", "trojan v2=1 unavailable=0", "vless v2=0 unavailable=1 [network=1]"} {
		if !strings.Contains(line, want) {
			t.Errorf("summary lacks %q: %s", want, line)
		}
	}
}

// A source edit of a key no outbound reads changes nothing: the node, the groups over it and their choices stay. A real
// change replaces the node, rebuilds the groups over it and keeps the nodes that did not change.
func TestAnEditOfAnIgnoredKeyReusesNodesAndGroups(t *testing.T) {
	nodePort := freePort(t)
	source := func(remark string, port int) string {
		return fmt.Sprintf("proxies:\n  - {name: A, type: socks5, server: 127.0.0.1, port: %d, x-remark: %s}\n  - {name: B, type: socks5, server: 127.0.0.1, port: %d}\n", port, remark, nodePort)
	}
	prof := profileJSON(t, Profile{LocalSources: []ProfileLocalSource{{ID: "loc1", Name: "Loc"}}})
	rules := "MATCH," + SelectGroup
	localProbes(t)
	secrets := func(body string) map[string]string { return map[string]string{"loc1": body} }
	if _, err := Start(Options{HomeDir: testHome(t), Rules: rules, Profile: prof, SecretURLs: secrets(source("one", nodePort)), ControllerPort: freePort(t), ControllerSecret: "test-secret"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	a, b := "A"+subNameSep+"loc1", "B"+subNameSep+"loc1"
	state := func() (nodeA, nodeB *nodeExit, sel, auto V2X.Exit, global []string) {
		s := cur.Load()
		return liveNodes[a], liveNodes[b], s.exits[SelectGroup], s.exits[AutoGroup], append([]string(nil), s.order...)
	}
	a0, b0, sel0, auto0, global0 := state()
	if a0 == nil || b0 == nil || sel0 == nil || auto0 == nil {
		t.Fatal("the nodes or groups are missing")
	}

	// A key nobody reads: nothing is rebuilt, whatever the order of the controller's list.
	if _, err := ApplyWithSecrets("", rules, prof, secrets(source("two", nodePort))); err != nil {
		t.Fatal(err)
	}
	a1, b1, sel1, auto1, global1 := state()
	if a1 != a0 || b1 != b0 || sel1 != sel0 || auto1 != auto0 || !reflect.DeepEqual(global1, global0) {
		t.Errorf("an ignored key rebuilt something: node A %v, node B %v, 节点选择 %v, 自动选择 %v, GLOBAL %v -> %v", a1 == a0, b1 == b0, sel1 == sel0, auto1 == auto0, global0, global1)
	}

	// A key an outbound reads (the port): the node is replaced, the groups over it are rebuilt, the other node stays.
	if _, err := ApplyWithSecrets("", rules, prof, secrets(source("two", nodePort+1))); err != nil {
		t.Fatal(err)
	}
	a2, b2, sel2, auto2, global2 := state()
	if a2 == a0 || b2 != b0 || sel2 == sel0 || auto2 == auto0 {
		t.Errorf("a real change: node A replaced %v, node B kept %v, 节点选择 rebuilt %v, 自动选择 rebuilt %v", a2 != a0, b2 == b0, sel2 != sel0, auto2 != auto0)
	}
	// The rebuild lists the same names; it puts the two built-in groups in dependency order (the controller's historical GLOBAL).
	sorted := func(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }
	if !reflect.DeepEqual(sorted(global2), sorted(global0)) {
		t.Errorf("GLOBAL names %v -> %v", global0, global2)
	}
	if want := []string{"DIRECT", "REJECT", a, b, AutoGroup, SelectGroup}; !reflect.DeepEqual(global2, want) {
		t.Errorf("GLOBAL after a rebuild = %v, want %v", global2, want)
	}
}

// The typed resolver configuration is what the old nameserver strings made of it: the same servers, the same ports (53 for plain
// UDP, 443 URLs kept as they are), the system's resolver for DIRECT and one system policy per profile domain.
func TestTypedDNSDefaultsEqualTheOldStrings(t *testing.T) {
	servers := func(list ...string) []V2Dns.Server {
		out, err := parseDNSServers(list)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	c := nativeDNSConfig(nodeSet{dnsDomains: []string{"+.apple.com", "+.icloud.com", "+.apple.com"}})
	if want := servers("119.29.29.29", "180.76.76.76"); !reflect.DeepEqual(c.Main, want) {
		t.Errorf("main %+v, want %+v", c.Main, want)
	}
	if want := servers("system"); !reflect.DeepEqual(c.Direct, want) {
		t.Errorf("direct %+v, want %+v", c.Direct, want)
	}
	if want := servers("119.29.29.29", "180.76.76.76"); !reflect.DeepEqual(c.Bootstrap, want) {
		t.Errorf("bootstrap %+v, want %+v", c.Bootstrap, want)
	}
	if len(c.Node) != 0 {
		t.Errorf("node servers %+v: they follow the main ones", c.Node)
	}
	want := []dnsPolicy{{Pattern: "+.apple.com", Servers: servers("system")}, {Pattern: "+.icloud.com", Servers: servers("system")}}
	if !reflect.DeepEqual(c.Policy, want) {
		t.Errorf("policy %+v, want %+v (one per domain)", c.Policy, want)
	}
	if got := nativeDNSConfig(nodeSet{}); len(got.Policy) != 0 {
		t.Errorf("policy without domains: %+v", got.Policy)
	}
}

// The longest pattern is tried first, and a name matching none goes to the main servers; empty direct and node servers
// follow the main ones; the bootstrap must be UDP IP literals.
func TestTypedDNSPolicyOrderAndFallbacks(t *testing.T) {
	main, wide, narrow := newTestDNS(t, "192.0.2.1"), newTestDNS(t, "192.0.2.2"), newTestDNS(t, "192.0.2.3")
	udp := func(s *testDNS) []V2Dns.Server { return []V2Dns.Server{{Kind: V2Dns.UDP, Addr: s.addr}} }
	set, err := newDNSSetFromConfig(dnsConfig{Main: udp(main), Policy: []dnsPolicy{
		{Pattern: "+.test", Servers: udp(wide)}, {Pattern: "+.deep.test", Servers: udp(narrow)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	for host, want := range map[string]string{"a.deep.test": "192.0.2.3", "a.test": "192.0.2.2", "a.example.invalid": "192.0.2.1"} {
		ips, err := set.plain.LookupIP(t.Context(), host, V2Dns.V4)
		if err != nil || len(ips) != 1 || ips[0].String() != want {
			t.Errorf("%s: %v %v, want %s", host, ips, err, want)
		}
	}
	// The direct role (no servers of its own) follows the main ones, and so does the node role.
	for _, r := range []*V2Dns.Resolver{set.direct, set.bootstrap} {
		if ips, err := r.LookupIP(t.Context(), "b.example.invalid", V2Dns.V4); err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
			t.Errorf("a role without servers: %v %v", ips, err)
		}
	}
	if _, err := newDNSSetFromConfig(dnsConfig{Main: udp(main), Bootstrap: []V2Dns.Server{{Kind: V2Dns.HTTPS, Addr: "https://127.0.0.1/dns-query"}}}); err == nil {
		t.Error("a DoH bootstrap was accepted")
	}
	if _, err := newDNSSetFromConfig(dnsConfig{}); !errors.Is(err, V2Dns.ErrNoServers) {
		t.Errorf("no main servers: %v", err)
	}
}

// Reading the same source twice gives definitions that compare equal, for every protocol (a definition that held a function or
// a fresh pointer would never be reused), and a definition that differs in anything an outbound reads does not.
func TestTheSameSourceReadTwiceIsTheSameNode(t *testing.T) {
	for _, m := range summaryNodes() {
		a, b := defOf(t, m), defOf(t, maps.Clone(m))
		if !sameNode(a, b) || !sameNodes([]V2N.Def{a, b}, []V2N.Def{b, a}) {
			t.Errorf("%s (%s): two readings differ", a.Name, a.Type)
		}
		moved := maps.Clone(m)
		moved["port"] = m["port"].(int) + 1
		if sameNode(a, defOf(t, moved)) {
			t.Errorf("%s (%s): a moved port is the same node", a.Name, a.Type)
		}
		// Fields never count: they are the source's schema, not what the exit is made of.
		other := maps.Clone(m)
		other["x-remark"] = "edited"
		if !sameNode(a, defOf(t, other)) {
			t.Errorf("%s (%s): an ignored key changed the node", a.Name, a.Type)
		}
	}
}
