package engine

import (
	"encoding/binary"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

// LAN1 (docs/specs/LAN1-local-network-direct.md): the local network goes DIRECT for every app, strict ones included.

// withoutLocalNetworkBlock empties the built-in block for one test, to exercise what sits behind it: the adapters' own
// link-local refusal (patch 24) and the user rules for those addresses, which the block otherwise answers first.
func withoutLocalNetworkBlock(t *testing.T) {
	t.Helper()
	old := localNetworkRules
	localNetworkRules = nil
	t.Cleanup(func() { localNetworkRules = old })
}

func rulesOf(t *testing.T, tailscale bool, rules string) []string {
	t.Helper()
	profile := ""
	if tailscale {
		profile = tsProfile(t, "approute-mac")
	}
	var out []string
	for _, r := range tsConfig(t, tsOptions(t, profile, rules))["rules"].([]any) {
		out = append(out, r.(string))
	}
	return out
}

// 7. The block is the first thing (after Tailscale when on), above the policies, and no user rule overrides it.
func TestLocalNetworkBlockPosition(t *testing.T) {
	rules := policyBlock("IN-USER,com.example.a,"+SelectGroup) + "IP-CIDR,192.168.1.0/24,REJECT\nMATCH,DIRECT"
	off := rulesOf(t, false, rules)
	n := len(localNetworkRules)
	for i, r := range localNetworkRules {
		if off[i] != r {
			t.Fatalf("rules[%d] = %q, want the block's %q", i, off[i], r)
		}
	}
	n += len(intranetRules(nil)) // IN1: the 内网域名 block follows it, above the policies
	if !strings.HasPrefix(off[n], "IN-USER,com.example.a,") || off[len(off)-2] != "IP-CIDR,192.168.1.0/24,REJECT" {
		t.Errorf("the policy block does not follow the local-network block: %v", off[n:])
	}
	if testHasTailscale {
		on := rulesOf(t, true, rules)
		if !strings.Contains(on[0], TailscaleName) || !strings.Contains(on[1], TailscaleName) || on[2] != localNetworkRules[0] {
			t.Errorf("with Tailscale the block must follow its two rules: %v", on[:3])
		}
		if len(on) != len(off)+2 {
			t.Errorf("Tailscale added %d rules, want 2", len(on)-len(off))
		}
	}
	// A block already in the text is replaced, never duplicated.
	text := LocalNetworkHeader + "\nMATCH,REJECT\n" + LocalNetworkFooter + "\n" + rules
	if again := rulesOf(t, false, text); len(again) != len(off) || again[0] != off[0] {
		t.Errorf("a stored block was not replaced: %v", again[:3])
	}
}

// The rules and the strict exemption share one list of ranges.
func TestLocalNetworkRulesCoverTheExemptionRanges(t *testing.T) {
	text := strings.Join(localNetworkRules, "\n")
	for _, r := range V2X.LocalNetworkRanges {
		if !strings.Contains(text, ","+r+",") {
			t.Errorf("no rule for %s", r)
		}
	}
	if len(V2X.LocalNetworkRanges) != len(localNetworkRules) {
		t.Errorf("%d ranges, %d rules", len(V2X.LocalNetworkRanges), len(localNetworkRules))
	}
	for _, r := range localNetworkRules {
		if !strings.Contains(r, "(NOT,((DST-PORT,53)))") || !strings.HasSuffix(r, ",DIRECT") {
			t.Errorf("rule %q must exclude port 53 and go DIRECT", r)
		}
	}
	for _, r := range V2X.LocalNetworkExcluded {
		if !strings.Contains(text, "(NOT,((IP-CIDR6,"+r+",no-resolve)))") {
			t.Errorf("the exclusion %s is not in the rules", r)
		}
	}
}

func TestLocalNetworkAddresses(t *testing.T) {
	for ip, want := range map[string]bool{
		"192.168.1.1": true, "10.1.2.3": true, "172.20.0.1": true, "172.16.0.1": true, "172.31.255.255": true, "169.254.1.1": true,
		"224.0.0.251": true, "239.255.255.250": true, "255.255.255.255": true, "fe80::1": true, "fd00::1": true, "fc00::1": true,
		"ff02::fb": true, "::ffff:192.168.1.1": true,
		"172.32.0.1": false, "172.15.0.1": false, "100.64.1.1": false, "8.8.8.8": false, "127.0.0.1": false, "198.18.0.5": false,
		"fd7a:115c:a1e0::1": false, "2001:db8::1": false, "::1": false, "192.169.0.1": false, "255.255.255.254": false,
	} {
		if got := localNetwork(netip.MustParseAddr(ip)); got != want {
			t.Errorf("IsLocalNetworkAddr(%s) = %v, want %v", ip, got, want)
		}
	}

}

// 8. The route preview: the block carries the local destinations for a strict app whose policy is a proxy; the others are not
// its business.
func TestLocalNetworkPreviewRoutes(t *testing.T) {
	startCore(t, policyBlock("IN-USER,com.example.strict,"+SelectGroup)+"MATCH,REJECT")
	id := Identity{User: "com.example.strict"}
	local := []struct {
		host string
		port uint16
	}{
		{"192.168.1.1", 80}, {"10.1.2.3", 443}, {"172.20.0.1", 22}, {"169.254.1.1", 80}, {"224.0.0.251", 5353},
		{"255.255.255.255", 9}, {"fe80::1", 80}, {"fd00::1", 80}, {"ff02::fb", 5353}, {"fe80::1%en0", 80},
	}
	for _, network := range []string{"tcp", "udp"} {
		for _, c := range local {
			p, err := PreviewRoute(c.host, c.port, network, id, FlagStrict)
			if err != nil || p.Outcome != "direct" || p.Rule != "AND" {
				t.Errorf("%s %s:%d: %+v %v, want DIRECT via the block", network, c.host, c.port, p, err)
			}
		}
		for _, c := range []struct {
			host string
			port uint16
		}{{"192.168.1.1", 53}, {"100.64.1.1", 80}, {"fd7a:115c:a1e0::1", 80}, {"8.8.8.8", 80}, {"198.18.0.5", 80}, {"10.1.2.3", 53}} {
			p, err := PreviewRoute(c.host, c.port, network, id, FlagStrict)
			if err != nil || p.Rule != "InUser" {
				// Port 53, the tailnet, a fake IP and the internet follow the policy block's rule, never the block.
				t.Errorf("%s %s:%d: %+v %v, want the rules after the block", network, c.host, c.port, p, err)
			}
		}
	}
	// The payload the 连接 inspector recognises (App/Logic/DecisionChain.swift, LocalNetworkBuiltin).
	p, _ := PreviewRoute("192.168.1.1", 80, "tcp", id, FlagStrict)
	if p.Payload != "((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))" {
		t.Errorf("payload %q: App/Logic/DecisionChain.swift (LocalNetworkBuiltin) reads this form", p.Payload)
	}
	if p, _ := PreviewRoute("fd00::1", 80, "tcp", id, FlagStrict); p.Payload != "((IPCIDR,fc00::/7) && (NOT,(!(IPCIDR,fd7a:115c:a1e0::/48))) && (NOT,(!(DstPort,53))))" {
		t.Errorf("ULA payload %q", p.Payload)
	}
}

// 9. End to end with fe80::1%lo0: a strict flow whose policy is a proxy node echoes through DIRECT, TCP and UDP; the node sees nothing.
func TestLocalNetworkStrictFlowsGoDirectNotThroughTheNode(t *testing.T) {
	localProbes(t)
	port, accepted := linkLocalEcho(t)
	udpEcho := linkLocalUDPEcho(t)
	live, relayed := socksServer(t, 0)
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, cport, secret, SelectGroup, "Live")
	events := collectEvents(t)
	relayedBefore := relayed.Load()
	strict := Identity{User: "com.example.strict"}

	conn := dialFlags(t, linkLocalHost, port, strict, 53200, FlagStrict)
	expectEcho(t, conn)
	_ = conn.Close()
	ev := events.endWithin(t, 53200, 3*time.Second)
	if ev.Failure != "" || chainLast(ev) != "DIRECT" || ev.Rule != "AND" || accepted.Load() != 1 {
		t.Errorf("TCP event %+v, accepted %d", ev, accepted.Load())
	}

	app := openUDPFlow(t, strict, 53201, FlagStrict)
	app.send(udpNameMessage(linkLocalHost, uint16(udpEcho.port), []byte("lan udp")))
	if r := app.read(3 * time.Second); r.err != nil || r.closed || string(r.payload) != "lan udp" {
		t.Fatalf("UDP echo: %+v", r)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 53201)
	if last := lastEvent(evs); last.Failure != "" || chainLast(last) != "DIRECT" {
		t.Errorf("UDP final event %+v", last)
	}
	if relayed.Load() != relayedBefore {
		t.Errorf("the node relayed %d connections for local traffic", relayed.Load()-relayedBefore)
	}
}

// 10. The strict guard still holds for everything that is not a local literal.
func TestStrictDirectStillRefusedOutsideTheLocalNetwork(t *testing.T) {
	startCore(t, policyBlock("IN-USER,com.example.strict,DIRECT")+"MATCH,DIRECT")
	events := collectEvents(t)
	strict := Identity{User: "com.example.strict"}
	for i, host := range []string{"203.0.113.9", "2001:db8::9", "intranet.example.test"} {
		port := uint16(53210 + i)
		conn := dialFlags(t, host, 9, strict, port, FlagStrict)
		if _, err := tryEcho(conn, 3*time.Second); err == nil {
			t.Fatalf("%s: a strict flow got through DIRECT", host)
		}
		if ev := events.endWithin(t, port, 3*time.Second); ev.Failure != "strict-direct" {
			t.Errorf("%s: failure %q, want strict-direct", host, ev.Failure)
		}
	}
	// The same for UDP, also after a local destination of the flow created the DIRECT association: the later internet
	// destination must not ride on it (without the check in association() it would be sent and the flow would live).
	local := newUDPEchoOnLocalNetwork(t)
	app := openUDPFlow(t, strict, 53215, FlagStrict)
	app.send(udpNameMessage(linkLocalHost, uint16(local.port), []byte("lan")))
	if r := app.read(3 * time.Second); r.err != nil || string(r.payload) != "lan" {
		t.Fatalf("local datagram: %+v", r)
	}
	app.sendTo(netip.MustParseAddrPort("203.0.113.9:9999"), []byte("internet"))
	// The refusal cuts the flow, as for any strict flow that reaches DIRECT.
	if r := app.read(3 * time.Second); !r.closed || r.reason != udpCloseUnreachable {
		t.Fatalf("internet datagram: %+v, want a close with reason unreachable", r)
	}
}

func newUDPEchoOnLocalNetwork(t *testing.T) *udpEchoServer { return linkLocalUDPEcho(t) }

// 10. A DNS query to the router is never taken by the block: a strict flow whose route is DIRECT gets SERVFAIL per query
// (DNS1), UDP and TCP, and nothing is forwarded to the router.
func TestLocalNetworkDNSQueriesStayWithTheCore(t *testing.T) {
	startCore(t, policyBlock("IN-USER,com.example.strict,DIRECT")+"MATCH,DIRECT")
	events := collectEvents(t)
	strict := Identity{User: "com.example.strict"}
	app := openUDPFlow(t, strict, 53220, FlagStrict)
	for _, router := range []string{"192.168.1.1:53", "[fe80::1]:53", "10.0.0.1:53"} {
		m, _ := app.ask(netip.MustParseAddrPort(router), mkQuery(7, "router.example.test", D.TypeA, 0))
		if m.Rcode != D.RcodeServerFailure {
			t.Fatalf("UDP query to %s: %v, want SERVFAIL from the core", router, m)
		}
	}
	app.send([]byte{udpControl})
	if last := lastEvent(events.end(t, 53220)); last.Failure != "strict-direct" {
		t.Errorf("final event %+v", last)
	}

	fd, err := OpenTCPWithFlags("192.168.1.1", 53, strict, 53221, 53221, FlagStrict)
	if err != nil {
		t.Fatal(err)
	}
	conn := swiftSide(t, fd)
	q := mkQuery(0x0404, "router.example.test", D.TypeA, 0)
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(head[:]))
	_, _ = io.ReadFull(conn, b)
	var m D.Msg
	if err := m.Unpack(b); err != nil || m.Rcode != D.RcodeServerFailure {
		t.Errorf("strict TCP query to the router: %v %v", m.Rcode, err)
	}
}

// (The case "a DIRECT association made for a local destination is not reused by a strict flow for the internet" was driven
// through the engine's own association table here. That table is gone with V2-R9 S1; V2/dispatch
// TestUDPStrictFlowDoesNotReuseADirectAssociation covers the session, 100.64.1.1 included.)
