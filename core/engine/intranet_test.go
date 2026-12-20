package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// IN1 (docs/specs/IN1-intranet-and-split-dns.md): office intranet names. Local servers only.

func startCoreWithProfile(t *testing.T, links, rules, profile string) (port int, secret string) {
	t.Helper()
	port, secret = freePort(t), "test-secret"
	if _, err := Start(Options{HomeDir: testHome(t), ShareLinks: links, Rules: rules, Profile: profile, ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	return port, secret
}

func intranetProfile(t *testing.T, domains ...string) string {
	return profileJSON(t, Profile{IntranetDomains: domains})
}

func resetSplitZones(t *testing.T) {
	t.Helper()
	SetSplitDNSZones(nil)
	t.Cleanup(func() { SetSplitDNSZones(nil) })
}

// ---- normalisation and the profile ----

func TestNormalizeIntranetDomain(t *testing.T) {
	good := map[string]string{
		"corp.example.com": "corp.example.com", "  Corp.Example.COM ": "corp.example.com", "*.corp.example.com": "corp.example.com",
		".corp.example.com": "corp.example.com", "corp.example.com.": "corp.example.com", "git.internal": "git.internal",
		"公司.中国": "xn--55qx5d.xn--fiqs8s", "a_b.corp": "a_b.corp", "10gb.corp": "10gb.corp",
	}
	for in, want := range good {
		if got, err := NormalizeIntranetDomain(in); err != nil || got != want {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	bad := map[string]error{
		"": ErrIntranetEmpty, "  ": ErrIntranetEmpty, "10.1.2.3": ErrIntranetAddress, "::1": ErrIntranetAddress, "[fe80::1]": ErrIntranetAddress,
		"10.1": ErrIntranetAddress, "https://corp.example.com": ErrIntranetSyntax, "corp.example.com:8080": ErrIntranetSyntax,
		"corp.example.com/wiki": ErrIntranetSyntax, "a.*.corp": ErrIntranetSyntax, "*.*.corp": ErrIntranetSyntax, "*": ErrIntranetSyntax,
		"a..corp": ErrIntranetLabel, "-a.corp": ErrIntranetLabel, "a-.corp": ErrIntranetLabel, "a b.corp": ErrIntranetSyntax,
		strings.Repeat("a", 64) + ".corp": ErrIntranetLabel, strings.Repeat("a.", 130) + "corp": ErrIntranetTooLong,
		"user@corp": ErrIntranetSyntax,
	}
	for in, want := range bad {
		if got, err := NormalizeIntranetDomain(in); err == nil || (want != nil && !errors.Is(err, want)) {
			t.Errorf("%q -> %q, %v; want %v", in, got, err, want)
		}
	}
}

func TestProfileIntranetDomains(t *testing.T) {
	p, err := ParseProfile(profileJSON(t, Profile{}))
	if err != nil || len(p.IntranetDomains) != 0 {
		t.Fatalf("an absent key is empty: %+v %v", p, err)
	}
	p, err = ParseProfile(`{"version":1,"intranetDomains":["*.Corp.Test","corp.test","lan","git.internal"]}`)
	if err != nil {
		t.Fatal(err)
	}
	// Normalised; a duplicate and a built-in suffix are dropped (harmless), never an error.
	if got := strings.Join(p.IntranetDomains, ","); got != "corp.test,git.internal" {
		t.Errorf("stored list %q", got)
	}
	for _, bad := range []string{`["10.0.0.1"]`, `["https://x.corp"]`, `["a..b"]`, `[""]`} {
		_, err := ParseProfile(`{"version":1,"intranetDomains":` + bad + `}`)
		var pe *ProfileError
		if !errors.As(err, &pe) || strings.Contains(err.Error(), "10.0.0.1") || strings.Contains(err.Error(), "https") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// Older JSON without the key is untouched by marshalling a Profile that has none.
	if _, err := ParseProfile(`{"version":1,"groups":[],"ruleSets":[]}`); err != nil {
		t.Error(err)
	}
}

// ---- the rules ----

// 1. The block sits right after 本地网络 and above the policy block (Tailscale above both).
func TestIntranetBlockPosition(t *testing.T) {
	rules := policyBlock("IN-USER,com.example.a,"+SelectGroup) + "IP-CIDR,192.168.1.0/24,REJECT\nMATCH,DIRECT"
	o := tsOptions(t, intranetProfile(t, "corp.test"), rules)
	cfg := tsConfig(t, o)
	var got []string
	for _, r := range cfg["rules"].([]any) {
		got = append(got, r.(string))
	}
	n := len(localNetworkRules)
	for i, r := range localNetworkRules {
		if got[i] != r {
			t.Fatalf("rules[%d] = %q, want the local-network rule %q", i, got[i], r)
		}
	}
	want := intranetRules([]string{"corp.test"})
	if len(want) != len(builtinIntranetSuffixes)+1 {
		t.Fatalf("%d intranet rules", len(want))
	}
	for i, r := range want {
		if got[n+i] != r {
			t.Fatalf("rules[%d] = %q, want %q", n+i, got[n+i], r)
		}
	}
	if !strings.HasPrefix(got[n+len(want)], "IN-USER,com.example.a,") {
		t.Errorf("the policy block must follow the intranet block: %q", got[n+len(want)])
	}
	if got[n] != "AND,((DOMAIN-SUFFIX,corp),(IN-NAME,approute)),DIRECT" || got[n+len(want)-1] != "AND,((DOMAIN-SUFFIX,corp.test),(IN-NAME,approute)),DIRECT" {
		t.Errorf("rule form: %q ... %q", got[n], got[n+len(want)-1])
	}
	if testHasTailscale {
		// With Tailscale on, its two rules come first.
		on := tsConfig(t, tsOptions(t, profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: true, Hostname: "approute-mac"}, IntranetDomains: []string{"corp.test"}}), rules))["rules"].([]any)
		if !strings.Contains(on[0].(string), TailscaleName) || on[2].(string) != localNetworkRules[0] || on[2+n].(string) != want[0] {
			t.Errorf("with Tailscale: %v", on[:4])
		}
	}
	// A stored block is replaced, never duplicated.
	text := IntranetHeader + "\nMATCH,REJECT\n" + IntranetFooter + "\n" + rules
	again := tsConfig(t, tsOptions(t, intranetProfile(t, "corp.test"), text))["rules"].([]any)
	if len(again) != len(got) {
		t.Errorf("a stored block was not replaced: %d rules, want %d", len(again), len(got))
	}
}

// 1. A non-strict 代理 flow to an intranet name matches the block and goes DIRECT; a strict one skips it and follows its
// policy; a look-alike suffix is not matched. PreviewRoute agrees.
func TestIntranetRoutingAndPreview(t *testing.T) {
	live, _ := socksServer(t, 0)
	rules := policyBlock("IN-USER,com.example.proxy,"+SelectGroup) + "MATCH," + SelectGroup
	cport, secret := startCoreWithProfile(t, socksLink(live, "Live"), rules, intranetProfile(t, "corp.test"))
	selectNode(t, cport, secret, SelectGroup, "Live")
	id := Identity{User: "com.example.proxy"}

	for _, host := range []string{"x.corp.test", "corp.test", "WIKI.Corp.Test", "git.internal", "a.b.lan", "printer.corp", "nas.home", "x.intranet", "x.localdomain"} {
		for _, network := range []string{"tcp", "udp"} {
			p, err := PreviewRoute(host, 443, network, id, 0)
			if err != nil || p.Outcome != "direct" || p.Rule != "AND" {
				t.Errorf("non-strict %s %s: %+v %v, want DIRECT via the block", network, host, p, err)
			}
			s, err := PreviewRoute(host, 443, network, id, FlagStrict)
			if err != nil || s.Rule != "InUser" || s.Outcome == "direct" {
				t.Errorf("strict %s %s: %+v %v, want the app's policy", network, host, s, err)
			}
		}
	}
	for _, host := range []string{"notcorp.test", "corp.test.example.com", "example.com", "corp-test"} {
		p, err := PreviewRoute(host, 443, "tcp", id, 0)
		if err != nil || p.Rule != "InUser" {
			t.Errorf("%s: %+v %v, want the policy", host, p, err)
		}
	}
	// The payload the 连接 inspector recognises (App/Logic/BuiltinDirect.swift, intranetSuffix).
	if p, _ := PreviewRoute("x.corp.test", 443, "tcp", id, 0); p.Payload != "((DomainSuffix,corp.test) && (InName,approute))" {
		t.Errorf("payload %q: App/Logic/BuiltinDirect.swift (intranetSuffix) reads this form", p.Payload)
	}
}

// 4. Strict flows carry approute-strict, the others approute.
func TestStrictFlowsCarryTheStrictInboundName(t *testing.T) {
	if inNameFor(true) != "approute-strict" || inNameFor(false) != "approute" {
		t.Fatal("inbound names")
	}
	// UDP: the inbound name is what the rules see; a rule on it names the one a strict flow carries.
	startCore(t, "IN-NAME,approute-strict,DIRECT\nMATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	for _, strict := range []bool{false, true} {
		flags := Flags(0)
		if strict {
			flags = FlagStrict
		}
		port := uint16(54300 + int(flags))
		ev := collectEvents(t)
		app := openUDPFlow(t, udpApp1, port, flags)
		app.sendTo(lo(echo.port), []byte("x"))
		app.read(time.Second) // an echo, or the close of a strict flow at DIRECT (which ends the flow itself)
		if !strict {
			app.send([]byte{udpControl})
		}
		evs := ev.end(t, port)
		got := evs[len(evs)-1]
		if wantRule := map[bool]string{false: "Match", true: "InName"}[strict]; got.Rule != wantRule {
			t.Errorf("UDP strict=%v matched %q, want %q", strict, got.Rule, wantRule)
		}
	}
	// TCP: the inbound name the flow was opened with decides the rule, as for UDP (a strict flow at DIRECT is refused, and
	// its end event still names the rule that decided it).
	port, _ := echoServer(t)
	for _, strict := range []bool{false, true} {
		flags := Flags(0)
		if strict {
			flags = FlagStrict
		}
		src := uint16(54310 + int(flags))
		ev := collectEvents(t)
		conn := dialFlags(t, "127.0.0.1", port, udpApp1, src, flags)
		_, _ = conn.Write([]byte("x"))
		_ = conn.Close()
		got := ev.end(t, src)
		if wantRule := map[bool]string{false: "Match", true: "InName"}[strict]; got[len(got)-1].Rule != wantRule {
			t.Errorf("TCP strict=%v matched %q, want %q", strict, got[len(got)-1].Rule, wantRule)
		}
	}
}

// ---- the address hint ----

func TestIntranetDialHint(t *testing.T) {
	setUp := func(domains ...string) {
		setIntranetUser(domains)
		t.Cleanup(func() { setIntranetUser(nil) })
	}
	setUp("corp.test")
	hint := netip.MustParseAddr("10.9.8.7")
	for _, tc := range []struct {
		host string
		hint netip.Addr
		ok   bool
	}{
		{"wiki.corp.test", hint, true},
		{"wiki.corp", hint, true},
		{"WIKI.CORP.", hint, true},
		{"example.com", hint, false},
		{"notcorp.test", hint, false},
		{"wiki.corp.test", netip.Addr{}, false},
		{"wiki.corp.test", netip.MustParseAddr("198.18.0.5"), false},
		{"wiki.corp.test", netip.MustParseAddr("198.19.255.1"), false},
		{"wiki.corp.test", netip.MustParseAddr("0.0.0.0"), false},
		{"wiki.corp.test", netip.MustParseAddr("198.20.0.1"), true},
	} {
		if _, ok := intranetDialAddr(tc.host, tc.hint); ok != tc.ok {
			t.Errorf("%s hint %v: ok = %v, want %v", tc.host, tc.hint, ok, tc.ok)
		}
	}
	// A name in a split-DNS zone takes the hint too, under the same validity checks.
	SetSplitDNSZones([]string{"vpn.test"})
	t.Cleanup(func() { SetSplitDNSZones(nil) })
	for _, tc := range []struct {
		host string
		hint netip.Addr
		ok   bool
	}{
		{"git.vpn.test", hint, true},
		{"GIT.VPN.TEST.", hint, true},
		{"git.vpn.test", netip.Addr{}, false},
		{"git.vpn.test", netip.MustParseAddr("0.0.0.0"), false},
		{"git.vpn.test", netip.MustParseAddr("198.18.0.5"), false},
		{"notvpn.test", hint, false},
	} {
		if _, ok := intranetDialAddr(tc.host, tc.hint); ok != tc.ok {
			t.Errorf("split zone %s hint %v: ok = %v, want %v", tc.host, tc.hint, ok, tc.ok)
		}
	}
	SetSplitDNSZones(nil)
	if _, ok := intranetDialAddr("git.vpn.test", hint); ok {
		t.Error("without the zone the name takes no hint")
	}
	// Enhanced mode's own range counts as synthetic too.
	if err := SetEnhancedMode(EnhancedOff, "10.77.0.1/16"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetEnhancedMode(EnhancedOff, "") })
	if _, ok := intranetDialAddr("wiki.corp.test", netip.MustParseAddr("10.77.1.2")); ok {
		t.Error("an address in the fake range is no hint")
	}
	// The hint as the extension passes it.
	if a := systemAddrFor("::ffff:10.1.2.3"); a != netip.MustParseAddr("10.1.2.3") {
		t.Errorf("unmapped: %v", a)
	}
	if a := systemAddrFor("fe80::1%lo0"); a.Zone() != "lo0" || a.WithZone("") != netip.MustParseAddr("fe80::1") {
		t.Errorf("a link-local hint keeps its zone: %v", a)
	}
	if a := systemAddrFor("2001:db8::1%en0"); a.Zone() != "" {
		t.Errorf("only a link-local address keeps a zone: %v", a)
	}
	for _, bad := range []string{"", "not-an-ip", "wiki.corp.test", "0.0.0.0", "::"} {
		if systemAddrFor(bad).IsValid() {
			t.Errorf("%q must give no hint", bad)
		}
	}
}

// 2. An intranet DIRECT hostname flow dials the hint (the name resolves nowhere), a dead hint fails once and for good, a
// synthetic hint is ignored, a non-intranet DIRECT dials the hint when its name does not resolve (A1), a proxy outcome
// ignores it, a strict flow stays refused.
func TestIntranetDirectDialsTheHint(t *testing.T) {
	echo, accepted := echoServer(t)
	events := collectEvents(t)
	live, relayed := socksServer(t, echo)
	rules := "IN-USER,com.example.proxy," + SelectGroup + "\nIN-USER,com.example.strict,DIRECT\nMATCH,DIRECT"
	cport, secret := startCoreWithProfile(t, socksLink(live, "Live"), rules, intranetProfile(t, "corp.test"))
	selectNode(t, cport, secret, SelectGroup, "Live")
	open := func(host string, src uint16, id Identity, flags Flags, hint string) net.Conn {
		fd, err := OpenTCPWithHint(host, uint16(echo), id, src, uint64(src), flags, hint)
		if err != nil {
			t.Fatal(err)
		}
		return swiftSide(t, fd)
	}
	plain := Identity{User: "com.example.plain"}

	// The hint is dialled; the name itself could not be resolved by anything.
	expectEcho(t, open("wiki.corp.test", 54400, plain, 0, "127.0.0.1"))
	if accepted.Load() != 1 {
		t.Errorf("accepted %d", accepted.Load())
	}
	// An IPv4-mapped hint is unmapped.
	expectEcho(t, open("wiki.corp.test", 54401, plain, 0, "::ffff:127.0.0.1"))

	// No hint: the name is resolved as before (and does not exist).
	if _, err := tryEcho(open("wiki.corp.test", 54402, plain, 0, ""), 6*time.Second); err == nil {
		t.Error("without a hint the unresolvable name must fail")
	}
	// A built-in suffix gets the hint too.
	expectEcho(t, open("wiki.intranet", 54403, plain, 0, "127.0.0.1"))

	// A non-intranet DIRECT resolves the name; when nothing answers it, the system's address is dialled instead, as the OS
	// would (A1).
	expectEcho(t, open("other.example.test", 54404, plain, 0, "127.0.0.1"))
	// Synthetic hints are ignored: the name is resolved instead, which fails fast (no connect to 198.18.0.5 hanging).
	for i, hint := range []string{"198.18.0.5", "198.19.1.1"} {
		start := time.Now()
		if _, err := tryEcho(open("wiki.corp.test", uint16(54405+i), plain, 0, hint), 8*time.Second); err == nil {
			t.Errorf("hint %s was dialled", hint)
		}
		if time.Since(start) > 7*time.Second {
			t.Errorf("hint %s took %v", hint, time.Since(start))
		}
	}

	// A proxy outcome (a strict flow skips the block) does not use the hint: the node resolved "localhost", the hint is 127.0.0.2... of no
	// interest. The node relays to the echo server.
	setIntranetUser([]string{"corp.test", "localhost"})
	t.Cleanup(func() { setIntranetUser(nil) })
	before := relayed.Load()
	expectEcho(t, open("localhost", 54410, Identity{User: "com.example.proxy"}, FlagStrict, "127.0.0.3"))
	if relayed.Load() != before+1 {
		t.Errorf("the node relayed %d, want 1", relayed.Load()-before)
	}

	// A strict flow to DIRECT is refused even for an intranet name with a local hint.
	conn := open("wiki.corp.test", 54411, Identity{User: "com.example.strict"}, FlagStrict, "127.0.0.1")
	if _, err := tryEcho(conn, 4*time.Second); err == nil {
		t.Error("a strict flow got through DIRECT")
	}
	if ev := events.endWithin(t, 54411, 4*time.Second); ev.Failure != "strict-direct" {
		t.Errorf("strict flow event %+v", ev)
	}
}

// 2. The DIRECT exit: a dead hint fails once as a final error and never falls back to resolving the name.
func TestIntranetDeadHintIsFinal(t *testing.T) {
	startCoreWithProfile(t, testLinks, "MATCH,DIRECT", intranetProfile(t, "corp.test"))
	direct, ok := exitNamed("DIRECT")
	if !ok {
		t.Fatal("no DIRECT")
	}
	dead := freePort(t) // nothing listens
	// A name that does resolve ("localhost"), under an intranet suffix, with a hint where nothing listens: if the dial fell
	// back to resolving the name it would reach the listener below.
	setIntranetUser([]string{"corp.test", "localhost"})
	t.Cleanup(func() { setIntranetUser(nil) })
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", dead))
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()
	defer l.Close()
	dest := V2X.Dest{Host: "localhost", Port: uint16(dead), SystemAddr: netip.MustParseAddr("127.0.0.1")}
	dial := func() (V2X.TCPResult, error) { return direct.DialTCP(context.Background(), &V2X.Dial{Dest: dest}) }
	// Hint reachable: dials it (the listener).
	if res, err := dial(); err != nil {
		t.Fatalf("dial through the hint: %v", err)
	} else {
		_ = res.Conn.Close()
	}
	waitUntil(t, 2*time.Second, "the accept", func() bool { return conns.Load() == 1 })
	// Hint where the port is closed. On a Mac 127.0.0.2 is not an interface address, so connecting fails; where it is,
	// use an IPv6 loopback hint, which the IPv4 listener does not serve.
	dest.SystemAddr = netip.MustParseAddr("::1")
	before := conns.Load()
	_, err = dial()
	if err == nil {
		t.Fatal("a dead hint must fail")
	}
	var de *V2X.DialError
	if !errors.As(err, &de) || !de.Final {
		t.Errorf("a dead hint must be final: %v", err)
	}
	if conns.Load() != before {
		t.Error("the dial fell back to resolving the name")
	}
	// No hint resolves the name as usual.
	dest.SystemAddr = netip.Addr{}
	if res, err := dial(); err != nil {
		t.Fatalf("dial without a hint: %v", err)
	} else {
		_ = res.Conn.Close()
	}
	// A strict flow is refused before anything else.
	dest.Strict, dest.SystemAddr = true, netip.MustParseAddr("127.0.0.1")
	if _, err := dial(); !errors.Is(err, V2X.ErrStrictDirect) {
		t.Errorf("strict: %v", err)
	}
}

// ---- DNS forwarding ----

// testDNSTCP is a TCP DNS server on loopback.
func newTestDNSTCP(t *testing.T, ip string) *testDNS {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &dnsAnswerer{ip: ip}
	srv := &D.Server{Listener: l, Handler: D.HandlerFunc(func(w D.ResponseWriter, r *D.Msg) {
		if a.mute.Load() {
			return
		}
		_ = w.WriteMsg(a.answer(r))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	port := l.Addr().(*net.TCPAddr).Port
	return &testDNS{dnsAnswerer: a, port: port, addr: fmt.Sprintf("127.0.0.1:%d", port)}
}

// 3. Non-strict UDP: an intranet name goes to the resolver the app chose, a public name on the same destination gets the
// core's answer, under the query's own ID, with the event saying forward.
func TestDNSForwardsIntranetNamesUDP(t *testing.T) {
	office, plain := newTestDNS(t, "10.1.1.1"), newTestDNS(t, "192.0.2.1")
	useDNSPort(t, office.port)
	resetSplitZones(t)
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithProfile(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT", intranetProfile(t, "corp.test"))
	useCoreResolver(t, plain)
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 54500, 0)
	dst := lo(office.port)

	m, _ := app.ask(dst, mkQuery(0xABCD, "a.corp.test", D.TypeA, 0))
	if m.Id != 0xABCD || !m.Response || m.Rcode != D.RcodeSuccess || answerIP(t, m) != "10.1.1.1" {
		t.Fatalf("intranet reply %v", m)
	}
	if office.count("a.corp.test") != 1 || plain.total() != 0 {
		t.Errorf("office asked %d, core resolver %d", office.count("a.corp.test"), plain.total())
	}
	// The next, public name keeps DNS1's answer: the office resolver is not asked.
	m, _ = app.ask(dst, mkQuery(0x0102, "pub.example.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.1" || m.Id != 0x0102 || office.count("pub.example.test") != 0 {
		t.Errorf("public reply %v, office saw %d", m, office.count("pub.example.test"))
	}
	// The built-in suffixes and a different ID each time.
	m, _ = app.ask(dst, mkQuery(0x0777, "wiki.corp", D.TypeA, 0))
	if answerIP(t, m) != "10.1.1.1" || m.Id != 0x0777 {
		t.Errorf("built-in suffix %v", m)
	}
	// NXDOMAIN is an answer; a cut reply keeps TC and fits a non-EDNS client.
	m, _ = app.ask(dst, mkQuery(5, "nx.corp.test", D.TypeA, 0))
	if m.Rcode != D.RcodeNameError {
		t.Errorf("NXDOMAIN passes through: %v", m)
	}
	m, n := app.ask(dst, mkQuery(6, "big.corp.test", D.TypeTXT, 0))
	if !m.Truncated || n > 512 {
		t.Errorf("a 20-record answer must be cut for a plain client: truncated %v, %d bytes", m.Truncated, n)
	}
	m, _ = app.ask(dst, mkQuery(7, "mid.corp.test", D.TypeTXT, 1232))
	if m.Truncated || len(m.Answer) != 7 {
		t.Errorf("an EDNS client gets the whole answer: %v", m)
	}
	if packets.Load() != 0 {
		t.Errorf("the node saw %d datagrams", packets.Load())
	}
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 54500))
	if last.DNS != DNSPathForward || last.DNSAnswered < 5 || last.Failure != "" || !strings.Contains(last.JSON(), `"dns":"forward"`) {
		t.Errorf("final event %+v", last)
	}
}

// 3. A split-DNS zone set at runtime is forwarded; the zones set before a start are in effect for the first query.
func TestDNSForwardsSplitDNSZones(t *testing.T) {
	office, plain := newTestDNS(t, "10.1.1.1"), newTestDNS(t, "192.0.2.1")
	useDNSPort(t, office.port)
	resetSplitZones(t)
	if !SetSplitDNSZones([]string{"vpn.test", "*.Other.Test", "10.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa", "local", ""}) {
		t.Error("a new set reports a change")
	}
	if SetSplitDNSZones([]string{"other.test", "vpn.test"}) {
		t.Error("the same set (normalised, reverse and local dropped) is no change")
	}
	ssPort, _ := ssUDPServer(t, "secretpw")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 54510, 0)

	m, _ := app.ask(lo(office.port), mkQuery(1, "git.vpn.test", D.TypeA, 0))
	if answerIP(t, m) != "10.1.1.1" {
		t.Errorf("first query of the start: %v", m)
	}
	// Reverse zones and local are never forwarded; a look-alike is not a zone member.
	for i, name := range []string{"1.0.0.10.in-addr.arpa", "printer.local", "novpn.test"} {
		m, _ = app.ask(lo(office.port), mkQuery(uint16(10+i), name, D.TypeA, 0))
		if answerIP(t, m) != "192.0.2.1" {
			t.Errorf("%s was forwarded: %v", name, m)
		}
	}
	// A zone that is dropped from the set stops being forwarded.
	SetSplitDNSZones(nil)
	m, _ = app.ask(lo(office.port), mkQuery(20, "git.vpn.test", D.TypeA, 0))
	if answerIP(t, m) != "192.0.2.1" {
		t.Errorf("a removed zone is still forwarded: %v", m)
	}
}

// 3. TCP port 53: the same, per query, over the stream.
func TestDNSForwardsIntranetNamesTCP(t *testing.T) {
	office, plain := newTestDNSTCP(t, "10.1.1.1"), newTestDNS(t, "192.0.2.1")
	useDNSPort(t, office.port)
	resetSplitZones(t)
	SetSplitDNSZones([]string{"vpn.test"})
	ssPort, packets := ssUDPServer(t, "secretpw")
	startCoreWithProfile(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT", intranetProfile(t, "corp.test"))
	useCoreResolver(t, plain)
	events := collectEvents(t)

	fd, err := OpenTCPWithFlags("127.0.0.1", dnsPort, udpApp1, 54520, 54520, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := swiftSide(t, fd)
	ask := func(id uint16, name string, qtype uint16) *D.Msg {
		q := mkQuery(id, name, qtype, 0)
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		var head [2]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, binary.BigEndian.Uint16(head[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatal(err)
		}
		var m D.Msg
		if err := m.Unpack(b); err != nil {
			t.Fatal(err)
		}
		return &m
	}
	if m := ask(0x0A0A, "a.corp.test", D.TypeA); m.Id != 0x0A0A || answerIP(t, m) != "10.1.1.1" {
		t.Errorf("intranet over TCP: %v", m)
	}
	if m := ask(0x0B0B, "x.vpn.test", D.TypeA); answerIP(t, m) != "10.1.1.1" {
		t.Errorf("zone over TCP: %v", m)
	}
	if m := ask(0x0C0C, "pub.example.test", D.TypeA); answerIP(t, m) != "192.0.2.1" || office.count("pub.example.test") != 0 {
		t.Errorf("public over TCP: %v", m)
	}
	if m := ask(0x0D0D, "big.corp.test", D.TypeTXT); m.Truncated || len(m.Answer) != 20 {
		t.Errorf("a TCP reply is whole: %v", m)
	}
	if packets.Load() != 0 {
		t.Errorf("the node saw %d datagrams", packets.Load())
	}
	Stop()
	last := lastEvent(events.end(t, 54520))
	if last.DNS != DNSPathCore && last.DNS != DNSPathForward {
		t.Errorf("final event %+v", last)
	}
	sawForward := false
	for _, ev := range events.forPort(54520) {
		sawForward = sawForward || ev.DNS == DNSPathForward
	}
	if !sawForward {
		t.Error("no event said forward")
	}
}

// 3. A strict query for an intranet name is DoH through the route, never plaintext to the resolver.
func TestDNSStrictIntranetQueryIsNeverForwarded(t *testing.T) {
	office, plain, doh := newTestDNS(t, "10.1.1.1"), newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDNSPort(t, office.port)
	useDoH(t, doh)
	resetSplitZones(t)
	SetSplitDNSZones([]string{"vpn.test"})
	sp, relayed := socksServer(t, doh.port)
	startCoreWithProfile(t, socksLink(sp, "Hop"), "IN-USER,com.example.udp,Hop\nMATCH,DIRECT", intranetProfile(t, "corp.test"))
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 54530, FlagStrict)

	for i, name := range []string{"a.corp.test", "git.vpn.test"} {
		m, _ := app.ask(lo(office.port), mkQuery(uint16(i+1), name, D.TypeA, 0))
		if answerIP(t, m) != "192.0.2.2" {
			t.Errorf("%s: %v, want the DoH server's answer", name, m)
		}
	}
	if office.total() != 0 || plain.total() != 0 || relayed.Load() == 0 {
		t.Errorf("office %d, core resolver %d, relayed %d", office.total(), plain.total(), relayed.Load())
	}
}

// 3. With enhanced mode issuing, the intranet query is forwarded, not faked; a public one is still faked.
func TestDNSForwardWinsOverFakeAnswers(t *testing.T) {
	office, plain := newTestDNS(t, "10.1.1.1"), newTestDNS(t, "192.0.2.1")
	useDNSPort(t, office.port)
	resetSplitZones(t)
	SetSplitDNSZones([]string{"vpn.test"})
	ssPort, _ := ssUDPServer(t, "secretpw")
	startEnhancedCore(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
	setIntranetUser([]string{"corp.test"})
	t.Cleanup(func() { setIntranetUser(nil) })
	useCoreResolver(t, plain)
	app := openUDPFlow(t, udpApp1, 54540, 0)

	for i, name := range []string{"a.corp.test", "x.vpn.test", "wiki.lan"} {
		m, _ := app.ask(lo(office.port), mkQuery(uint16(i+1), name, D.TypeA, 0))
		if ip := answerIP(t, m); ip != "10.1.1.1" {
			t.Errorf("%s answered %s, want the office resolver's address", name, ip)
		}
	}
	m, _ := app.ask(lo(office.port), mkQuery(9, "fake.example.test", D.TypeA, 0))
	if ip := netip.MustParseAddr(answerIP(t, m)); !netip.MustParsePrefix("198.18.0.0/16").Contains(ip) {
		t.Errorf("a public name is still faked: %v", ip)
	}
	if office.count("fake.example.test") != 0 {
		t.Error("a public name was forwarded")
	}
}

// 3. A resolver that does not answer gives SERVFAIL at the deadline; a resolver that is the fake range or a REJECT route is
// not forwarded to.
func TestDNSForwardFailureIsServfail(t *testing.T) {
	office, plain := newTestDNS(t, "10.1.1.1"), newTestDNS(t, "192.0.2.1")
	useDNSPort(t, office.port)
	resetSplitZones(t)
	withReplyTimeout(t, 600*time.Millisecond)
	ssPort, _ := ssUDPServer(t, "secretpw")
	startCoreWithProfile(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT", intranetProfile(t, "corp.test"))
	useCoreResolver(t, plain)
	events := collectEvents(t)
	app := openUDPFlow(t, udpApp1, 54550, 0)

	office.mute.Store(true)
	start := time.Now()
	m, _ := app.ask(lo(office.port), mkQuery(1, "a.corp.test", D.TypeA, 0))
	if m.Rcode != D.RcodeServerFailure || m.Id != 1 || time.Since(start) > 3*time.Second {
		t.Errorf("mute resolver: %v after %v", m, time.Since(start))
	}
	if plain.total() != 0 {
		t.Error("a failed forward fell back to the core's resolver")
	}
	office.mute.Store(false)
	m, _ = app.ask(lo(office.port), mkQuery(2, "a.corp.test", D.TypeA, 0))
	if answerIP(t, m) != "10.1.1.1" {
		t.Errorf("the next query: %v", m)
	}
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 54550))
	if last.DNS != DNSPathForward || last.DNSFailed != 1 || last.DNSAnswered != 1 {
		t.Errorf("final event %+v", last)
	}
	// A destination in the benchmark / fake range is not a resolver to forward to.
	rt := &dnsRoute{dest: netip.MustParseAddrPort("198.18.0.2:53")}
	req := new(D.Msg)
	req.SetQuestion("a.corp.test.", D.TypeA)
	if rt.wantsForward(req) {
		t.Error("forwarding to a fake address")
	}
}

// The reader of the reply ignores a datagram that is not the answer to this query.
func TestForwardExchangeIgnoresOtherReplies(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var q D.Msg
		_ = q.Unpack(buf[:n])
		wrong := new(D.Msg)
		wrong.SetReply(&q)
		wrong.Id++
		b, _ := wrong.Pack()
		_, _ = pc.WriteTo(b, from)
		right := new(D.Msg)
		right.SetReply(&q)
		b, _ = right.Pack()
		_, _ = pc.WriteTo(b, from)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m, err := forwardExchange(ctx, netip.MustParseAddrPort(pc.LocalAddr().String()), mkQuery(77, "a.corp.test", D.TypeA, 0), false)
	if err != nil || m.Id != 77 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestSplitZonesSurviveStartAndStop(t *testing.T) {
	resetSplitZones(t)
	SetSplitDNSZones([]string{"vpn.test"})
	startCore(t, "MATCH,DIRECT")
	Stop()
	if !forwardsDNS("x.vpn.test") {
		t.Error("the zones were dropped by a stop")
	}
}

// A resolver on a link-local IPv6 address keeps its interface zone when a query is forwarded to it (UDP and TCP), L1.
func TestDNSForwardKeepsTheResolversZone(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "["+linkLocalHost+"]:0")
	if err != nil {
		t.Skipf("no %s on lo0 in this environment: %v", linkLocalHost, err)
	}
	office := &dnsAnswerer{ip: "10.1.1.1"}
	udpSrv := &D.Server{PacketConn: pc, Handler: D.HandlerFunc(func(w D.ResponseWriter, r *D.Msg) { _ = w.WriteMsg(office.answer(r)) })}
	go func() { _ = udpSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = udpSrv.Shutdown() })
	port := pc.LocalAddr().(*net.UDPAddr).Port
	tl, err := net.Listen("tcp6", fmt.Sprintf("[%s]:%d", linkLocalHost, port))
	if err != nil {
		t.Skipf("tcp %s:%d: %v", linkLocalHost, port, err)
	}
	tcpSrv := &D.Server{Listener: tl, Handler: D.HandlerFunc(func(w D.ResponseWriter, r *D.Msg) { _ = w.WriteMsg(office.answer(r)) })}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = tcpSrv.Shutdown() })
	useDNSPort(t, port)
	resetSplitZones(t)
	// The test port is not 53, which the local-network block leaves to the rules: take the block away so the query is a DNS1 hijack.
	withoutLocalNetworkBlock(t)
	ssPort, _ := ssUDPServer(t, "secretpw")
	startCoreWithProfile(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT", intranetProfile(t, "corp.test"))

	app := openUDPFlow(t, udpApp1, 54560, 0)
	app.send(udpNameMessage(linkLocalHost, uint16(port), mkQuery(1, "a.corp.test", D.TypeA, 0)))
	r := app.read(4 * time.Second)
	var m D.Msg
	if r.err != nil || r.closed || m.Unpack(r.payload) != nil || m.Id != 1 || answerIP(t, &m) != "10.1.1.1" {
		t.Fatalf("UDP forward to a link-local resolver: %+v", r)
	}
	// macOS reaches its own fe80::1 without a zone, so the answer alone proves nothing: the route must carry the zone.
	var zone string
	udpFlows.Range(func(k, _ any) bool {
		if f := k.(*udpFlow); f.port == 54560 {
			f.mu.Lock()
			for _, rt := range f.hijacked { // the session keeps its DNS routes here
				zone = rt.dest.Addr().Zone()
			}
			f.mu.Unlock()
		}
		return true
	})
	if zone != "lo0" {
		t.Errorf("the UDP forward target has zone %q, want lo0", zone)
	}

	fd, err := OpenTCPWithFlags(linkLocalHost, dnsPort, udpApp1, 54561, 54561, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := swiftSide(t, fd)
	q := mkQuery(2, "a.corp.test", D.TypeA, 0)
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		t.Fatalf("TCP forward to a link-local resolver: %v", err)
	}
	b := make([]byte, binary.BigEndian.Uint16(head[:]))
	_, _ = io.ReadFull(conn, b)
	linkLocal := flowTo("tcp", netip.MustParseAddr("fe80::1"), dnsPort)
	linkLocal.InName, linkLocal.InUser, linkLocal.Zone = "approute", "com.example.udp", "lo0"
	if rt := dnsStreamRoute(linkLocal, 0); rt == nil || rt.dest.Addr().Zone() != "lo0" {
		t.Errorf("the TCP forward target %+v lost its zone", rt)
	}
	var tm D.Msg
	if err := tm.Unpack(b); err != nil || tm.Id != 2 || answerIP(t, &tm) != "10.1.1.1" {
		t.Fatalf("TCP reply: %v %v", &tm, err)
	}
}
