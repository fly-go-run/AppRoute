package engine

import (
	"encoding/json"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tap is a TCP front that counts the connections it accepts and forwards them to target, so a test can say how many
// connections a server received without relying on the destinations it relays to.
func tap(t *testing.T, target int, mute *atomic.Bool) (port int, accepted *atomic.Int32) {
	t.Helper()
	return tapDelayed(t, target, mute, nil)
}

// tapDelayed is tap with a delay (nanoseconds, changeable during the test) before the connection is forwarded: the
// client's first reply from the server comes that much later.
func tapDelayed(t *testing.T, target int, mute *atomic.Bool, delay *atomic.Int64) (port int, accepted *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	accepted = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				if mute != nil && mute.Load() {
					_, _ = io.Copy(io.Discard, c)
					return
				}
				if delay != nil {
					time.Sleep(time.Duration(delay.Load()))
				}
				up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, accepted
}

// chainEnv is two SOCKS entries, a SOCKS landing node and an echo server: Mac -> entry -> landing -> echo.
type chainEnv struct {
	echo                         int
	echoAccepted                 *atomic.Int32
	landing                      int // the landing server's front port (counts accepts)
	landingAccepted              *atomic.Int32
	landingRelayed               *atomic.Int32 // connections the landing server relayed to the echo server
	entryA, entryB               int
	entryAMute                   *atomic.Bool
	entryAAccepted, entryBRelays *atomic.Int32 // A: accepts at its front; B: connections it relayed to the landing server
	events                       *collector
}

func newChainEnv(t *testing.T) *chainEnv {
	t.Helper()
	e := &chainEnv{entryAMute: new(atomic.Bool)}
	e.echo, e.echoAccepted = echoServer(t)
	landingBackend, relayed := socksServer(t, e.echo)
	e.landingRelayed = relayed
	e.landing, e.landingAccepted = tap(t, landingBackend, nil)
	aBackend, _ := socksServer(t, e.landing)
	e.entryA, e.entryAAccepted = tap(t, aBackend, e.entryAMute)
	e.entryB, e.entryBRelays = socksServer(t, e.landing)
	return e
}

func (e *chainEnv) links(names ...string) string {
	var out []string
	for _, n := range names {
		switch n {
		case "Landing":
			out = append(out, socksLink(e.landing, n))
		case "EntryA":
			out = append(out, socksLink(e.entryA, n))
		case "EntryB":
			out = append(out, socksLink(e.entryB, n))
		}
	}
	return strings.Join(out, "\n")
}

func chainOpts(t *testing.T, links, rules string, prof Profile) Options {
	t.Helper()
	return Options{ShareLinks: links, Rules: rules, Profile: profileJSON(t, prof)}
}

func chainByNode(t *testing.T, node string) ChainStatus {
	t.Helper()
	var st struct {
		Chains []ChainStatus `json:"chains"`
	}
	if err := json.Unmarshal([]byte(Status()), &st); err != nil {
		t.Fatal(err)
	}
	for _, c := range st.Chains {
		if c.Node == node {
			return c
		}
	}
	t.Fatalf("no chain status for %q in %s", node, Status())
	return ChainStatus{}
}

const chainApp = "com.example.chain"

func chainRules(target string) string {
	return policyBlock("IN-USER,"+chainApp+","+target) + "MATCH,DIRECT"
}

// settle lets the start-up health checks finish, so counters read afterwards belong to the test's own flows.
func settle() { time.Sleep(500 * time.Millisecond) }

// 1. A landing node through an entry node: the entry carries the connection to the landing server, which relays to the
// echo server; the decision event names the entry.
func TestChainThroughANode(t *testing.T) {
	e := newChainEnv(t)
	startProfile(t, chainOpts(t, e.links("EntryA", "Landing"), chainRules("Landing"),
		Profile{Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}}}))
	events := collectEvents(t)
	settle()
	entry0, land0, relay0, echo0 := e.entryAAccepted.Load(), e.landingAccepted.Load(), e.landingRelayed.Load(), e.echoAccepted.Load()

	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49001, 0)
	if _, err := tryEcho(conn, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if d := e.entryAAccepted.Load() - entry0; d != 1 {
		t.Errorf("the entry accepted %d connections, want 1", d)
	}
	if d := e.landingAccepted.Load() - land0; d != 1 {
		t.Errorf("the landing server accepted %d connections, want 1 (through the entry)", d)
	}
	if d := e.landingRelayed.Load() - relay0; d != 1 {
		t.Errorf("the landing server relayed %d connections to the echo server, want 1", d)
	}
	if d := e.echoAccepted.Load() - echo0; d != 1 {
		t.Errorf("the echo server accepted %d connections, want 1", d)
	}
	ev := events.endWithin(t, 49001, 5*time.Second)
	if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"EntryA"}) {
		t.Errorf("chain %v entry %v, want final Landing through [EntryA]", ev.Chain, ev.Entry)
	}
	if !strings.Contains(ev.JSON(), `"entry":["EntryA"]`) {
		t.Errorf("event JSON %s lacks the entry", ev.JSON())
	}
	if c := chainByNode(t, "Landing"); c.Problem != "" || c.EntryGroup != "" || c.Via != "EntryA" {
		t.Errorf("status %+v", c)
	}
}

// 2. A landing node through a group of two entries whose current one is silent: K2's failover completes the request
// through the other entry, and the event names the node that was used.
func TestChainThroughAGroupFailsOverInsideTheEntry(t *testing.T) {
	e := newChainEnv(t)
	startProfile(t, chainOpts(t, e.links("EntryA", "EntryB", "Landing"), chainRules("Landing"), Profile{
		Groups: []ProfileGroup{{Name: "入口组", Type: groupTypeFallback, Members: []string{"EntryA", "EntryB"}}},
		Chains: []ProfileChain{{Node: "Landing", Via: "入口组"}},
	}))
	events := collectEvents(t)
	settle()
	hidden := "Landing" + EntrySuffix
	if got := groupMembers(t, hidden); !reflect.DeepEqual(got, []string{"EntryA", "EntryB"}) {
		t.Fatalf("entry group members %v", got)
	}
	if c := chainByNode(t, "Landing"); c.EntryGroup != hidden || c.Problem != "" {
		t.Fatalf("status %+v", c)
	}
	e.entryAMute.Store(true) // A stays up but never answers
	relayB0 := e.entryBRelays.Load()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49002, 0)
	elapsed, err := tryEcho(conn, 8*time.Second)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("the request did not complete through the other entry: %v (after %v)", err, elapsed)
	}
	if elapsed > 5*time.Second {
		t.Errorf("failover took %v", elapsed)
	}
	if e.entryBRelays.Load()-relayB0 < 1 {
		t.Error("the other entry did not carry the connection")
	}
	ev := events.endWithin(t, 49002, 5*time.Second)
	if want := []string{hidden, "EntryB"}; !reflect.DeepEqual(ev.Entry, want) {
		t.Errorf("entry %v, want %v", ev.Entry, want)
	}
}

// The tunnel's early writer carries the app's peeked first bytes for the landing handshake. A racing entry group must
// not write them into the entry connection: the landing server would read them as the start of its own protocol.
func TestChainEntryGroupDoesNotReceiveTheAppsBytes(t *testing.T) {
	va, payloadsA := vlessServer(t)
	vb, payloadsB := vlessServer(t)
	echo, _ := echoServer(t)
	landingBackend, _ := socksServer(t, echo)
	landing, _ := tap(t, landingBackend, nil)
	vless := func(port int, name string) string {
		return "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(port) + "?security=none&type=tcp&encryption=none#" + name
	}
	startProfile(t, chainOpts(t, vless(va, "VA")+"\n"+vless(vb, "VB")+"\n"+socksLink(landing, "Landing"), chainRules("Landing"), Profile{
		Groups: []ProfileGroup{{Name: "入口组", Type: groupTypeFallback, Members: []string{"VA", "VB"}}},
		Chains: []ProfileChain{{Node: "Landing", Via: "入口组"}},
	}))
	settle()
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: chainApp}, 49003, 0)
	msg := []byte("first bytes of the stream")
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(msg) {
		t.Fatalf("reply %q err %v", got, err)
	}
	// The entry server saw the landing's SOCKS greeting first: the stream starts with version 5, never with the app's text.
	for _, p := range append(payloadsA(), payloadsB()...) {
		if strings.Contains(p, "first bytes") && !strings.HasPrefix(p, "\x05") {
			t.Errorf("an entry connection received the app's bytes before the landing handshake: %q", p)
		}
	}
}

// 3. A landing node through 自动选择: the hidden group holds neither the landing node nor another chained node, and a
// configuration with two such chains loads and carries traffic.
func TestChainThroughAutoSelectHasNoLoop(t *testing.T) {
	e := newChainEnv(t)
	other, _ := socksServer(t, 0)
	links := e.links("EntryA", "EntryB", "Landing") + "\n" + socksLink(other, "Landing2")
	prof := Profile{Chains: []ProfileChain{{Node: "Landing", Via: AutoGroup}, {Node: "Landing2", Via: AutoGroup}}}
	built, _, err := buildNodeSet(Options{ShareLinks: links, Profile: profileJSON(t, prof), ControllerPort: 19191, ControllerSecret: "s"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string][]string{}
	for _, g := range built.groups {
		if strings.HasSuffix(g.Name, EntrySuffix) {
			members[g.Name] = g.Members
			if !g.Hidden || g.Kind != kindURLTest || g.Expected != "204" {
				t.Errorf("entry group %v", g)
			}
		}
	}
	want := []string{"EntryA", "EntryB"}
	if len(members) != 2 || !reflect.DeepEqual(members["Landing"+EntrySuffix], want) || !reflect.DeepEqual(members["Landing2"+EntrySuffix], want) {
		t.Errorf("entry groups %v, want both [EntryA EntryB]", members)
	}
	dialers := map[string]string{}
	ns, err := importNodes(links, &prof, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ns.nodes {
		if p.DialerProxy != "" {
			dialers[p.Name] = p.DialerProxy
		}
	}
	if len(dialers) != 2 || dialers["Landing"] != "Landing"+EntrySuffix || dialers["Landing2"] != "Landing2"+EntrySuffix {
		t.Errorf("dialer-proxy %v", dialers)
	}

	startProfile(t, chainOpts(t, links, chainRules("Landing"), prof))
	settle()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49004, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if e.landingRelayed.Load() < 1 {
		t.Error("the landing server did not carry the connection")
	}
}

// 4. The entry node disappears in an Apply: the configuration still loads, a dial through the landing node fails, the
// landing server never sees a connection from the client directly, and the problem is reported.
func TestChainWithRemovedEntryFailsAndIsReported(t *testing.T) {
	e := newChainEnv(t)
	prof := Profile{Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}}}
	other, _ := socksServer(t, 0)
	startProfile(t, chainOpts(t, e.links("EntryA", "Landing"), chainRules("Landing"), prof))
	events := collectEvents(t)
	res, err := Apply(e.links("Landing")+"\n"+socksLink(other, "Other"), chainRules("Landing"), profileJSON(t, prof))
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(res.Chains) != 1 || res.Chains[0].Problem != chainMissingVia || res.Chains[0].EntryGroup != "Landing"+EntrySuffix {
		t.Fatalf("result %+v", res.Chains)
	}
	if c := chainByNode(t, "Landing"); c.Problem != chainMissingVia {
		t.Errorf("status %+v", c)
	}
	settle()
	land0, echo0 := e.landingAccepted.Load(), e.echoAccepted.Load()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49005, 0)
	if _, err := tryEcho(conn, 5*time.Second); err == nil {
		t.Fatal("a dial through a landing node without an entry succeeded")
	}
	_ = conn.Close()
	ev := events.endWithin(t, 49005, 8*time.Second)
	if ev.Failure == "" {
		t.Errorf("no failure kind: %+v", ev)
	}
	if d := e.landingAccepted.Load() - land0; d != 0 {
		t.Errorf("the landing server saw %d connections, want 0", d)
	}
	if d := e.echoAccepted.Load() - echo0; d != 0 {
		t.Errorf("the echo server saw %d connections, want 0", d)
	}
}

// An entry group with no node left for the landing node (the only region member is the landing node) is empty: dials
// fail and the problem is empty-entry. An entry that names nothing at all is missing-via; neither is an Apply error.
func TestChainEmptyEntryGroupAndUnusedChain(t *testing.T) {
	e := newChainEnv(t)
	prof := Profile{
		Groups: []ProfileGroup{{Name: "只有落地", Type: groupTypeURLTest, Members: []string{"Landing"}}},
		Chains: []ProfileChain{{Node: "Landing", Via: "只有落地"}, {Node: "Gone", Via: "EntryA"}},
	}
	startProfile(t, chainOpts(t, e.links("EntryA", "Landing"), chainRules("Landing"), prof))
	if c := chainByNode(t, "Landing"); c.Problem != chainEmptyEntry || c.EntryGroup != "Landing"+EntrySuffix {
		t.Errorf("status %+v", c)
	}
	if c := chainByNode(t, "Gone"); c.Problem != chainUnused || c.EntryGroup != "" {
		t.Errorf("status %+v", c)
	}
	if got := groupMembers(t, "Landing"+EntrySuffix); len(got) != 0 {
		t.Errorf("empty entry group members %v", got)
	}
	settle()
	land0 := e.landingAccepted.Load()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49006, 0)
	if _, err := tryEcho(conn, 5*time.Second); err == nil {
		t.Fatal("a dial through an empty entry group succeeded")
	}
	_ = conn.Close()
	if d := e.landingAccepted.Load() - land0; d != 0 {
		t.Errorf("the landing server saw %d connections, want 0", d)
	}
}

// 5. A strict flow on a landing node whose entry is down is blocked: nothing reaches the landing server or the echo
// server. A non-strict 代理 app falls back (landing -> 自动选择 -> DIRECT), which is the documented change of exit.
func TestStrictFlowThroughChainWithDeadEntryIsBlocked(t *testing.T) {
	e := newChainEnv(t)
	dead := freePort(t) // nobody listens
	prof := Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Dead"}}}
	rules := policyBlock("IN-USER,"+chainApp+",Landing", "IN-USER,com.example.loose,Landing"+FallbackSuffix) + "MATCH,DIRECT"
	links := socksLink(dead, "Dead") + "\n" + e.links("Landing")
	startProfile(t, chainOpts(t, links, rules, prof))
	events := collectEvents(t)
	settle()
	land0, echo0 := e.landingAccepted.Load(), e.echoAccepted.Load()

	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49007, FlagStrict)
	if _, err := tryEcho(conn, 5*time.Second); err == nil {
		t.Fatal("a strict flow got through a chain with a dead entry")
	}
	_ = conn.Close()
	ev := events.endWithin(t, 49007, 8*time.Second)
	if ev.Failure == "" || chainLast(ev) == "DIRECT" {
		t.Errorf("event %+v: want a failed dial, never DIRECT", ev)
	}
	if d := e.landingAccepted.Load() - land0; d != 0 {
		t.Errorf("the landing server saw %d connections, want 0", d)
	}
	if d := e.echoAccepted.Load() - echo0; d != 0 {
		t.Errorf("the echo server saw %d connections, want 0", d)
	}

	// Not strict: the app falls back, so the request reaches the echo server some other way (DIRECT in this fixture).
	loose := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: "com.example.loose"}, 49008, 0)
	if _, err := tryEcho(loose, 10*time.Second); err != nil {
		t.Fatalf("a non-strict app did not fall back: %v", err)
	}
	_ = loose.Close()
	if d := e.landingAccepted.Load() - land0; d != 0 {
		t.Errorf("the broken chain reached the landing server (%d)", d)
	}
}

// 6. Invalid entries are refused by the parser; an Apply with one changes nothing.
func TestChainValidation(t *testing.T) {
	groups := `{"name":"Pick","type":"select","members":["节点选择"]},{"name":"Region","type":"url-test","members":[]}`
	cases := map[string]string{
		"direct":       `[{"node":"L","via":"DIRECT"}]`,
		"reject":       `[{"node":"L","via":"REJECT"}]`,
		"select":       `[{"node":"L","via":"节点选择"}]`,
		"select group": `[{"node":"L","via":"Pick"}]`,
		"self":         `[{"node":"L","via":"L"}]`,
		"two hops":     `[{"node":"L","via":"M"},{"node":"M","via":"N"}]`,
		"chained via":  `[{"node":"L","via":"M"},{"node":"X","via":"L"}]`,
		"duplicate":    `[{"node":"L","via":"A"},{"node":"L","via":"B"}]`,
		"empty via":    `[{"node":"L","via":""}]`,
		"hidden name":  `[{"node":"L","via":"X` + EntrySuffix + `"}]`,
		"unknown key":  `[{"node":"L","via":"A","extra":1}]`,
	}
	for name, chains := range cases {
		text := `{"version":1,"groups":[` + groups + `],"ruleSets":[],"systemDNSDomains":[],"chains":` + chains + `}`
		if _, err := ParseProfile(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := `{"version":1,"groups":[` + groups + `],"ruleSets":[],"systemDNSDomains":[],"chains":[{"node":"L","via":"A"},{"node":"M","via":"自动选择"},{"node":"N","via":"Region"}]}`
	if p, err := ParseProfile(ok); err != nil || len(p.Chains) != 3 {
		t.Fatalf("valid chains: %v", err)
	}
	// Absent decodes as none; a group name ending in the reserved suffix is refused.
	if p, err := ParseProfile(`{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[]}`); err != nil || len(p.Chains) != 0 {
		t.Fatalf("no chains: %v", err)
	}
	if _, err := ParseProfile(`{"version":1,"groups":[{"name":"A` + EntrySuffix + `","type":"select","members":[]}],"ruleSets":[],"systemDNSDomains":[]}`); err == nil {
		t.Error("a group named with the entry suffix was accepted")
	}

	// Nothing is applied when the profile is invalid.
	e := newChainEnv(t)
	good := Profile{Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}}}
	startProfile(t, chainOpts(t, e.links("EntryA", "Landing"), chainRules("Landing"), good))
	before := proxyObject("Landing")
	bad := `{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[],"chains":[{"node":"Landing","via":"DIRECT"}]}`
	if _, err := Apply(e.links("EntryA", "Landing"), chainRules("Landing"), bad); err == nil {
		t.Fatal("apply accepted a DIRECT entry")
	}
	if proxyObject("Landing") != before || chainByNode(t, "Landing").Via != "EntryA" {
		t.Error("a rejected profile changed the running configuration")
	}
}

// A UDP-based landing node is not chained: it is reported, and its dials go to the empty entry group (fail), never out
// directly.
func TestChainUDPLandingIsReportedAndBlocked(t *testing.T) {
	e := newChainEnv(t)
	hy := "hysteria2://pw@127.0.0.1:" + strconv.Itoa(freePort(t)) + "?insecure=1&sni=localhost#Hy2"
	prof := Profile{Chains: []ProfileChain{{Node: "Hy2", Via: "EntryA"}}}
	startProfile(t, chainOpts(t, e.links("EntryA")+"\n"+hy, chainRules("Hy2"), prof))
	if c := chainByNode(t, "Hy2"); c.Problem != chainUDPLanding || c.EntryGroup != "Hy2"+EntrySuffix {
		t.Errorf("status %+v", c)
	}
	if got := groupMembers(t, "Hy2"+EntrySuffix); len(got) != 0 {
		t.Errorf("members %v", got)
	}
	x, ok := exitNamed("Hy2")
	if !ok {
		t.Fatal("native landing missing")
	}
	if d := x.(*nodeExit).def.DialerProxy; d != "Hy2"+EntrySuffix {
		t.Errorf("dialer-proxy %q", d)
	}
}

// 7. Status and the logs carry no server address and no credential.
func TestChainStatusAndLogsHideAddressesAndCredentials(t *testing.T) {
	e := newChainEnv(t)
	secretLink := "ss://YWVzLTI1Ni1nY206Y2hhaW5zZWNyZXQ@203.0.113.77:8388#Secret"
	prof := Profile{Chains: []ProfileChain{{Node: "Secret", Via: "EntryA"}, {Node: "Landing", Via: "自动选择"}, {Node: "Gone", Via: "EntryB"}}}
	links := e.links("EntryA", "Landing") + "\n" + secretLink
	logs := captureLog(t, func() {
		startProfile(t, chainOpts(t, links, chainRules("Landing"), prof))
		if _, err := Apply(links, chainRules("Landing")+"\n# again", profileJSON(t, prof)); err != nil {
			t.Fatal(err)
		}
	})
	status := Status()
	for _, text := range []string{status, logs} {
		for _, secret := range []string{"203.0.113.77", "chainsecret", "Y2hhaW5zZWNyZXQ", "127.0.0.1:" + strconv.Itoa(e.landing)} {
			if strings.Contains(text, secret) {
				t.Errorf("%q leaked in %.200s", secret, text)
			}
		}
	}
	if !strings.Contains(status, `"chains"`) {
		t.Errorf("status has no chains: %s", status)
	}
}

// Apply keeps the landing node's object when nothing about it changed, also while its entry group is rebuilt because
// the group it copies gained a member (mihomo resolves dialer-proxy by name at dial time).
func TestApplyKeepsTheLandingObject(t *testing.T) {
	e := newChainEnv(t)
	extra, _ := socksServer(t, 0)
	prof := Profile{
		Groups: []ProfileGroup{{Name: "入口组", Type: groupTypeURLTest, Members: []string{"EntryA", "EntryB"}}},
		Chains: []ProfileChain{{Node: "Landing", Via: "入口组"}},
	}
	rules := chainRules("Landing")
	links := e.links("EntryA", "EntryB", "Landing")
	startProfile(t, chainOpts(t, links, rules, prof))
	landing, entryA := proxyObject("Landing"), proxyObject("EntryA")

	if _, err := Apply(links, rules+"\n# only the rules", profileJSON(t, prof)); err != nil {
		t.Fatal(err)
	}
	if proxyObject("Landing") != landing {
		t.Fatal("a rules-only apply replaced the landing node")
	}
	hidden := proxyObject("Landing" + EntrySuffix)

	prof2 := prof
	prof2.Groups = []ProfileGroup{{Name: "入口组", Type: groupTypeURLTest, Members: []string{"EntryA", "EntryB", "Extra"}}}
	links2 := links + "\n" + socksLink(extra, "Extra")
	if _, err := Apply(links2, rules, profileJSON(t, prof2)); err != nil {
		t.Fatal(err)
	}
	if proxyObject("Landing") != landing || proxyObject("EntryA") != entryA {
		t.Error("a group change replaced the landing node or an entry node")
	}
	if proxyObject("Landing"+EntrySuffix) == hidden {
		t.Error("the entry group was not rebuilt over the new member")
	}
	if got := groupMembers(t, "Landing"+EntrySuffix); !reflect.DeepEqual(got, []string{"EntryA", "EntryB", "Extra"}) {
		t.Errorf("entry group members %v", got)
	}
	// The landing node still works through the rebuilt group.
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49009, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	// Changing the landing's entry changes its definition: a new object.
	prof3 := Profile{Groups: prof2.Groups, Chains: []ProfileChain{{Node: "Landing", Via: "EntryB"}}}
	if _, err := Apply(links2, rules, profileJSON(t, prof3)); err != nil {
		t.Fatal(err)
	}
	if proxyObject("Landing") == landing {
		t.Error("a new entry kept the old landing object")
	}
	if _, ok := cur.Load().exits["Landing"+EntrySuffix]; ok {
		t.Error("the entry group of a chain that now uses a node stayed registered")
	}
}

// The entry is reported when the entry connection comes up. A flow whose landing node then fails and falls back to
// another exit must not show that entry on the exit it really used; a failed flow on the landing node keeps it.
func TestEntryIsOnlyShownForTheLandingNodeItself(t *testing.T) {
	e := newChainEnv(t)
	// The entry is up and reaches the landing server's port, but the landing server hangs up on the SOCKS handshake.
	// (A port nobody listens on would make the entry's own SOCKS server answer "refused": the entry connection then
	// fails with that reply instead of coming up, and no entry is reported.)
	lnDead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lnDead.Close() })
	go func() {
		for {
			c, err := lnDead.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	deadLanding := lnDead.Addr().(*net.TCPAddr).Port
	links := socksLink(e.entryA, "EntryA") + "\n" + socksLink(deadLanding, "Landing")
	// The dial fails after the entry came up.
	prof := Profile{Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}}}
	rules := policyBlock("IN-USER,"+chainApp+",Landing", "IN-USER,com.example.loose,Landing"+FallbackSuffix) + "MATCH,DIRECT"
	startProfile(t, chainOpts(t, links, rules, prof))
	events := collectEvents(t)
	settle()

	strict := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49010, FlagStrict)
	if _, err := tryEcho(strict, 5*time.Second); err == nil {
		t.Fatal("a strict flow got through a dead landing node")
	}
	_ = strict.Close()
	ev := events.endWithin(t, 49010, 8*time.Second)
	if ev.Failure == "" || chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"EntryA"}) {
		t.Errorf("failed flow: failure %q chain %v entry %v", ev.Failure, ev.Chain, ev.Entry)
	}

	loose := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: "com.example.loose"}, 49011, 0)
	if _, err := tryEcho(loose, 15*time.Second); err != nil {
		t.Fatalf("the non-strict app did not fall back: %v", err)
	}
	_ = loose.Close()
	ev = events.endWithin(t, 49011, 8*time.Second)
	if chainLast(ev) == "Landing" || len(ev.Entry) != 0 {
		t.Errorf("fallen-back flow: chain %v entry %v, want an exit other than the landing node and no entry", ev.Chain, ev.Entry)
	}
}

// An entry that takes the TCP connection and never completes its own handshake (a VLESS WebSocket entry with early
// data, whose upgrade happens at the first write) must lose the entry race to a healthy entry. The race runs a
// handshake-only write on the entry connection for exactly this; without it the silent entry would win at once and the
// landing node would stall behind it.
func TestChainEntryRaceSkipsAnEntryThatNeverCompletesItsHandshake(t *testing.T) {
	e := newChainEnv(t)
	silent := new(atomic.Bool)
	silent.Store(true)
	wsPort, wsAccepted := tap(t, e.landing, silent) // accepts, never answers the upgrade
	ws := "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(wsPort) + "?security=none&type=ws&path=/&host=x&encryption=none&ed=2048#WSEntry"
	links := ws + "\n" + e.links("EntryB", "Landing")
	prof := Profile{
		Groups: []ProfileGroup{{Name: "入口组", Type: groupTypeFallback, Members: []string{"WSEntry", "EntryB"}}},
		Chains: []ProfileChain{{Node: "Landing", Via: "入口组"}},
	}
	startProfile(t, chainOpts(t, links, chainRules("Landing"), prof))
	events := collectEvents(t)
	settle()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49012, 0)
	elapsed, err := tryEcho(conn, 8*time.Second)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("the request stalled behind the silent entry: %v (after %v)", err, elapsed)
	}
	if wsAccepted.Load() < 1 {
		t.Error("the silent entry was never tried: the test does not exercise the race")
	}
	ev := events.endWithin(t, 49012, 5*time.Second)
	if want := []string{"Landing" + EntrySuffix, "EntryB"}; !reflect.DeepEqual(ev.Entry, want) {
		t.Errorf("entry %v, want %v", ev.Entry, want)
	}
}

// Two chained landing nodes race inside a group (each behind its own select group, since a landing node is not a member of
// an automatic group by itself). The winner's entry must be the one reported, even though the loser's entry came up after
// the winner's did: the entry belongs to the attempt that won.
func TestEntryOfTheWinningLandingAttemptIsReported(t *testing.T) {
	echo, _ := echoServer(t)
	back1, _ := socksServer(t, echo)
	back2, _ := socksServer(t, echo)
	muted := new(atomic.Bool)
	landing1, _ := tap(t, back1, muted) // takes the connection, never answers: Landing1 loses
	var landing2Delay, entryADelay atomic.Int64
	landing2, _ := tapDelayed(t, back2, nil, &landing2Delay)
	aBack, _ := socksServer(t, landing1)
	entryA, _ := tapDelayed(t, aBack, nil, &entryADelay)
	bBack, _ := socksServer(t, landing2)
	links := strings.Join([]string{socksLink(entryA, "EntryA"), socksLink(bBack, "EntryB"), socksLink(landing1, "Landing1"), socksLink(landing2, "Landing2")}, "\n")
	prof := Profile{
		Groups: []ProfileGroup{
			{Name: "甲", Type: groupTypeSelect, Members: []string{"Landing1"}},
			{Name: "乙", Type: groupTypeSelect, Members: []string{"Landing2"}},
			{Name: "落地组", Type: groupTypeFallback, Members: []string{"甲", "乙"}},
		},
		Chains: []ProfileChain{{Node: "Landing1", Via: "EntryA"}, {Node: "Landing2", Via: "EntryB"}},
	}
	startProfile(t, chainOpts(t, links, chainRules("落地组"), prof))
	events := collectEvents(t)
	settle()
	// A member that is itself a group gets the full 2 s before the next candidate starts. Landing2 starts then and its entry is
	// up at once; Landing1's entry comes up at ~2.4 s, after it; Landing2 completes at ~3.2 s, after Landing1's entry reported.
	muted.Store(true)
	entryADelay.Store(int64(2400 * time.Millisecond))
	landing2Delay.Store(int64(1200 * time.Millisecond))

	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: chainApp}, 49013, 0)
	elapsed, err := tryEcho(conn, 9*time.Second)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("no landing node completed: %v (after %v)", err, elapsed)
	}
	ev := events.endWithin(t, 49013, 5*time.Second)
	if chainLast(ev) != "Landing2" || !reflect.DeepEqual(ev.Entry, []string{"EntryB"}) {
		t.Errorf("chain %v entry %v, want Landing2 through [EntryB]", ev.Chain, ev.Entry)
	}
}

// A landing node is used only when it is chosen: automatic groups never pick it (listed or matched by a filter), 节点选择
// and select groups still list it, and removing the chain puts it back where it was.
func TestLandingNodesAreOutOfAutomaticGroups(t *testing.T) {
	e := newChainEnv(t)
	links := e.links("EntryA", "EntryB", "Landing")
	prof := Profile{
		Groups: []ProfileGroup{
			{Name: "落地区域", Type: groupTypeURLTest, Filter: "Landing"}, // matches only the landing node: left hollow
			{Name: "入口区域", Type: groupTypeURLTest, Filter: "Entry"},
			{Name: "故障转移", Type: groupTypeFallback, Members: []string{"EntryA", "Landing"}},
			{Name: "手选", Type: groupTypeSelect, Members: []string{"Landing", "EntryA"}},
		},
		Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}},
	}
	startProfile(t, chainOpts(t, links, chainRules("Landing"), prof))
	check := func(group string, want ...string) {
		t.Helper()
		if got := groupMembers(t, group); !reflect.DeepEqual(got, want) {
			t.Errorf("%s members %v, want %v", group, got, want)
		}
	}
	check(AutoGroup, "EntryA", "EntryB")
	check("入口区域", "EntryA", "EntryB")
	check("故障转移", "EntryA")
	check("落地区域", []string{}...)
	check(SelectGroup, AutoGroup, "EntryA", "EntryB", "Landing", "DIRECT")
	check("手选", "Landing", "EntryA")
	var st struct {
		GroupIssues []GroupIssue `json:"groupIssues"`
	}
	if err := json.Unmarshal([]byte(Status()), &st); err != nil || len(st.GroupIssues) != 1 || st.GroupIssues[0].Group != "落地区域" {
		t.Errorf("group issues %s", Status())
	}
	// The landing node is still a rule target.
	settle()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49014, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatalf("the landing node is not usable as a rule target: %v", err)
	}
	_ = conn.Close()

	// Without the chain it is an ordinary node again, in every group it matches.
	prof.Chains = nil
	if _, err := Apply(links, chainRules("Landing"), profileJSON(t, prof)); err != nil {
		t.Fatal(err)
	}
	check(AutoGroup, "EntryA", "EntryB", "Landing")
	check("落地区域", "Landing")
	check("故障转移", "EntryA", "Landing")

	// Adding it again takes it out; the choice in 节点选择 and the group objects are rebuilt, not lost.
	prof.Chains = []ProfileChain{{Node: "Landing", Via: "EntryB"}}
	if _, err := Apply(links, chainRules("Landing"), profileJSON(t, prof)); err != nil {
		t.Fatal(err)
	}
	check(AutoGroup, "EntryA", "EntryB")
	check(SelectGroup, AutoGroup, "EntryA", "EntryB", "Landing", "DIRECT")
}

// With only landing nodes imported, 自动选择 is hollow: it blocks instead of picking one.
func TestAutoSelectIsHollowWhenOnlyLandingNodesAreImported(t *testing.T) {
	e := newChainEnv(t)
	solo := Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Gone"}}}
	startProfile(t, chainOpts(t, e.links("Landing"), chainRules(AutoGroup), solo))
	if got := groupMembers(t, AutoGroup); len(got) != 0 {
		t.Errorf("自动选择 members %v", got)
	}
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49015, 0)
	if _, err := tryEcho(conn, 5*time.Second); err == nil {
		t.Fatal("a flow on an empty 自动选择 got through")
	}
	_ = conn.Close()
}
