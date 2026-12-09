package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

// Fake credentials: they never belong to a tailnet.
const (
	tsFakeKey = "tskey-auth-kFAKEFAKE1CNTRL-0123456789abcdefghijklmnop"
	tsFakeURL = "https://login.tailscale.com/a/1a2b3c4d5e6f7a8b"
)

func tsProfile(t testing.TB, hostname string) string {
	return profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: true, Hostname: hostname}})
}

func tsOptions(t *testing.T, profile, rules string) Options {
	return Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: rules, Profile: profile, ControllerPort: 9090, ControllerSecret: "s"}
}

// tsConfig is what the native runtime is built from for o: the node definitions, the groups (the policy fallback groups
// included), the rules the matcher compiles and the Tailscale node (absent when off), as generic values so a test can walk them.
func tsConfig(t *testing.T, o Options) map[string]any {
	t.Helper()
	ns, info, err := buildNodeSet(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"rules": []any{}, "proxies": []any{}, "proxy-groups": []any{}}
	for _, r := range info.ruleTexts {
		cfg["rules"] = append(cfg["rules"].([]any), r)
	}
	for _, d := range ns.nodes {
		cfg["proxies"] = append(cfg["proxies"].([]any), map[string]any{"name": d.Name, "type": d.Type})
	}
	if ns.tailscale != nil {
		cfg["tailscale"] = ns.tailscale
	}
	for _, g := range append(append([]groupSpec(nil), ns.groups...), fallbackGroupConfigs(info.fallbackGroups, ns.targets)...) {
		members := map[string]any{"name": g.Name, "proxies": []any{}}
		for _, m := range g.Members {
			members["proxies"] = append(members["proxies"].([]any), m)
		}
		cfg["proxy-groups"] = append(cfg["proxy-groups"].([]any), members)
	}
	return cfg
}

func tsOutbound(cfg map[string]any) *tailscaleConfig {
	ts, _ := cfg["tailscale"].(*tailscaleConfig)
	return ts
}

func tsNodeSet(t *testing.T, o Options) nodeSet {
	t.Helper()
	prof, err := ParseProfile(o.Profile)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := importNodes(o.ShareLinks, prof, o.HomeDir, nil, o.SecretURLs)
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func TestTailscaleOffUnlessEnabled(t *testing.T) {
	rules := policyBlock("IN-USER,com.example.a,"+SelectGroup) + "MATCH,DIRECT"
	for name, profile := range map[string]string{
		"no profile":   "",
		"no section":   profileJSON(t, Profile{}),
		"switch off":   profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: false, Hostname: "approute-mac"}}),
		"off, no host": profileJSON(t, Profile{Tailscale: &ProfileTailscale{}}),
	} {
		cfg := tsConfig(t, tsOptions(t, profile, rules))
		if tsOutbound(cfg) != nil {
			t.Errorf("%s: a Tailscale outbound", name)
		}
		for _, r := range cfg["rules"].([]any) {
			if strings.Contains(r.(string), TailscaleName) {
				t.Errorf("%s: rule %q", name, r)
			}
		}
	}
}

func TestTailscaleOutboundConfig(t *testing.T) {
	o := tsOptions(t, tsProfile(t, "approute-mac"), "MATCH,DIRECT")
	ts := tsNodeSet(t, o).tailscale
	if ts == nil {
		t.Fatal("no Tailscale outbound")
	}
	if ts.Hostname != "approute-mac" {
		t.Errorf("outbound %v", ts)
	}
	if ts.StateDir != filepath.Join(o.HomeDir, "tailscale") {
		t.Errorf("state-dir %q is not <core home>/tailscale", ts.StateDir)
	}
	// The exit is the UDP-capable node of that name; the tsnet node keeps its identity across restarts (not ephemeral), logs
	// in interactively (no key anywhere) against the default control server, and takes no subnet routes.
	var built V2T.Config
	old := tailscaleOpen
	tailscaleOpen = func(c V2T.Config) (V2O.Outbound, error) { built = c; return nil, errors.New("stand-in") }
	defer func() { tailscaleOpen = old }()
	if _, err := newTailscaleNode(*ts); err == nil {
		t.Fatal("the stand-in did not run")
	}
	if built.Dir != ts.StateDir || built.Hostname != "approute-mac" || built.Ephemeral || built.AuthKey != "" || built.ControlURL != "" {
		t.Errorf("tsnet config %+v", built)
	}
	// An empty hostname means the default.
	if def := tsNodeSet(t, tsOptions(t, tsProfile(t, ""), "MATCH,DIRECT")).tailscale; def == nil || def.Hostname != "approute" {
		t.Errorf("default hostname %v", def)
	}
}

// The block sits at the very top, above the app-policy block, the built-in blocks and the user's rules.
func TestTailscaleRulesAboveEverything(t *testing.T) {
	rules := policyBlock("IN-USER,com.example.a,"+SelectGroup, "IN-USER,com.example.b,REJECT") + "DOMAIN-SUFFIX,example.com,DIRECT\nMATCH,DIRECT"
	cfg := tsConfig(t, tsOptions(t, tsProfile(t, "approute-mac"), rules))
	got := cfg["rules"].([]any)
	if got[0] != "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve" || got[1] != "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve" {
		t.Errorf("rules start with %v", got[:2])
	}
	// The local-network block (LAN1) follows the Tailscale rules, the intranet block (IN1) after it, then the app policies.
	if n := len(localNetworkRules) + len(intranetRules(nil)); got[2] != localNetworkRules[0] || !strings.HasPrefix(got[2+n].(string), "IN-USER,com.example.a,") {
		t.Errorf("the app policies do not follow the blocks: %v", got[2:3+n])
	}
	if got[len(got)-1] != "MATCH,DIRECT" {
		t.Errorf("the final rule moved: %v", got[len(got)-1])
	}
	for i, r := range got[2:] {
		if strings.Contains(r.(string), TailscaleName) {
			t.Errorf("rules[%d] = %v: only the two built-in rules name the outbound", i+2, r)
		}
	}
	// Without the switch the rules are exactly what they were.
	plain := tsConfig(t, tsOptions(t, "", rules))["rules"].([]any)
	if len(plain) != len(got)-2 {
		t.Errorf("the block added %d rules, want 2", len(got)-len(plain))
	}
}

// Tailscale is a rule target of the block only: in no group, no fallback group, not in the automatic group, not a policy target.
func TestTailscaleIsInNoGroup(t *testing.T) {
	prof := Profile{Tailscale: &ProfileTailscale{Enabled: true},
		Groups: []ProfileGroup{{Name: "香港", Type: "url-test", Filter: ".*"}, {Name: "手动", Type: "select", Members: []string{SelectGroup}}}}
	rules := policyBlock("IN-USER,com.example.a,"+SelectGroup+FallbackSuffix, "IN-USER,com.example.b,"+TailscaleName) + "MATCH," + SelectGroup
	cfg := tsConfig(t, tsOptions(t, profileJSON(t, prof), rules))
	for _, g := range cfg["proxy-groups"].([]any) {
		for _, m := range g.(map[string]any)["proxies"].([]any) {
			if m == TailscaleName {
				t.Errorf("Tailscale is a member of %v", g.(map[string]any)["name"])
			}
		}
	}
	// A policy that names it is not a valid target: the core blocks it, like any missing target.
	found := false
	for _, r := range cfg["rules"].([]any) {
		if r == "IN-USER,com.example.b,REJECT" {
			found = true
		}
	}
	if !found {
		t.Errorf("a policy rule to Tailscale was not turned into REJECT: %v", cfg["rules"])
	}
}

// No node, group or profile group takes the reserved name.
func TestTailscaleNameIsReserved(t *testing.T) {
	links := "socks5://127.0.0.1:1#Tailscale\nsocks5://127.0.0.1:2#tailscale\nsocks5://127.0.0.1:3#Other"
	o := tsOptions(t, tsProfile(t, "approute-mac"), "MATCH,DIRECT")
	o.ShareLinks = links
	count := 0
	ns := tsNodeSet(t, o)
	for _, p := range ns.nodes {
		if strings.EqualFold(p.Name, TailscaleName) {
			count++
			t.Errorf("a node took the reserved name: %v", p.Name)
		}
	}
	if ns.tailscale != nil {
		count++
	}
	if count != 1 {
		t.Errorf("%d proxies named Tailscale, want the one outbound", count)
	}
	for _, name := range []string{TailscaleName, "tailscale", "TAILSCALE"} {
		_, err := ParseProfile(profileJSON(t, Profile{Groups: []ProfileGroup{{Name: name, Type: "select"}}}))
		if err == nil {
			t.Errorf("a group named %q was accepted", name)
		}
	}
}

func TestProfileTailscaleSection(t *testing.T) {
	for _, bad := range []string{"-x", "x-", "Mac Book", "mac_book", "MacBook", strings.Repeat("a", 64), "名字"} {
		if _, err := ParseProfile(profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: true, Hostname: bad}})); err == nil {
			t.Errorf("hostname %q was accepted", bad)
		}
	}
	for _, good := range []string{"", "a", "approute-mac", "m3", strings.Repeat("a", 63)} {
		if _, err := ParseProfile(profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: true, Hostname: good}})); err != nil {
			t.Errorf("hostname %q refused: %v", good, err)
		}
	}
	// Absent decodes as off; an unknown key inside the section is refused like everywhere in the profile.
	p, err := ParseProfile(`{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[]}`)
	if err != nil || p.Tailscale != nil {
		t.Errorf("absent section: %v %v", p, err)
	}
	if _, err := ParseProfile(`{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[],"tailscale":{"enabled":true,"hostname":"a","authKey":"x"}}`); err == nil {
		t.Error("an auth key field was accepted in the profile")
	}
}

func TestTailscaleStateDirIsOwnerOnly(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "tailscale")
	if err := os.Mkdir(dir, 0o755); err != nil { // left behind with another mode
		t.Fatal(err)
	}
	if err := prepareTailscaleDir(home); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %v, %v", st, err)
	}
	fresh := t.TempDir()
	if err := prepareTailscaleDir(fresh); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(fresh, "tailscale")); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("new state dir mode %v, %v", st, err)
	}
}

func TestTailscaleRedactionOfKeyAndAuthURL(t *testing.T) {
	cases := []string{
		"To authenticate, visit:\n\t" + tsFakeURL + "\n",
		"AuthURL is https://controlplane.example.org:8443/a/abcDEF123?x=1 now",
		"using key " + tsFakeKey,
		"using key tskey-auth-anotherOne-xyz",
		tsFakeURL + " and " + tsFakeKey,
	}
	for _, in := range cases {
		out := V2T.Redact(in, tsFakeKey)
		for _, leak := range []string{"tskey-", "/a/", tsFakeKey, "1a2b3c4d5e6f7a8b", "abcDEF123"} {
			if strings.Contains(out, leak) {
				t.Errorf("%q -> %q still has %q", in, out, leak)
			}
		}
	}
	if in := "[Tailscale](Tailscale) control: client.Login: ok"; V2T.Redact(in, tsFakeKey) != in {
		t.Error("an ordinary line was changed")
	}
}

// --- status mapping with a fake status source ---

func TestTailscaleStateMapping(t *testing.T) {
	cases := []struct {
		name string
		raw  V2T.Raw
		want string
	}{
		{"not started yet", V2T.Raw{}, TailscaleStarting},
		{"start failed", V2T.Raw{Failed: true}, TailscaleStopped},
		{"no state yet", V2T.Raw{Started: true, BackendState: "NoState"}, TailscaleStarting},
		{"starting", V2T.Raw{Started: true, BackendState: "Starting"}, TailscaleStarting},
		{"in use by another user", V2T.Raw{Started: true, BackendState: "InUseOtherUser"}, TailscaleStarting},
		{"needs login", V2T.Raw{Started: true, BackendState: "NeedsLogin"}, TailscaleNeedsLogin},
		{"key expired", V2T.Raw{Started: true, BackendState: "NeedsLogin", SelfExpired: true}, TailscaleExpired},
		{"needs approval", V2T.Raw{Started: true, BackendState: "NeedsMachineAuth"}, TailscaleNeedsApproval},
		{"stopped", V2T.Raw{Started: true, BackendState: "Stopped"}, TailscaleStopped},
		{"running", V2T.Raw{Started: true, BackendState: "Running"}, TailscaleRunning},
	}
	for _, c := range cases {
		if got := mapTailscale(c.raw, true); got.State != c.want || !got.Enabled {
			t.Errorf("%s: state %q enabled %v, want %q", c.name, got.State, got.Enabled, c.want)
		}
	}
	if got := mapTailscale(V2T.Raw{Failed: true}, true); got.Problem != "start-failed" {
		t.Errorf("problem %q", got.Problem)
	}
}

func TestTailscaleStatusContent(t *testing.T) {
	raw := V2T.Raw{
		Started: true, BackendState: "Running", AuthURL: tsFakeURL, Tailnet: "tail1234.ts.net", MagicDNSSuffix: "tail1234.ts.net",
		HostName: "approute-mac", IPs: []string{"fd7a:115c:a1e0::1", "100.101.1.2"},
		Peers: []V2T.PeerRaw{
			{HostName: "NAS", DNSName: "nas.tail1234.ts.net.", OS: "linux", IPs: []string{"fd7a:115c:a1e0::5", "100.101.1.5"}, Online: true},
			{HostName: "g-vps", IPs: []string{"100.123.117.95"}, OS: "linux"},
			{HostName: "no-address"},
			{HostName: "Air", DNSName: "air.tail1234.ts.net.", IPs: []string{"100.101.1.9"}, OS: "macOS", Online: true},
		},
	}
	got := mapTailscale(raw, true)
	if got.Tailnet != "tail1234.ts.net" || got.Hostname != "approute-mac" || got.IPs[0] != "100.101.1.2" || got.IPs[1] != "fd7a:115c:a1e0::1" {
		t.Errorf("own device: %+v", got)
	}
	names := []string{}
	for _, p := range got.Peers {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "air,g-vps,nas" { // sorted, a peer without an address is dropped, MagicDNS label first
		t.Errorf("peers %v", names)
	}
	if got.Peers[2].IPs[0] != "100.101.1.5" || !got.Peers[2].Online || got.Peers[2].OS != "linux" {
		t.Errorf("peer %+v", got.Peers[2])
	}
	// The login link only while a login is wanted.
	if got.AuthURL != "" {
		t.Error("the login URL is in a running node's status")
	}
	raw.BackendState = "NeedsLogin"
	if got := mapTailscale(raw, true); got.AuthURL != tsFakeURL || got.State != TailscaleNeedsLogin || len(got.Peers) != 0 || len(got.IPs) != 0 {
		t.Errorf("needs-login status: %+v", got)
	}
	raw.SelfExpired = true
	if got := mapTailscale(raw, true); got.AuthURL != tsFakeURL || got.State != TailscaleExpired {
		t.Errorf("expired status: %+v", got)
	}
	for _, state := range []string{"Starting", "Stopped", "NeedsMachineAuth"} {
		raw.BackendState, raw.SelfExpired = state, false
		if got := mapTailscale(raw, true); got.AuthURL != "" {
			t.Errorf("%s: the login URL is in the status", state)
		}
	}
	// Without peers none are listed.
	raw.BackendState = "Running"
	if got := mapTailscale(raw, false); len(got.Peers) != 0 {
		t.Error("the summary lists peers")
	}
}

// fakeTailscale is a status source and action recorder.
type fakeTailscale struct {
	mu                               sync.Mutex
	raw                              V2T.Raw
	starts, logins, logouts, reconns int
	err                              error
}

func (f *fakeTailscale) Start() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	return nil
}
func (f *fakeTailscale) Snapshot(context.Context, bool) V2T.Raw {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.raw
}
func (f *fakeTailscale) Login(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	return f.err
}
func (f *fakeTailscale) Logout(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logouts++
	return f.err
}
func (f *fakeTailscale) Reconnect(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconns++
	return f.err
}
func (f *fakeTailscale) Close() error { return nil }
func (f *fakeTailscale) counts() (starts, logins, logouts, reconns int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts, f.logins, f.logouts, f.reconns
}

// tsStandIn replaces the Tailscale outbound with a SOCKS5 node (the engine needs no tailnet to route to it) and the
// status source with fake. Everything else is the real path: the rules, the profile, the core.
func tsStandIn(t *testing.T, socksPort int, fake *fakeTailscale) {
	t.Helper()
	oldOpen, oldLookup := tailscaleOpen, tailscaleNodeLookup
	tailscaleOpen = func(V2T.Config) (V2O.Outbound, error) {
		return tsSocksStandIn(socksPort, true)
	}
	if fake != nil {
		tailscaleNodeLookup = func() tailscaleNode { return fake }
	}
	t.Cleanup(func() { tailscaleOpen, tailscaleNodeLookup = oldOpen, oldLookup })
}

// tsSocksStandIn is the outbound the tests route "the tailnet" through: a SOCKS5 server on loopback, with or without UDP.
func tsSocksStandIn(port int, udp bool) (V2O.Outbound, error) {
	d, err := V2N.Parse(map[string]any{"name": TailscaleName, "type": "socks5", "server": "127.0.0.1", "port": port, "udp": udp})
	if err != nil {
		return nil, err
	}
	return d.Open(V2O.Dialer{}, nil)
}

// tsFixedSocks is a SOCKS5 server that connects every request to one local echo server, whatever the destination: a
// stand-in for "the tailnet delivers 100.x". It records the destinations it was asked for.
func tsFixedSocks(t *testing.T, echoPort int) (port int, asked *atomic.Value) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	asked = new(atomic.Value)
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
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				var dst string
				switch buf[3] {
				case 1:
					_, _ = io.ReadFull(c, buf[:4])
					dst = net.IP(append([]byte(nil), buf[:4]...)).String()
				case 4:
					_, _ = io.ReadFull(c, buf[:16])
					dst = net.IP(append([]byte(nil), buf[:16]...)).String()
				case 3:
					_, _ = io.ReadFull(c, buf[:1])
					n := int(buf[0])
					_, _ = io.ReadFull(c, buf[:n])
					dst = string(buf[:n])
				default:
					return
				}
				_, _ = io.ReadFull(c, buf[:2])
				_ = binary.BigEndian.Uint16(buf[:2])
				asked.Store(dst)
				up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(echoPort)))
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, asked
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func tsStart(t *testing.T, rules string, hostname string) (cport int, secret string) {
	t.Helper()
	cport, secret = freePort(t), "test-secret"
	o := Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: rules, Profile: tsProfile(t, hostname), ControllerPort: cport, ControllerSecret: secret}
	if _, err := Start(o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	return cport, secret
}

func tsFlow(t *testing.T, events *collector, host string, port int, id Identity, src uint16, flags Flags) (Event, error) {
	t.Helper()
	conn := dialFlags(t, host, port, id, src, flags)
	_, err := tryEcho(conn, 3*time.Second)
	conn.Close() // the end event comes when the connection is over
	return events.endWithin(t, src, 5*time.Second), err
}

// Strict flows reach the tailnet: Tailscale is not DIRECT, so the exit constraint (K2) lets them through. A strict flow
// to anything else is unchanged.
func TestTailscaleStrictFlowToTailnetAllowed(t *testing.T) {
	echo, _ := echoServer(t)
	socks, asked := tsFixedSocks(t, echo)
	tsStandIn(t, socks, &fakeTailscale{})
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup) + "MATCH,DIRECT"
	tsStart(t, rules, "approute-mac")
	events := collectEvents(t)
	strict := Identity{Process: "p", User: "com.example.strict"}

	for i, dst := range []string{"100.101.1.5", "100.64.0.1", "100.127.255.254", "fd7a:115c:a1e0::5"} {
		src := uint16(47100 + i)
		ev, err := tsFlow(t, events, dst, echo, strict, src, FlagStrict)
		if err != nil || ev.Failure != "" {
			t.Fatalf("strict flow to %s: err %v failure %q", dst, err, ev.Failure)
		}
		if chainLast(ev) != TailscaleName || !strings.HasPrefix(strings.ToLower(ev.Rule), "ipcidr") {
			t.Errorf("%s: rule %s %s chain %v, want an IP-CIDR rule ending at Tailscale", dst, ev.Rule, ev.RulePayload, ev.Chain)
		}
		if got, _ := asked.Load().(string); got != dst {
			t.Errorf("the outbound was asked for %q, want %s", got, dst)
		}
	}

	// A strict flow to a non-tailnet address follows the rules, and MATCH,DIRECT is refused for it as before (an app
	// whose rule ends at DIRECT: the address is not the tailnet's, so the block does not touch it).
	direct := Identity{Process: "p", User: "com.example.nopolicy"}
	ev, _ := tsFlow(t, events, "203.0.113.9", 80, direct, 47110, FlagStrict)
	if ev.Failure != "strict-direct" {
		t.Errorf("strict flow to a public address: failure %q, want strict-direct", ev.Failure)
	}
	// Just outside the range is not the tailnet (100.128.0.0 and 100.63.255.255).
	for i, dst := range []string{"100.128.0.1", "100.63.255.255"} {
		ev, _ := tsFlow(t, events, dst, 80, direct, uint16(47120+i), FlagStrict)
		if ev.Failure != "strict-direct" || chainLast(ev) == TailscaleName {
			t.Errorf("%s: failure %q chain %v: outside 100.64/10 is not the tailnet", dst, ev.Failure, ev.Chain)
		}
	}
	// A non-strict app's flow to a non-tailnet address is DIRECT as the rules say.
	ev, err := tsFlow(t, events, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.loose"}, 47130, 0)
	if err != nil || chainLast(ev) != "DIRECT" {
		t.Errorf("non-tailnet flow: err %v chain %v", err, ev.Chain)
	}
}

// Tailnet traffic never falls back: with the node unable to connect, a strict app, a non-strict 代理 app (whose target
// has a fallback group ending in DIRECT) and an app without a policy all fail on the Tailscale outbound.
func TestTailscaleUnreachableNeverFallsBackToDirect(t *testing.T) {
	echo, accepted := echoServer(t) // the "tailnet address" is the loopback echo: DIRECT would reach it
	_ = echo
	dead := freePort(t) // nothing listens
	tsStandIn(t, dead, &fakeTailscale{})
	rules := policyBlock(
		"IN-USER,com.example.strict,"+SelectGroup,
		"IN-USER,com.example.loose,"+SelectGroup+FallbackSuffix,
	) + "MATCH,DIRECT"
	tsStart(t, rules, "approute-mac")
	events := collectEvents(t)

	for i, c := range []struct {
		user  string
		flags Flags
	}{{"com.example.strict", FlagStrict}, {"com.example.loose", 0}, {"com.example.none", 0}} {
		// 100.64.0.1 is not the echo server's address; the point is where the flow goes, and it must not leave directly.
		ev, err := tsFlow(t, events, "100.64.0.1", echo, Identity{Process: "p", User: c.user}, uint16(47200+i), c.flags)
		if err == nil {
			t.Errorf("%s: data came back through a node that cannot connect", c.user)
		}
		if ev.Failure == "" || ev.Failure == "strict-direct" {
			t.Errorf("%s: failure %q, want a dial failure of the Tailscale outbound", c.user, ev.Failure)
		}
		if chainLast(ev) != TailscaleName {
			t.Errorf("%s: chain %v, want it to end at Tailscale", c.user, ev.Chain)
		}
		for _, hop := range ev.Chain {
			if hop == "DIRECT" || hop == "COMPATIBLE" || hop == AutoGroup || strings.HasSuffix(hop, FallbackSuffix) {
				t.Errorf("%s: chain %v fell back to %s", c.user, ev.Chain, hop)
			}
		}
	}
	if accepted.Load() != 0 {
		t.Errorf("the local server got %d connections: a flow left directly", accepted.Load())
	}
}

// --- the node's life in the core ---

func TestTailscaleNodeStartsWithTheCore(t *testing.T) {
	socks, _ := socksServer(t, 0)
	fake := &fakeTailscale{raw: V2T.Raw{Started: true, BackendState: "Starting"}}
	tsStandIn(t, socks, fake)
	tsStart(t, "MATCH,DIRECT", "approute-mac")
	waitFor(t, func() bool { s, _, _, _ := fake.counts(); return s >= 1 }) // started without any flow
}

func tsProxyObject(t *testing.T) any {
	t.Helper()
	p := cur.Load().exits[TailscaleName]
	if p == nil {
		return nil
	}
	return p
}

// An ordinary Apply keeps the same outbound object (so no relogin); a new hostname replaces it; turning the switch off
// removes it and a later Start with it off has none.
func TestTailscaleApplyKeepsTheNode(t *testing.T) {
	socks, _ := socksServer(t, 0)
	tsStandIn(t, socks, nil)
	tsStart(t, "MATCH,DIRECT", "approute-mac")
	first := tsProxyObject(t)
	if first == nil {
		t.Fatal("no Tailscale outbound after the start")
	}
	// Rules only.
	if _, err := Apply(testLinks, "DOMAIN-SUFFIX,example.com,REJECT\nMATCH,DIRECT", tsProfile(t, "approute-mac")); err != nil {
		t.Fatal(err)
	}
	if tsProxyObject(t) != first {
		t.Error("a rules change replaced the Tailscale outbound")
	}
	// Nodes change (the groups are rebuilt).
	if _, err := Apply(testLinks+"\nss://YWVzLTI1Ni1nY206c2VjcmV0cHc@extra.example.net:8388#Extra", "MATCH,DIRECT", tsProfile(t, "approute-mac")); err != nil {
		t.Fatal(err)
	}
	if tsProxyObject(t) != first {
		t.Error("a node change replaced the Tailscale outbound")
	}
	// The rule block is still first after an Apply.
	if rule, _, target := matchRoute(t, "100.101.1.5", nil); target != TailscaleName || !strings.HasPrefix(strings.ToLower(rule), "ipcidr") {
		t.Errorf("after an apply 100.101.1.5 matches %s -> %s", rule, target)
	}
	// A new hostname is a new node.
	if _, err := Apply(testLinks, "MATCH,DIRECT", tsProfile(t, "approute-other")); err != nil {
		t.Fatal(err)
	}
	if tsProxyObject(t) == first {
		t.Error("a new hostname kept the old outbound")
	}
	// Off: gone, rules too.
	if _, err := Apply(testLinks, "MATCH,DIRECT", profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: false, Hostname: "approute-other"}})); err != nil {
		t.Fatal(err)
	}
	if tsProxyObject(t) != nil {
		t.Error("the Tailscale outbound survived the switch")
	}
	if _, _, target := matchRoute(t, "100.101.1.5", nil); target == TailscaleName {
		t.Error("the tailnet rules survived the switch")
	}
	if got := TailscaleStatus(); !strings.Contains(got, `"enabled":false`) {
		t.Errorf("status with the switch off: %s", got)
	}
}

func TestTailscaleStatusAndActions(t *testing.T) {
	socks := freePort(t) // nothing listens: the flow below fails fast
	fake := &fakeTailscale{raw: V2T.Raw{Started: true, BackendState: "NeedsLogin", AuthURL: tsFakeURL}}
	if err := TailscaleLogin(); !errors.Is(err, ErrTailscaleOff) {
		t.Errorf("login with no core: %v", err)
	}
	tsStandIn(t, socks, fake)
	tsStart(t, "MATCH,DIRECT", "approute-mac")

	// The core status summary never carries the URL or peers; the full status carries the URL.
	var core struct {
		Tailscale *TailscaleStatusInfo `json:"tailscale"`
	}
	status := Status()
	if err := json.Unmarshal([]byte(status), &core); err != nil || core.Tailscale == nil {
		t.Fatalf("core status %s: %v", status, err)
	}
	if core.Tailscale.State != TailscaleNeedsLogin || !core.Tailscale.Enabled {
		t.Errorf("summary %+v", core.Tailscale)
	}
	if strings.Contains(status, "a/1a2b3c") || strings.Contains(status, "authURL") {
		t.Errorf("the core status carries the login URL: %s", status)
	}
	var full TailscaleStatusInfo
	if err := json.Unmarshal([]byte(TailscaleStatus()), &full); err != nil || full.AuthURL != tsFakeURL {
		t.Errorf("full status %s: %v", TailscaleStatus(), err)
	}

	// The URL, the key and a peer's address never reach the log, the events or an error. (The status call is the only
	// output that holds the URL.)
	events := collectEvents(t)
	logged := captureLog(t, func() {
		_ = TailscaleStatus()
		_ = Status()
		if err := TailscaleLogin(); err != nil {
			t.Error(err)
		}
		fake.mu.Lock()
		fake.err = errors.New("boom")
		fake.mu.Unlock()
		if err := TailscaleLogout(); err == nil || strings.Contains(err.Error(), "tskey-") {
			t.Errorf("logout error %v", err)
		}
		_, _ = tsFlow(t, events, "100.64.0.9", 80, Identity{User: "com.example.a"}, 47300, 0)
	})
	if strings.Contains(logged, "1a2b3c4d5e6f7a8b") || strings.Contains(logged, "tskey-") {
		t.Errorf("the log holds the login URL or a key: %s", logged)
	}
	for _, ev := range events.forPort(47300) {
		if raw, _ := json.Marshal(ev); strings.Contains(string(raw), "1a2b3c4d5e6f7a8b") {
			t.Errorf("an event holds the login URL: %s", raw)
		}
	}

	fake.mu.Lock()
	fake.err = nil
	fake.mu.Unlock()
	if err := TailscaleLogout(); err != nil {
		t.Fatal(err)
	}
	if err := TailscaleReconnect(); err != nil {
		t.Fatal(err)
	}
	if _, logins, logouts, reconns := fake.counts(); logins != 1 || logouts != 2 || reconns != 1 {
		t.Errorf("actions: %d logins %d logouts %d reconnects", logins, logouts, reconns)
	}
}

func TestTailscaleStatusWithoutNode(t *testing.T) {
	// A core without the switch, and a stopped core: a fixed "stopped" answer, never an error.
	cport := freePort(t)
	if _, err := Start(Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: cport, ControllerSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	var core map[string]any
	_ = json.Unmarshal([]byte(Status()), &core)
	if _, has := core["tailscale"]; has {
		t.Errorf("a summary without a node: %v", core["tailscale"])
	}
	for _, label := range []string{"switch off", "core stopped"} {
		var info TailscaleStatusInfo
		if err := json.Unmarshal([]byte(TailscaleStatus()), &info); err != nil || info.Enabled || info.State != TailscaleStopped {
			t.Errorf("%s: %+v %v", label, info, err)
		}
		if err := TailscaleReconnect(); !errors.Is(err, ErrTailscaleOff) {
			t.Errorf("%s: reconnect %v", label, err)
		}
		Stop()
	}
}

// UDP to the tailnet follows the same rule: a Tailscale outbound that cannot carry it fails the datagram (strict or not) and
// the datagram never goes DIRECT.
func TestTailscaleUDPNeverFallsBackToDirect(t *testing.T) {
	tcpOnly, _ := socksServer(t, 0) // no UDP ASSOCIATE: stands for a tailnet that cannot carry the datagram
	oldOpen := tailscaleOpen
	tailscaleOpen = func(V2T.Config) (V2O.Outbound, error) { return tsSocksStandIn(tcpOnly, false) }
	t.Cleanup(func() { tailscaleOpen = oldOpen })
	tsStart(t, "MATCH,DIRECT", "approute-mac")
	events := collectEvents(t)
	dst := netip.MustParseAddrPort("100.101.1.5:9999")
	for i, flags := range []Flags{0, FlagStrict} {
		src := uint16(47500 + i)
		app := openUDPFlow(t, udpApp1, src, flags)
		app.sendTo(dst, []byte("x"))
		app.expectSilence(300 * time.Millisecond)
		app.send([]byte{udpControl})
		evs := events.end(t, src)
		last := evs[len(evs)-1]
		if last.Failure != FailureUDPUnsupported || chainLast(last) != TailscaleName {
			t.Errorf("flags %d: final event failure %q chain %v", flags, last.Failure, last.Chain)
		}
		for _, ev := range evs {
			for _, hop := range ev.Chain {
				if hop == "DIRECT" {
					t.Errorf("flags %d: an event went through DIRECT: %+v", flags, ev)
				}
			}
		}
	}
}

// The sniffer never overrides a tailnet destination: an HTTP Host or a TLS SNI naming a domain must not move the flow from the
// Tailscale rule to a later rule (here REJECT for the domain, DIRECT for the rest).
func TestTailscaleDestinationIsNotSniffed(t *testing.T) {
	echo, accepted := echoServer(t)
	socks, asked := tsFixedSocks(t, echo)
	tsStandIn(t, socks, &fakeTailscale{})
	tsStart(t, "DOMAIN-SUFFIX,example.com,REJECT\nMATCH,DIRECT", "approute-mac")
	events := collectEvents(t)
	id := Identity{Process: "curl", User: "com.example.curl"}

	// HTTP (port 80 is sniffed).
	conn := dialFlags(t, "100.101.1.5", 80, id, 47600, 0)
	req := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(req))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != req {
		t.Fatalf("the HTTP request did not come back through the tailnet: %q %v", buf, err)
	}
	conn.Close()
	ev := events.endWithin(t, 47600, 5*time.Second)
	if chainLast(ev) != TailscaleName || ev.Failure != "" || !strings.HasPrefix(strings.ToLower(ev.Rule), "ipcidr") {
		t.Errorf("HTTP: rule %s chain %v failure %q", ev.Rule, ev.Chain, ev.Failure)
	}
	if got, _ := asked.Load().(string); got != "100.101.1.5" {
		t.Errorf("HTTP: the outbound was asked for %q, want the tailnet address", got)
	}

	// TLS (port 443 is sniffed): the echo server never answers, so only where the ClientHello went matters.
	conn = dialFlags(t, "100.101.1.5", 443, id, 47601, 0)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = tls.Client(conn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true}).Handshake()
	conn.Close()
	ev = events.endWithin(t, 47601, 5*time.Second)
	if chainLast(ev) != TailscaleName || ev.Failure == "rejected" || !strings.HasPrefix(strings.ToLower(ev.Rule), "ipcidr") {
		t.Errorf("TLS: rule %s chain %v failure %q", ev.Rule, ev.Chain, ev.Failure)
	}
	if got, _ := asked.Load().(string); got != "100.101.1.5" {
		t.Errorf("TLS: the outbound was asked for %q, want the tailnet address", got)
	}
	if accepted.Load() < 2 {
		t.Errorf("only %d connections reached the stand-in's far side", accepted.Load())
	}
}

// A 直连 app never enters the tailnet through the core, not even with a fake IP left over from the DNS proxy: the
// extension sends such a flow to the core with the direct flag, which skips every rule (the Tailscale block is a rule),
// so the flow leaves DIRECT, with its host restored, and the Tailscale outbound is never asked. (A 直连 app's flow
// without a fake IP does not reach the core at all: FlowDecision, Tests/TailscaleExtensionTests.swift.)
func TestTailscaleDirectFlagNeverEntersTheTailnet(t *testing.T) {
	echo, accepted := echoServer(t)
	socks, asked := tsFixedSocks(t, echo)
	tsStandIn(t, socks, &fakeTailscale{})
	enableEnhanced(t)
	tsStart(t, "MATCH,REJECT", "approute-mac")
	if err := liveNames().pool.Flush(); err != nil {
		t.Fatal(err)
	}
	events := collectEvents(t)
	app := Identity{Process: "p", User: "com.example.direct"}

	// The control: a flow without the flag to a tailnet address goes to the outbound.
	if ev, err := tsFlow(t, events, "100.64.0.5", echo, app, 47600, 0); err != nil || chainLast(ev) != TailscaleName {
		t.Fatalf("control: err %v chain %v", err, ev.Chain)
	}
	if got, _ := asked.Load().(string); got != "100.64.0.5" {
		t.Fatalf("control: the outbound was asked for %q", got)
	}
	asked.Store("")

	// The direct flag, to a fake IP whose name restores to a local address.
	fake := fakeIPOf(t, "127.0.0.1")
	ev, err := tsFlow(t, events, fake.String(), echo, app, 47601, FlagDirect)
	if err != nil || ev.Failure != "" || len(ev.Chain) != 1 || ev.Chain[0] != "DIRECT" {
		t.Fatalf("direct flag: err %v failure %q chain %v", err, ev.Failure, ev.Chain)
	}
	if got, _ := asked.Load().(string); got != "" {
		t.Errorf("a 直连 flow reached the Tailscale outbound (asked for %q)", got)
	}
	if accepted.Load() != 2 {
		t.Errorf("the echo server accepted %d connections, want 2 (one through the stand-in, one direct)", accepted.Load())
	}
}

// The embedded node's build closure has nothing of the metacubex fork of Tailscale (no tailscale, tailscale-wireguard-go
// or gvisor module): the license gate's reason for V2-R7. Uses the shipped build's tags and the go command.
func TestCoreClosureHasNoMetacubexTailscale(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	tags, err := exec.Command("../../scripts/tailscale-tags.sh").Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", "-tags", strings.TrimSpace(string(tags)), "-f", "{{with .Module}}{{.Path}}{{end}}", ".")
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1", "GOOS=darwin", "GOARCH=arm64")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	mods := strings.Fields(string(out))
	have := map[string]bool{}
	for _, m := range mods {
		have[m] = true
		if strings.HasPrefix(m, "github.com/metacubex/tailscale") || m == "github.com/metacubex/gvisor" {
			t.Errorf("the build still links %s", m)
		}
	}
	if !have["tailscale.com"] {
		t.Error("canary: tailscale.com is not in the closure, so the check above proves nothing")
	}
}
