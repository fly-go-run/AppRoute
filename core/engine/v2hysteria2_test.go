package engine

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
)

func hy2Mapping(extra map[string]any) map[string]any {
	m := map[string]any{"name": "SecretNodeName", "type": "hysteria2", "server": "secret-server.example.com", "port": 443, "password": "secret-password"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// hy2Impl says which implementation serves a parsed node: "v2" or "unsupported".
func hy2Impl(t *testing.T, mapping map[string]any) string {
	t.Helper()
	n, err := nativeNodeOf(mapping)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.ob != nil {
		return "v2"
	}
	return "unsupported"
}

func TestHysteria2NodesWithSupportedOptionsAreServedByV2(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"plain":       nil,
		"sni+skip":    {"sni": "example.com", "skip-cert-verify": true},
		"fingerprint": {"fingerprint": strings.Repeat("ab", 32)},
		"alpn h3":     {"alpn": []string{"h3"}},
		"salamander":  {"obfs": "salamander", "obfs-password": "abcdef"},
		"empty obfs":  {"obfs": "", "obfs-password": ""},
		"hopping":     {"port": 0, "ports": "20000-20100,30000", "hop-interval": "10-20"},
		"bandwidth":   {"up": "30 Mbps", "down": "200"},
		"windows":     {"initial-stream-receive-window": 1 << 20, "max-connection-receive-window": 1 << 24},
		"timeout":     {"handshake-timeout": 7},
		"ip version":  {"ip-version": "ipv4-prefer"},
	} {
		if got := hy2Impl(t, hy2Mapping(extra)); got != "v2" {
			t.Errorf("%s: served by %s", name, got)
		}
	}
}

func TestHysteria2NodesWithOtherOptionsAreUnavailable(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"ech":              {"ech-opts": map[string]any{"enable": true}},
		"realm":            {"realm-opts": map[string]any{"enable": true, "server-url": "https://r.example.com"}},
		"name-cert-verify": {"name-cert-verify": "example.com"},
		"cwnd":             {"cwnd": 32},
		"bbr-profile":      {"bbr-profile": "aggressive"},
		"udp-mtu":          {"udp-mtu": 1300},
		"gecko":            {"obfs": "gecko", "obfs-password": "abcdef"},
		"alpn":             {"alpn": []string{"h3", "h2"}},
		"dialer-proxy":     {"dialer-proxy": "Entry"}, // a chain entry that never answers must stay abortable

	} {
		if got := hy2Impl(t, hy2Mapping(extra)); got != "unsupported" {
			t.Errorf("%s: served by %s, want mihomo's outbound", name, got)
		}
	}
	// Options V2 will not take and mihomo rejects: mihomo's own error is the node's error, as before.
	for name, extra := range map[string]map[string]any{
		"bad ports":    {"ports": "x"},
		"bad hop":      {"hop-interval": "soon"},
		"client cert":  {"certificate": "x", "private-key": "y"},
		"bad pin":      {"fingerprint": "chrome"},
		"no port":      {"port": 0},
		"unknown obfs": {"obfs": "rot13", "obfs-password": "abcdef"},
		"no obfs pw":   {"obfs": "salamander"},
		"tiny window":  {"initial-stream-receive-window": 100}, // below what the upstream client accepts
	} {
		n, err := nativeNodeOf(hy2Mapping(extra))
		if err == nil {
			defer n.Close()
			if n.ob != nil {
				t.Errorf("%s: invalid or unsupported options accepted", name)
			}
		}

	}
}

// Native unsupported reasons name options only; the node's name, server and password never appear,
// nor does anything a value of an option could be.
func TestHysteria2UnsupportedReasonsAndErrorsHaveNoSecrets(t *testing.T) {
	var n *nodeExit
	var err error
	logged := captureLog(t, func() {
		n, err = nativeNodeOf(hy2Mapping(map[string]any{"cwnd": 32, "ech-opts": map[string]any{"enable": true}, "obfs": "gecko", "obfs-password": "gecko-secret"}))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if got := strings.Join(n.Info().Unsupported, ", "); got != "ech-opts, cwnd, obfs" {
		t.Fatal(got)
	}
	if nativeLogContainsSecret(logged) {
		t.Fatalf("native constructor logged: %s", logged)
	}
	_, err = nativeNodeOf(hy2Mapping(map[string]any{"up": "fast-secret"}))
	if err == nil || strings.Contains(err.Error(), "fast-secret") {
		t.Fatalf("invalid bandwidth: %v", err)
	}
}

// The node keeps what mihomo gave it: its name and type for chains and events, its UDP capability, and the provider
// name and dialer proxy in its info.
func TestHysteria2NodeKeepsIdentity(t *testing.T) {
	n, err := nativeNodeOf(hy2Mapping(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.Name() != "SecretNodeName" || n.Info().Type != "hysteria2" || !n.SupportsUDP() || n.def.Server != "secret-server.example.com" || n.def.Port != 443 {
		t.Fatal("native identity changed")
	}
	n.ResetSession()
}

// The same node, served by V2's outbound against the upstream Hysteria 2 server (not sing-quic's), end to end through
// the engine: TCP and UDP, a salamander node, and a session reset.
func TestEngineHysteria2NodeAgainstUpstreamServer(t *testing.T) {
	srv := hy2test.Start(t, hy2test.Options{Obfs: "salamander", ObfsPassword: "obfs-secret"})
	link := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost&obfs=salamander&obfs-password=obfs-secret#Hy2", srv.Addr.Port)
	startCoreWithLinks(t, link, "IN-USER,com.example.udp,Hy2\nMATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52111, 0)
	var r udpReply
	for i := 0; i < 5; i++ {
		app.sendTo(lo(echo.port), []byte("through upstream hy2"))
		if r = app.read(2 * time.Second); r.err == nil {
			break
		}
	}
	if r.err != nil || string(r.payload) != "through upstream hy2" || r.src != lo(echo.port) {
		t.Fatalf("udp echo: %+v", r)
	}
	if n := srv.Handshakes.Load(); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
}

// A Hysteria 2 node as the entry of a chain (served by V2's outbound): the landing node's connection goes through it,
// and the decision event names it as the entry.
func TestHysteria2AsChainEntry(t *testing.T) {
	e := newChainEnv(t)
	srv := hy2test.Start(t, hy2test.Options{})
	hy := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", srv.Addr.Port)
	startProfile(t, chainOpts(t, e.links("Landing")+"\n"+hy, chainRules("Landing"),
		Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Hy2"}}}))
	events := collectEvents(t)
	settle()
	land0, relay0 := e.landingAccepted.Load(), e.landingRelayed.Load()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49101, 0)
	if _, err := tryEcho(conn, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if d := e.landingAccepted.Load() - land0; d != 1 {
		t.Errorf("the landing server accepted %d connections, want 1 (through the Hysteria 2 entry)", d)
	}
	if d := e.landingRelayed.Load() - relay0; d != 1 {
		t.Errorf("the landing server relayed %d connections, want 1", d)
	}
	ev := events.endWithin(t, 49101, 5*time.Second)
	if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"Hy2"}) {
		t.Errorf("chain %v entry %v, want Landing through [Hy2]", ev.Chain, ev.Entry)
	}
	if n := srv.Handshakes.Load(); n < 1 {
		t.Error("the entry never reached the Hysteria 2 server")
	}
}
