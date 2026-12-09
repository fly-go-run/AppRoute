package engine

import (
	"context"
	"fmt"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls/anytlstest"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

func anytlsMapping(extra map[string]any) map[string]any {
	m := map[string]any{"name": "SecretNodeName", "type": "anytls", "server": "secret-server.example.com", "port": 443, "password": "secret-password", "udp": true}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

// anytlsImpl reports whether the native node has a usable outbound.
func anytlsImpl(t *testing.T, mapping map[string]any) string {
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

func TestAnyTLSNodesWithSupportedOptionsAreServedByV2(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"plain":       nil,
		"sni+skip":    {"sni": "example.com", "skip-cert-verify": true},
		"pin":         {"fingerprint": strings.Repeat("ab", 32)},
		"alpn":        {"alpn": []string{"h2", "http/1.1"}},
		"fingerprint": {"client-fingerprint": "chrome"},
		"none":        {"client-fingerprint": "none"},
		"pool":        {"idle-session-check-interval": 30, "idle-session-timeout": 60, "min-idle-session": 2},
		"no reuse":    {"disable-reuse": true},
		"metadata":    {"client-metadata": "x/1"},
		"no udp":      {"udp": nil},
		"ip version":  {"ip-version": "ipv4-prefer"},
		"dialer":      {"dialer-proxy": "Entry"},
		"username":    {"username": "ignored"}, // the share-link converter adds one
	} {
		if got := anytlsImpl(t, anytlsMapping(extra)); got != "v2" {
			t.Errorf("%s: served by %s", name, got)
		}
	}
}

func TestAnyTLSNodesWithOtherOptionsAreUnavailable(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"ech":              {"ech-opts": map[string]any{"enable": true}},
		"shadow-tls":       {"shadow-tls-opts": map[string]any{"enable": true, "version": 3, "password": "p"}},
		"restls":           {"restls-opts": map[string]any{"host": "h", "password": "p", "version-hint": "tls13"}},
		"jls":              {"jls-opts": map[string]any{"enable": true, "username": "u", "password": "p"}},
		"name-cert-verify": {"name-cert-verify": "x.example.com"},
		"client cert":      {"certificate": "x", "private-key": "y"},
		"odd fingerprint":  {"client-fingerprint": "chrome120"},
	} {
		if got := anytlsImpl(t, anytlsMapping(extra)); got != "unsupported" {
			t.Errorf("%s: served by %s, want an unsupported native node", name, got)
		}
	}
	// Invalid values are rejected by the native parser.
	for name, extra := range map[string]map[string]any{"bad pin": {"fingerprint": "chrome"}, "port": {"port": 0}} {
		p, err := nativeNodeOf(anytlsMapping(extra))
		if err == nil {
			p.Close()
			t.Errorf("%s: invalid node accepted", name)
		}
	}
}

func TestAnyTLSUnsupportedReasonsHaveOptionNamesOnly(t *testing.T) {
	var n *nodeExit
	var err error
	logged := captureLog(t, func() {
		n, err = nativeNodeOf(anytlsMapping(map[string]any{"ech-opts": map[string]any{"enable": true}, "client-fingerprint": "chrome-secret", "name-cert-verify": "secret-name.example.com"}))
	})
	if nativeLogContainsSecret(logged) {
		t.Fatalf("native construction unexpectedly logged: %s", logged)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	reasons := strings.Join(n.Info().Unsupported, ", ")
	if reasons != "ech-opts, name-cert-verify, client-fingerprint" {
		t.Fatalf("unsupported reasons: %s", reasons)
	}
	for _, secret := range []string{"SecretNodeName", "secret-server", "secret-password", "chrome-secret", "secret-name"} {
		if strings.Contains(reasons, secret) {
			t.Errorf("reason shows %q", secret)
		}
	}
	if _, err := n.DialTCP(context.Background(), &V2X.Dial{}); err == nil {
		t.Fatal("unsupported node dialled")
	}
}

func TestAnyTLSNodeKeepsIdentity(t *testing.T) {
	n, err := nativeNodeOf(anytlsMapping(map[string]any{"dialer-proxy": "Entry"}))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	info := n.Info()
	if n.Name() != "SecretNodeName" || info.Type != "anytls" || !n.SupportsUDP() || n.def.Server != "secret-server.example.com" || n.def.Port != 443 || n.def.DialerProxy != "Entry" {
		t.Fatalf("identity not preserved: name=%s type=%s udp=%v", n.Name(), info.Type, n.SupportsUDP())
	}
	n.ResetSession()
	q, err := nativeNodeOf(anytlsMapping(map[string]any{"udp": nil}))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if q.SupportsUDP() {
		t.Fatal("node without UDP supports UDP")
	}
}

func anytlsServer(t *testing.T, password, paddingScheme string) int {
	return anytlstest.Start(t, anytlstest.Options{Password: password, Scheme: paddingScheme}).Addr.Port
}

func anytlsNodeFor(port int, extra map[string]any) map[string]any {
	return anytlsMapping(map[string]any{"name": "AT", "server": "127.0.0.1", "port": port, "password": "pw", "sni": "localhost", "skip-cert-verify": true})
}

// TCP and UDP through the adapter against the in-test AnyTLS server, then a reset: the node connects again.
func TestAnyTLSNodeThroughAdapterAgainstTestServer(t *testing.T) {
	port := anytlsServer(t, "pw", "")
	echo, _ := echoServer(t)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	p, err := nativeAnyTLSFixture(anytlsNodeFor(port, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := anytlsImpl(t, anytlsNodeFor(port, nil)); got != "v2" {
		t.Fatalf("served by %s", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i := 0; i < 3; i++ { // the second and third ride the session the first made
		c, err := p.DialContext(ctx, tcpMetadata(echo))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		msg := fmt.Sprintf("through anytls %d", i)
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
			t.Fatalf("echo = %q, %v", got, err)
		}
		if chains := c.Chains(); len(chains) == 0 || chains[0] != "AT" {
			t.Errorf("chains %v", chains)
		}
		_ = c.Close()
	}
	// UDP: the test server serves the packets of the association one destination at a time.
	md := flowTo("udp", netip.MustParseAddr("127.0.0.1"), uint16(udpEcho.port))
	pc, err := p.ListenPacketContext(ctx, md)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpEcho.port}
	for i := 0; i < 3; i++ {
		if _, err := pc.WriteTo([]byte("udp through anytls"), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 100)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "udp through anytls" || from.(*net.UDPAddr).Port != udpEcho.port {
			t.Fatalf("udp echo: %q from %v, %v", buf[:n], from, err)
		}
	}
	// A session reset: the next dial connects anew and works.
	p.ResetSession()
	c, err := p.DialContext(ctx, tcpMetadata(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte("again"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "again" {
		t.Fatalf("after reset: %q, %v", got, err)
	}
}

// A padding scheme the server holds is adopted by the node (the server asks for the update when the digests differ).
func TestAnyTLSNodeAgainstTestServerWithOwnPaddingScheme(t *testing.T) {
	port := anytlsServer(t, "pw", "stop=4\n0=20-20\n1=150-250\n2=300-400\n3=100-200")
	echo, _ := echoServer(t)
	p, err := nativeAnyTLSFixture(anytlsNodeFor(port, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		c, err := p.DialContext(ctx, tcpMetadata(echo))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = c.Write([]byte("padded"))
		got := make([]byte, 6)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "padded" {
			t.Fatalf("echo = %q, %v", got, err)
		}
	}
}

// End to end through the engine: a TCP flow and a UDP flow of an app routed to the AnyTLS node, with the events that
// explain them.
func TestEngineAnyTLSNodeTCPAndUDP(t *testing.T) {
	port := anytlsServer(t, "pw", "")
	link := fmt.Sprintf("anytls://pw@127.0.0.1:%d/?insecure=1&sni=localhost#AT", port)
	startCoreWithLinks(t, link, "IN-USER,com.example.udp,AT\nMATCH,DIRECT")
	events := collectEvents(t)
	echo, _ := echoServer(t)
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.udp"}, 49201, 0)
	if _, err := tryEcho(conn, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	ev := events.endWithin(t, 49201, 5*time.Second)
	if chainLast(ev) != "AT" || ev.Failure != "" {
		t.Errorf("tcp event %+v", ev)
	}

	udpEcho := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52121, 0)
	var r udpReply
	for i := 0; i < 5; i++ {
		app.sendTo(lo(udpEcho.port), []byte("through anytls"))
		if r = app.read(2 * time.Second); r.err == nil {
			break
		}
	}
	if r.err != nil || string(r.payload) != "through anytls" || r.src != lo(udpEcho.port) {
		t.Fatalf("udp echo: %+v", r)
	}
	app.send([]byte{udpControl})
	evs := events.end(t, 52121)
	if last := evs[len(evs)-1]; chainLast(last) != "AT" || last.Failure != "" {
		t.Errorf("final udp event %+v", last)
	}
}

// A node whose server is down fails the flow: it is closed, never sent direct (the strict-mode guarantee rides on the
// adapter reporting the failure).
func TestEngineAnyTLSNodeDownClosesTheFlow(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	link := fmt.Sprintf("anytls://pw@127.0.0.1:%d/?insecure=1&sni=localhost#AT", port)
	startCoreWithLinks(t, link, "IN-USER,com.example.strict,AT\nMATCH,DIRECT")
	echo, accepted := echoServer(t)
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.strict"}, 49202, FlagStrict)
	if _, err := tryEcho(conn, 5*time.Second); err == nil {
		t.Fatal("a flow of a strict app got through a dead node")
	}
	if accepted.Load() != 0 {
		t.Errorf("the target accepted %d connections: the flow left direct", accepted.Load())
	}
}

// An AnyTLS node as the entry of a chain (served by V2's outbound): the landing SOCKS server is reached through it,
// and the decision event names it as the entry.
func TestAnyTLSAsChainEntry(t *testing.T) {
	port := anytlsServer(t, "pw", "")
	echo, _ := echoServer(t)
	landing, relayed := socksServer(t, echo)
	link := fmt.Sprintf("anytls://pw@127.0.0.1:%d/?insecure=1&sni=localhost#AtEntry", port)
	startProfile(t, Options{ShareLinks: socksLink(landing, "Landing") + "\n" + link, Rules: chainRules("Landing"),
		Profile: profileJSON(t, Profile{Chains: []ProfileChain{{Node: "Landing", Via: "AtEntry"}}})})
	events := collectEvents(t)
	settle()
	r0 := relayed.Load()
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: chainApp}, 49203, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if d := relayed.Load() - r0; d != 1 {
		t.Errorf("the landing server relayed %d connections, want 1 (through the AnyTLS entry)", d)
	}
	ev := events.endWithin(t, 49203, 5*time.Second)
	if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"AtEntry"}) {
		t.Errorf("chain %v entry %v, want Landing through [AtEntry]", ev.Chain, ev.Entry)
	}
}
