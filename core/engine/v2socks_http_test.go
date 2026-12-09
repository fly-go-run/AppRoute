package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
)

// V2-R8c: SOCKS5 and HTTP proxy nodes served by V2's own outbounds (docs/specs/V2-R8c-tuic-socks-http.md). The node
// definitions are parsed natively; the servers are the in-test SOCKS5 and HTTP proxy fixtures of
// proxy_fixture_test.go, written from the RFCs.

func proxyNodeMapping(typ string, extra map[string]any) map[string]any {
	m := map[string]any{"name": "SecretNodeName", "type": typ, "server": "secret-server.example.com", "port": 1080,
		"username": "secret-user", "password": "secret-password"}
	if typ == "socks5" {
		m["udp"] = true
	}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

// proxyNodeImpl distinguishes a native outbound from a retained unsupported definition.
func proxyNodeImpl(t *testing.T, mapping map[string]any) string {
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
func socksFixture(fields map[string]any) (*fixtureNodeClient, error) {

	return nativeNodeFixture(fields)
}

func TestSocksAndHTTPNodesWithSupportedOptionsAreServedByV2(t *testing.T) {
	for _, typ := range []string{"socks5", "http"} {
		for name, extra := range map[string]map[string]any{
			"plain":      nil,
			"no auth":    {"username": nil, "password": nil},
			"tls":        {"tls": true},
			"tls+skip":   {"tls": true, "skip-cert-verify": true},
			"pin":        {"tls": true, "fingerprint": strings.Repeat("ab", 32)},
			"ip version": {"ip-version": "ipv4-prefer"},
			"dialer":     {"dialer-proxy": "Entry"},
			"interface":  {"interface-name": "en0"},
		} {
			if got := proxyNodeImpl(t, proxyNodeMapping(typ, extra)); got != "v2" {
				t.Errorf("%s %s: served by %s", typ, name, got)
			}
		}
	}
	if got := proxyNodeImpl(t, proxyNodeMapping("http", map[string]any{"headers": map[string]any{"X-Carrier": "free"}, "sni": "x.example"})); got != "v2" {
		t.Errorf("http with headers and sni: served by %s", got)
	}
	if got := proxyNodeImpl(t, proxyNodeMapping("socks5", map[string]any{"udp": nil})); got != "v2" {
		t.Errorf("socks5 without udp: served by %s", got)
	}
}

func TestSocksAndHTTPNodesWithOtherOptionsAreUnavailable(t *testing.T) {
	for _, typ := range []string{"socks5", "http"} {
		for _, extra := range []map[string]any{{"tls": true, "name-cert-verify": "x.example.com"}} {
			if got := proxyNodeImpl(t, proxyNodeMapping(typ, extra)); got != "unsupported" {
				t.Errorf("%s: %s", typ, got)
			}
		}
		for name, extra := range map[string]map[string]any{"port 0": {"port": 0}, "bad pin": {"tls": true, "fingerprint": "chrome"}} {
			n, err := nativeNodeOf(proxyNodeMapping(typ, extra))
			if err == nil {
				n.Close()
				t.Errorf("%s %s: invalid node accepted", typ, name)
			}
		}
	}
}

func TestSocksUnsupportedReasonsDoNotExposeCredentials(t *testing.T) {
	logged := captureLog(t, func() {
		for _, typ := range []string{"socks5", "http"} {
			n, err := nativeNodeOf(proxyNodeMapping(typ, map[string]any{"tls": true, "name-cert-verify": "secret-name.example.com"}))
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			if !reflect.DeepEqual(n.Info().Unsupported, []string{"name-cert-verify"}) {
				t.Fatal(n.Info().Unsupported)
			}
		}
	})
	if nativeLogContainsSecret(logged) {
		t.Fatalf("native construction unexpectedly logs node data: %s", logged)
	}
}
func TestSocksAndHTTPNodesKeepIdentity(t *testing.T) {
	for _, typ := range []string{"socks5", "http"} {
		n, err := nativeNodeOf(proxyNodeMapping(typ, map[string]any{"dialer-proxy": "Entry"}))
		if err != nil {
			t.Fatal(err)
		}
		if n.Name() != "SecretNodeName" || n.Info().Type != typ || n.def.Server != "secret-server.example.com" || n.def.Port != 1080 || n.def.DialerProxy != "Entry" {
			t.Fatal("identity lost")
		}
		if n.SupportsUDP() != (typ == "socks5") {
			t.Fatal("UDP capability lost")
		}
		n.ResetSession()
		n.Close()
	}
	q, err := nativeNodeOf(proxyNodeMapping("socks5", map[string]any{"udp": nil}))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if q.SupportsUDP() {
		t.Fatal("UDP unexpectedly enabled")
	}
}

func echoThrough(t *testing.T, p *fixtureNodeClient, md *flowMetadata, msg string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, md)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if chains := c.Chains(); len(chains) == 0 || chains[0] != "PN" {
		t.Errorf("chains %v", chains)
	}
}

// TCP through V2's nodes against the in-test proxy servers, with credentials, with and without TLS, and with a wrong password.
func TestSocksAndHTTPNodesThroughAdapterAgainstTestServers(t *testing.T) {
	echo, _ := echoServer(t)
	for _, typ := range []string{"socks5", "http"} {
		for _, withTLS := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s tls=%v", typ, withTLS), func(t *testing.T) {
				port := localProxyServer(t, typ, withTLS)
				m := proxyNodeMapping(typ, map[string]any{"name": "PN", "server": "127.0.0.1", "port": port, "username": "alice", "password": "secret", "tls": withTLS, "skip-cert-verify": true})
				if got := proxyNodeImpl(t, m); got != "v2" {
					t.Fatalf("served by %s", got)
				}
				p, err := socksFixture(m)
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				for i := 0; i < 2; i++ {
					echoThrough(t, p, tcpMetadata(echo), fmt.Sprintf("through %s %d", typ, i))
				}
				// By name: the proxy resolves it.
				echoThrough(t, p, flowToHost("tcp", "localhost", uint16(echo)), "by name")

				bad := proxyNodeMapping(typ, map[string]any{"name": "PN", "server": "127.0.0.1", "port": port, "username": "alice", "password": "not-the-password", "tls": withTLS, "skip-cert-verify": true})
				q, err := socksFixture(bad)
				if err != nil {
					t.Fatal(err)
				}
				defer q.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if c, err := q.DialContext(ctx, tcpMetadata(echo)); err == nil {
					_ = c.Close()
					t.Fatal("a wrong password was accepted")
				} else if strings.Contains(err.Error(), "not-the-password") {
					t.Errorf("the error shows the password: %v", err)
				}
			})
		}
	}
}

// SOCKS5 UDP ASSOCIATE through the node.
func TestSocksNodeUDPThroughAdapterAgainstTestServer(t *testing.T) {
	port := localProxyServer(t, "socks5", false)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	m := proxyNodeMapping("socks5", map[string]any{"name": "PN", "server": "127.0.0.1", "port": port, "username": "alice", "password": "secret"})
	p, err := socksFixture(m)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	md := flowTo("udp", netip.MustParseAddr("127.0.0.1"), uint16(udpEcho.port))
	pc, err := p.ListenPacketContext(ctx, md)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpEcho.port}
	for i := 0; i < 3; i++ {
		if _, err := pc.WriteTo([]byte("udp through socks"), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 100)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "udp through socks" || from.(*net.UDPAddr).Port != udpEcho.port {
			t.Fatalf("udp echo: %q from %v, %v", buf[:n], from, err)
		}
	}
}

// An HTTP node carries no UDP: asking for it is an error, never a direct socket.
func TestHTTPNodeRefusesUDP(t *testing.T) {
	p, err := socksFixture(proxyNodeMapping("http", map[string]any{"server": "127.0.0.1"}))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	md := flowTo("udp", netip.MustParseAddr("127.0.0.1"), 9)
	if pc, err := p.ListenPacketContext(context.Background(), md); err == nil {
		_ = pc.Close()
		t.Fatal("an HTTP node opened a UDP association")
	}
}

func httpLink(port int, name string) string {
	return fmt.Sprintf("http://alice:secret@127.0.0.1:%d#%s", port, name)
}

// An HTTP node as the landing node of a chain whose entry is a Hysteria 2 node: the proxy server is reached through
// the entry, and the decision event names it.
func TestHTTPAsChainLandingBehindHysteria2Entry(t *testing.T) {
	echo, _ := echoServer(t)
	var relayed atomic.Int32
	landing := localProxyServerWith(t, "http", false, countingTunnel{n: &relayed})
	srv := hy2test.Start(t, hy2test.Options{})
	hy := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", srv.Addr.Port)
	startProfile(t, chainOpts(t, httpLink(landing, "HttpLanding")+"\n"+hy, chainRules("HttpLanding"),
		Profile{Chains: []ProfileChain{{Node: "HttpLanding", Via: "Hy2"}}}))
	events := collectEvents(t)
	settle()
	r0 := relayed.Load()
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: chainApp}, 49111, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if d := relayed.Load() - r0; d != 1 {
		t.Errorf("the HTTP proxy relayed %d connections, want 1", d)
	}
	ev := events.endWithin(t, 49111, 5*time.Second)
	if chainLast(ev) != "HttpLanding" || !reflect.DeepEqual(ev.Entry, []string{"Hy2"}) {
		t.Errorf("chain %v entry %v, want HttpLanding through [Hy2]", ev.Chain, ev.Entry)
	}
}

// An HTTP node as the entry of a chain, and a SOCKS5 node as the entry of another: the landing node is reached
// through each, and the decision event names the entry.
func TestHTTPAndSocksAsChainEntries(t *testing.T) {
	e := newChainEnv(t)
	var viaHTTP, viaSocks atomic.Int32
	httpEntry := localProxyServerWith(t, "http", false, countingTunnel{n: &viaHTTP})
	socksEntry := localProxyServerWith(t, "socks5", false, countingTunnel{n: &viaSocks})
	links := e.links("Landing") + "\n" + httpLink(httpEntry, "HttpEntry") + "\n" + fmt.Sprintf("socks5://alice:secret@127.0.0.1:%d#SocksEntry", socksEntry)
	for _, entry := range []string{"HttpEntry", "SocksEntry"} {
		t.Run(entry, func(t *testing.T) {
			startProfile(t, chainOpts(t, links, chainRules("Landing"), Profile{Chains: []ProfileChain{{Node: "Landing", Via: entry}}}))
			events := collectEvents(t)
			settle()
			land0 := e.landingRelayed.Load()
			conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49121, 0)
			if _, err := tryEcho(conn, 8*time.Second); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if d := e.landingRelayed.Load() - land0; d != 1 {
				t.Errorf("the landing server relayed %d connections, want 1", d)
			}
			ev := events.endWithin(t, 49121, 5*time.Second)
			if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{entry}) {
				t.Errorf("chain %v entry %v, want Landing through [%s]", ev.Chain, ev.Entry, entry)
			}
		})
	}
	if viaHTTP.Load() < 1 || viaSocks.Load() < 1 {
		t.Errorf("entries relayed %d (HTTP) and %d (SOCKS5) connections", viaHTTP.Load(), viaSocks.Load())
	}
}
