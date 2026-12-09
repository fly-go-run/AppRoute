package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

func vlessMapping(extra map[string]any) map[string]any {
	m := map[string]any{
		"name": "SecretNodeName", "type": "vless", "server": "secret-server.example.com", "port": 443,
		"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "tls": true, "servername": "secret-sni.example.com",
		"client-fingerprint": "chrome", "flow": "xtls-rprx-vision", "udp": true,
		"reality-opts": map[string]any{"public-key": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM", "short-id": "abcd1234"},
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

// vlessImpl distinguishes a native outbound from a retained unsupported definition.
func vlessImpl(t *testing.T, mapping map[string]any) string {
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

func TestVlessNodesWithSupportedOptionsAreServedByV2(t *testing.T) {
	tlsNode := map[string]any{"reality-opts": nil, "client-fingerprint": nil}
	for name, extra := range map[string]map[string]any{
		"reality+vision": nil,
		"reality":        {"flow": nil},
		"reality no pq":  {"reality-opts": map[string]any{"public-key": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM", "short-id": "ab", "support-x25519mlkem768": false}},
		"reality pq":     {"reality-opts": map[string]any{"public-key": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM", "support-x25519mlkem768": true}},
		"tls+vision":     tlsNode,
		"tls skip":       {"reality-opts": nil, "flow": nil, "skip-cert-verify": true},
		"tls pin":        {"reality-opts": nil, "fingerprint": strings.Repeat("ab", 32)},
		"tls alpn":       {"reality-opts": nil, "alpn": []string{"h2", "http/1.1"}},
		"tls std hello":  {"reality-opts": nil, "client-fingerprint": ""},
		"plain tcp":      {"reality-opts": nil, "tls": false, "flow": nil, "client-fingerprint": nil},
		"network tcp":    {"network": "tcp"},
		"firefox":        {"client-fingerprint": "firefox"},
		"ip version":     {"ip-version": "ipv4-prefer"},
		"dialer proxy":   {"dialer-proxy": "Entry"},
		"no udp":         {"udp": false},
		"encryption":     {"encryption": "none"},
		// V2-R8b: WebSocket and XHTTP.
		"ws tls":             {"network": "ws", "reality-opts": nil, "flow": nil, "ws-opts": map[string]any{"path": "/x", "headers": map[string]any{"Host": "front.example.com"}}},
		"ws plain":           {"network": "ws", "tls": false, "reality-opts": nil, "flow": nil, "client-fingerprint": nil},
		"ws early data":      {"network": "ws", "reality-opts": nil, "flow": nil, "ws-opts": map[string]any{"path": "/x", "max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol"}},
		"ws early data path": {"network": "ws", "reality-opts": nil, "flow": nil, "ws-opts": map[string]any{"path": "/x?ed=2048"}},
		"xhttp reality":      {"network": "xhttp", "flow": nil, "xhttp-opts": map[string]any{"path": "/x", "mode": "stream-one", "x-padding-bytes": "100-200"}},
		"xhttp tls":          {"network": "xhttp", "reality-opts": nil, "flow": nil, "xhttp-opts": map[string]any{"path": "/x", "mode": "packet-up", "host": "front.example.com", "headers": map[string]any{"X-A": "1"}}},
		"xhttp tls h1":       {"network": "xhttp", "reality-opts": nil, "flow": nil, "alpn": []string{"http/1.1"}, "xhttp-opts": map[string]any{"path": "/x"}},
		"xhttp plain":        {"network": "xhttp", "tls": false, "reality-opts": nil, "flow": nil, "client-fingerprint": nil, "xhttp-opts": map[string]any{"path": "/x"}},
	} {
		if got := vlessImpl(t, vlessMapping(extra)); got != "v2" {
			t.Errorf("%s: served by %s", name, got)
		}
	}
}

func TestVlessNodesWithOtherOptionsAreUnavailable(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"ws with vision":          {"network": "ws", "reality-opts": nil, "ws-opts": map[string]any{"path": "/x"}},
		"ws reality":              {"network": "ws", "flow": nil, "ws-opts": map[string]any{"path": "/x"}},
		"ws http upgrade":         {"network": "ws", "reality-opts": nil, "flow": nil, "ws-opts": map[string]any{"path": "/x", "v2ray-http-upgrade": true}},
		"ws early data no header": {"network": "ws", "reality-opts": nil, "flow": nil, "ws-opts": map[string]any{"path": "/x", "max-early-data": 2048}},
		"grpc":                    {"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "g"}},
		"h2":                      {"network": "h2"},
		"xhttp with vision":       {"network": "xhttp"},
		"xhttp reuse":             {"network": "xhttp", "flow": nil, "xhttp-opts": map[string]any{"path": "/x", "reuse-settings": map[string]any{"max-connections": "2"}}},
		"xhttp download":          {"network": "xhttp", "flow": nil, "xhttp-opts": map[string]any{"path": "/x", "download-settings": map[string]any{"server": "other.example.com", "port": 443}}},
		"xhttp h3":                {"network": "xhttp", "reality-opts": nil, "flow": nil, "alpn": []string{"h3"}, "xhttp-opts": map[string]any{"path": "/x"}},
		"http":                    {"network": "http"},
		"ech":                     {"ech-opts": map[string]any{"enable": true}},
		"shadow-tls":              {"reality-opts": nil, "shadow-tls-opts": map[string]any{"enable": true, "version": 3, "password": "p"}},
		"restls":                  {"reality-opts": nil, "restls-opts": map[string]any{"host": "h", "password": "p", "version-hint": "tls13"}},
		"jls":                     {"reality-opts": nil, "jls-opts": map[string]any{"enable": true, "username": "u", "password": "p"}},
		"flow udp443":             {"flow": "xtls-rprx-vision-udp443"},
		"flow without tls":        {"tls": false, "reality-opts": nil, "client-fingerprint": nil},
		"name-cert-verify":        {"reality-opts": nil, "name-cert-verify": "x.example.com"},
		"client cert":             {"reality-opts": nil, "certificate": "x", "private-key": "y"},
		"mihomo fingerprint":      {"client-fingerprint": "chrome120"},
		"reality no hello":        {"client-fingerprint": nil},
	} {
		if got := vlessImpl(t, vlessMapping(extra)); got != "unsupported" {
			t.Errorf("%s: served by %s, want unavailable node", name, got)
		}
	}
	n, err := nativeNodeOf(vlessMapping(map[string]any{"encryption": "mlkem768x25519plus.native.0rtt.key"}))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if !reflect.DeepEqual(n.Info().Unsupported, []string{"encryption"}) {
		t.Fatal(n.Info().Unsupported)
	}
	// Malformed native definitions remain parse errors.
	for name, extra := range map[string]map[string]any{
		"bad uuid-less": {"uuid": ""},
		"bad key":       {"reality-opts": map[string]any{"public-key": "x"}},
		"bad short id":  {"reality-opts": map[string]any{"public-key": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM", "short-id": "zz"}},
		"port":          {"port": 0},
		"bad pin":       {"reality-opts": nil, "fingerprint": "chrome"},
	} {
		n, err := nativeNodeOf(vlessMapping(extra))
		if err == nil {
			n.Close()
			t.Errorf("%s: invalid native node accepted", name)
		}
	}
}

func TestVlessUnsupportedReasonsDoNotExposeCredentials(t *testing.T) {
	logged := captureLog(t, func() {
		n, err := nativeNodeOf(vlessMapping(map[string]any{"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "secret-path"}, "ech-opts": map[string]any{"enable": true}, "client-fingerprint": "chrome-secret"}))
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		if !reflect.DeepEqual(n.Info().Unsupported, []string{"network", "ech-opts", "client-fingerprint"}) {
			t.Fatal(n.Info().Unsupported)
		}
	})
	if nativeLogContainsSecret(logged) {
		t.Fatalf("native construction unexpectedly logs node data: %s", logged)
	}
}
func TestVlessNodeKeepsIdentity(t *testing.T) {
	n, err := nativeNodeOf(vlessMapping(map[string]any{"dialer-proxy": "Entry"}))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.Name() != "SecretNodeName" || n.Info().Type != "vless" || !n.SupportsUDP() || n.def.Server != "secret-server.example.com" || n.def.Port != 443 || n.def.DialerProxy != "Entry" {
		t.Fatal("identity lost")
	}
	n.ResetSession()
}

// realNodes are the Xray server's inbounds as mihomo nodes (mappings), each with what to ask for.
func realNodes(e *vlesstest.Env) map[string]map[string]any {
	host := func(addr string) (string, int) {
		h, p, _ := net.SplitHostPort(addr)
		var n int
		fmt.Sscan(p, &n)
		return h, n
	}
	node := func(addr string, extra map[string]any) map[string]any {
		h, p := host(addr)
		m := map[string]any{"name": "xray", "type": "vless", "server": h, "port": p, "uuid": vlesstest.UUID, "udp": true}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	reality := map[string]any{"tls": true, "servername": vlesstest.ServerName, "client-fingerprint": "chrome",
		"reality-opts": map[string]any{"public-key": e.PublicKey, "short-id": vlesstest.ShortID}}
	tlsOpts := map[string]any{"tls": true, "servername": vlesstest.ServerName, "client-fingerprint": "chrome", "fingerprint": e.Pin}
	with := func(base map[string]any, k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	return map[string]map[string]any{
		"reality+vision": node(e.RealityVision, with(reality, "flow", "xtls-rprx-vision")),
		"reality":        node(e.RealityPlain, reality),
		"tls+vision":     node(e.TLSVision, with(tlsOpts, "flow", "xtls-rprx-vision")),
		"tls":            node(e.TLSPlain, tlsOpts),
		"tcp":            node(e.TCPPlain, nil),
	}
}

func tcpMetadata(port int) *flowMetadata {
	return flowTo("tcp", netip.MustParseAddr("127.0.0.1"), uint16(port))
}

// TCP through the adapter, against a real Xray server, for every kind of inbound; and what the engine looks for on the
// connection.
func TestVlessNodeTCPThroughAdapterAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	for name, m := range realNodes(e) {
		t.Run(name, func(t *testing.T) {
			if got := vlessImpl(t, m); got != "v2" {
				t.Fatalf("served by %s", got)
			}
			p, err := nativeNodeFixture(m)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := p.DialContext(ctx, tcpMetadata(e.Echo))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			// The tunnel and the groups ask the connection through the adapter's wrappers.
			if !needsHandshake(c) {
				t.Error("NeedHandshake is false before the first write")
			}
			if _, ok := any(c.Conn).(interface{ CloseWrite() error }); !ok {
				t.Error("the connection has no CloseWrite the relay can find")
			}
			if _, err := c.Write([]byte("through the adapter")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len("through the adapter"))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "through the adapter" {
				t.Fatalf("echo = %q, %v", got, err)
			}
			if needsHandshake(c) {
				t.Error("NeedHandshake still true after the first write")
			}
			if chains := c.Chains(); len(chains) == 0 || chains[0] != "xray" {
				t.Errorf("chains %v", chains)
			}
		})
	}
}

// A refused native connection fails promptly with the underlying connection error.
func TestVlessNodeDialErrorRemainsPromptAndClassified(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	h, ps, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscan(ps, &port)
	p, err := nativeNodeFixture(vlessMapping(map[string]any{"server": h, "port": port, "reality-opts": nil, "tls": false, "flow": nil, "client-fingerprint": nil}))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	start := time.Now()
	_, err = p.DialContext(context.Background(), tcpMetadata(80))
	if err == nil || !strings.Contains(err.Error(), "connection refused") || time.Since(start) > time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

// A node V2 serves carries UDP too (XUDP), against a real Xray server, for every kind of inbound: several destinations on
// one association, each reply from its own destination, and the adapter's flags.
func TestVlessNodeUDPThroughAdapterAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	for name, m := range realNodes(e) {
		t.Run(name, func(t *testing.T) {
			if got := vlessImpl(t, m); got != "v2" {
				t.Fatalf("served by %s", got)
			}
			p, err := nativeNodeFixture(m)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if !p.SupportUDP() {
				t.Fatal("the node does not carry UDP")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			md := flowTo("udp", netip.MustParseAddr("127.0.0.1"), uint16(e.UDPEcho))
			pc, err := p.ListenPacketContext(ctx, md)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
			for i, port := range []int{e.UDPEcho, e.UDPEcho2, e.UDPEcho, e.UDPEcho2} {
				dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
				msg := fmt.Sprintf("udp %d", i)
				if _, err := pc.WriteTo([]byte(msg), dst); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 64)
				n, from, err := pc.ReadFrom(b)
				if err != nil || string(b[:n]) != msg || from.(*net.UDPAddr).Port != port {
					t.Fatalf("echo %d = %q from %v, %v; want %q from port %d", i, b[:n], from, err, msg, port)
				}
			}
		})
	}
}

// Unsupported UDP framing retains the node as unavailable; a node without UDP remains usable for TCP
// and says so.
func TestVlessUDPOptions(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"packet-addr":     {"packet-addr": true},
		"packet encoding": {"packet-encoding": "packet"},
		"packetaddr":      {"packet-encoding": "packetaddr"},
	} {
		if got := vlessImpl(t, vlessMapping(extra)); got != "unsupported" {
			t.Errorf("%s: served by %s, want unavailable node", name, got)
		}
	}
	for name, extra := range map[string]map[string]any{"xudp": {"packet-encoding": "xudp"}, "xudp flag": {"xudp": true}} {
		if got := vlessImpl(t, vlessMapping(extra)); got != "v2" {
			t.Errorf("%s: served by %s", name, got)
		}
	}
	p, err := nativeNodeFixture(vlessMapping(map[string]any{"udp": false}))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.SupportUDP() {
		t.Error("a node with udp: false carries UDP")
	}
}

// ResetSession ends a dial in progress through the adapter (patch 5), and Close refuses new dials.
func TestVlessNodeResetAndCloseThroughAdapter(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never answers the Reality handshake
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	h, ps, _ := net.SplitHostPort(l.Addr().String())
	var port int
	fmt.Sscan(ps, &port)
	p, err := nativeNodeFixture(vlessMapping(map[string]any{"server": h, "port": port}))
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { _, err := p.DialContext(context.Background(), tcpMetadata(80)); errc <- err }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	p.ResetSession()
	select {
	case err := <-errc:
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("reset: %v after %v", err, time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ResetSession did not end the dial")
	}
	_ = p.Close()
	if _, err := p.DialContext(context.Background(), tcpMetadata(80)); err == nil {
		t.Fatal("a closed node dialed")
	}
}

func vlessLink(e *vlesstest.Env, kind, name string) string {
	switch kind {
	case "tcp":
		return fmt.Sprintf("vless://%s@%s?encryption=none&security=none&type=tcp#%s", vlesstest.UUID, e.TCPPlain, name)
	}
	return fmt.Sprintf("vless://%s@%s?encryption=none&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&flow=xtls-rprx-vision&type=tcp#%s",
		vlesstest.UUID, e.RealityVision, vlesstest.ServerName, e.PublicKey, vlesstest.ShortID, name)
}

// A VLESS node as the landing of a chain whose entry is a Hysteria 2 node (both served by V2's outbounds).
func TestVlessLandingThroughHysteria2Entry(t *testing.T) {
	e := vlesstest.Start(t)
	srv := hy2test.Start(t, hy2test.Options{})
	hy := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", srv.Addr.Port)
	for _, kind := range []string{"reality", "tcp"} {
		t.Run(kind, func(t *testing.T) {
			startProfile(t, Options{ShareLinks: vlessLink(e, kind, "Landing") + "\n" + hy, Rules: chainRules("Landing"),
				Profile: profileJSON(t, Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Hy2"}}})})
			events := collectEvents(t)
			settle()
			before := srv.Handshakes.Load()
			conn := dialFlags(t, "127.0.0.1", e.Echo, Identity{Process: "p", User: chainApp}, 49201, 0)
			if _, err := tryEcho(conn, 8*time.Second); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			ev := events.endWithin(t, 49201, 5*time.Second)
			if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"Hy2"}) {
				t.Errorf("chain %v entry %v, want Landing through [Hy2]", ev.Chain, ev.Entry)
			}
			if srv.Handshakes.Load() < before || srv.Handshakes.Load() < 1 {
				t.Error("the entry never reached the Hysteria 2 server")
			}
		})
	}
}

// A VLESS node (Reality + Vision) as the entry of a chain: the landing SOCKS server is reached through it.
func TestVlessAsChainEntry(t *testing.T) {
	e := vlesstest.Start(t)
	echo, _ := echoServer(t)
	landing, relayed := socksServer(t, echo)
	startProfile(t, Options{ShareLinks: socksLink(landing, "Landing") + "\n" + vlessLink(e, "reality", "VlessEntry"), Rules: chainRules("Landing"),
		Profile: profileJSON(t, Profile{Chains: []ProfileChain{{Node: "Landing", Via: "VlessEntry"}}})})
	events := collectEvents(t)
	settle()
	r0 := relayed.Load()
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: chainApp}, 49202, 0)
	if _, err := tryEcho(conn, 8*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if d := relayed.Load() - r0; d != 1 {
		t.Errorf("the landing server relayed %d connections, want 1 (through the VLESS entry)", d)
	}
	ev := events.endWithin(t, 49202, 5*time.Second)
	if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"VlessEntry"}) {
		t.Errorf("chain %v entry %v, want Landing through [VlessEntry]", ev.Chain, ev.Entry)
	}
}

// firstWriteFails wraps V2's outbound so that, while fail is set, the stream it dials breaks at its first write: the
// connect succeeded and the node is unreachable behind it (a TFO connect, which only happens at the first write, or a
// connection reset right after the handshake). NeedHandshake is passed on, as the real flow does.
type firstWriteFails struct {
	V2O.Outbound
	fail *atomic.Bool
}

func (o *firstWriteFails) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c, err := o.Outbound.DialTCP(ctx, host, port)
	if err != nil || !o.fail.Load() {
		return c, err
	}
	return &brokenStream{Conn: c}, nil
}

type brokenStream struct {
	net.Conn
	written bool
}

func (b *brokenStream) NeedHandshake() bool {
	h, ok := b.Conn.(interface{ NeedHandshake() bool })
	return ok && h.NeedHandshake() && !b.written
}

func (b *brokenStream) Write(p []byte) (int, error) {
	b.written = true
	_ = b.Conn.Close()
	return 0, syscall.ECONNREFUSED
}

// A VLESS node of a racing group whose stream breaks at the first write must lose the race: the
// connection reports NeedHandshake until the request is out, so the group writes the first bytes to it and moves on to
// the next member when that fails. (Without it the dial counts as the win and the flow fails in the relay.)
func TestRaceFailsOverWhenTheFirstWriteFails(t *testing.T) {
	for _, kind := range []string{"fallback group", "auto select"} {
		t.Run(kind, func(t *testing.T) {
			localProbes(t)
			autoCheckInterval, fallbackCheckInterval = 3600, 3600
			echo, _ := echoServer(t)
			flakyBackend, flakyPayloads := vlessServer(t)
			goodBackend, goodPayloads := vlessServer(t)
			fail := new(atomic.Bool)
			prev := nativeOpen
			nativeOpen = func(d V2N.Def, dial V2O.Dialer) (V2O.Outbound, error) {
				ob, err := prev(d, dial)
				if err == nil && d.Name == "Flaky" {
					ob = &firstWriteFails{Outbound: ob, fail: fail}
				}
				return ob, err
			}
			t.Cleanup(func() { nativeOpen = prev })
			link := func(port int, name string) string {
				return "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(port) + "?security=none&type=tcp&encryption=none#" + name
			}
			// Good is slower by more than the url-test tolerance, so Flaky is the preferred member while it works.
			port, secret := startCoreWithLinks(t, link(gate(t, flakyBackend, nil, 0), "Flaky")+"\n"+link(gate(t, goodBackend, nil, 150*time.Millisecond), "Good"),
				policyBlock("IN-USER,com.example.fb,Flaky"+FallbackSuffix)+policyBlock("IN-USER,com.example.auto,"+AutoGroup)+"MATCH,DIRECT")
			_, _ = port, secret

			for _, name := range []string{"Flaky", "Good"} {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				if _, err := measuredNode(t, name).Probe(ctx, autoTestURL, "204", currentCheckGeneration()); err != nil {
					t.Fatalf("measuring %s: %v", name, err)
				}
				if _, err := measuredNode(t, name).Probe(ctx, fallbackProbeURL, "200", currentCheckGeneration()); err != nil {
					t.Fatalf("measuring %s: %v", name, err)
				}
				cancel()
			}
			auto := cur.Load().exits[AutoGroup].(*nativeAuto)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _ = auto.Probe(ctx, fallbackProbeURL, "200", currentCheckGeneration())
			cancel()
			auto.ForceSet("")
			if now := auto.Now(); now != "Flaky" {
				t.Fatalf("setup: 自动选择 picked %q, want Flaky", now)
			}
			user := "com.example.fb"
			if kind == "auto select" {
				user = "com.example.auto"
			}
			before := len(goodPayloads())
			fail.Store(true)
			conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: user}, 48050, 0)
			elapsed, err := tryEcho(conn, 6*time.Second)
			_ = conn.Close()
			if err != nil {
				t.Fatalf("flow with a current node that breaks at the first write: %v (after %v)", err, elapsed)
			}
			if len(goodPayloads()) <= before {
				t.Errorf("the healthy node carried nothing (flaky saw %q)", flakyPayloads())
			}
		})
	}
}
