package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// V2-R8a: Shadowsocks, Trojan and VMess nodes served by V2's outbounds (v2xray.go), against a real Xray server.

func ssMapping(extra map[string]any) map[string]any {
	return withKeys(map[string]any{"name": "SecretNodeName", "type": "ss", "server": "secret-server.example.com", "port": 8388,
		"cipher": "aes-256-gcm", "password": "secret-password", "udp": true}, extra)
}

func trojanMapping(extra map[string]any) map[string]any {
	return withKeys(map[string]any{"name": "SecretNodeName", "type": "trojan", "server": "secret-server.example.com", "port": 443,
		"password": "secret-password", "sni": "secret-sni.example.com", "udp": true}, extra)
}

func vmessMapping(extra map[string]any) map[string]any {
	return withKeys(map[string]any{"name": "SecretNodeName", "type": "vmess", "server": "secret-server.example.com", "port": 443,
		"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "cipher": "auto", "tls": true, "servername": "secret-sni.example.com",
		"udp": true, "xudp": true}, extra)
}

// withKeys copies m and sets (or, for nil, removes) the keys of extra.
func withKeys(m, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for k, v := range extra {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// xrayImpl distinguishes a native outbound from a retained unsupported definition.
func xrayImpl(t *testing.T, mapping map[string]any) string {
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

func TestXrayNodesWithSupportedOptionsAreServedByV2(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"ss aes-128-gcm":         ssMapping(map[string]any{"cipher": "aes-128-gcm"}),
		"ss aes-256-gcm":         ssMapping(nil),
		"ss chacha":              ssMapping(map[string]any{"cipher": "chacha20-ietf-poly1305"}),
		"ss xchacha":             ssMapping(map[string]any{"cipher": "xchacha20-ietf-poly1305"}),
		"ss upper case":          ssMapping(map[string]any{"cipher": "AES-256-GCM"}),
		"ss 2022 aes-128":        ssMapping(map[string]any{"cipher": "2022-blake3-aes-128-gcm", "password": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))}),
		"ss 2022 aes-256":        ssMapping(map[string]any{"cipher": "2022-blake3-aes-256-gcm", "password": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))}),
		"ss 2022 chacha":         ssMapping(map[string]any{"cipher": "2022-blake3-chacha20-poly1305", "password": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))}),
		"ss no udp":              ssMapping(map[string]any{"udp": false}),
		"ss dialer proxy":        ssMapping(map[string]any{"dialer-proxy": "Entry"}),
		"ss ip version":          ssMapping(map[string]any{"ip-version": "ipv4-prefer"}),
		"trojan":                 trojanMapping(nil),
		"trojan fingerprint":     trojanMapping(map[string]any{"client-fingerprint": "chrome"}),
		"trojan pin":             trojanMapping(map[string]any{"fingerprint": strings.Repeat("ab", 32)}),
		"trojan skip verify":     trojanMapping(map[string]any{"skip-cert-verify": true}),
		"trojan alpn":            trojanMapping(map[string]any{"alpn": []string{"http/1.1"}}),
		"trojan network tcp":     trojanMapping(map[string]any{"network": "tcp"}),
		"trojan no udp":          trojanMapping(map[string]any{"udp": false}),
		"trojan dialer proxy":    trojanMapping(map[string]any{"dialer-proxy": "Entry"}),
		"trojan ws":              trojanMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x", "headers": map[string]any{"Host": "front.example.com"}}}),
		"trojan ws early data":   trojanMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x?ed=2048"}}),
		"trojan ws header ed":    trojanMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x", "max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol"}}),
		"vmess tls":              vmessMapping(nil),
		"vmess plain":            vmessMapping(map[string]any{"tls": false}),
		"vmess aes":              vmessMapping(map[string]any{"cipher": "aes-128-gcm"}),
		"vmess chacha":           vmessMapping(map[string]any{"cipher": "chacha20-poly1305"}),
		"vmess padding":          vmessMapping(map[string]any{"global-padding": true, "authenticated-length": true}),
		"vmess fingerprint":      vmessMapping(map[string]any{"client-fingerprint": "firefox", "fingerprint": strings.Repeat("ab", 32)}),
		"vmess packet-encoding":  vmessMapping(map[string]any{"xudp": nil, "packet-encoding": "xudp"}),
		"vmess no udp":           vmessMapping(map[string]any{"udp": false, "xudp": nil}),
		"vmess no udp with xudp": vmessMapping(map[string]any{"udp": false}),
		"vmess udp without xudp": vmessMapping(map[string]any{"xudp": nil}), // a TCP-only node, UDP off
		"vmess dialer proxy":     vmessMapping(map[string]any{"dialer-proxy": "Entry"}),
		"vmess ws tls":           vmessMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x"}}),
		"vmess ws plain":         vmessMapping(map[string]any{"network": "ws", "tls": false, "ws-opts": map[string]any{"path": "/x"}}),
		"vmess ws early data":    vmessMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x?ed=2048"}}),
	} {
		if got := xrayImpl(t, m); got != "v2" {
			t.Errorf("%s: served by %s", name, got)
		}
	}
}

func TestXrayNodesWithOtherOptionsAreUnavailable(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"ss obfs plugin":         ssMapping(map[string]any{"plugin": "obfs", "plugin-opts": map[string]any{"mode": "tls"}}),
		"ss v2ray plugin":        ssMapping(map[string]any{"plugin": "v2ray-plugin", "plugin-opts": map[string]any{"mode": "websocket"}}),
		"ss shadow-tls":          ssMapping(map[string]any{"plugin": "shadow-tls", "plugin-opts": map[string]any{"host": "h", "password": "p", "version": 3}}),
		"ss udp over tcp":        ssMapping(map[string]any{"udp-over-tcp": true}),
		"ss rc4-md5":             ssMapping(map[string]any{"cipher": "rc4-md5"}),
		"ss aes-256-cfb":         ssMapping(map[string]any{"cipher": "aes-256-cfb"}),
		"ss smux":                ssMapping(map[string]any{"smux": map[string]any{"enabled": true}}),
		"trojan ws http upgrade": trojanMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x", "v2ray-http-upgrade": true}}),
		"trojan ws ed no header": trojanMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x", "max-early-data": 2048}}),
		"trojan grpc":            trojanMapping(map[string]any{"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "g"}}),
		"trojan reality":         trojanMapping(map[string]any{"client-fingerprint": "chrome", "reality-opts": map[string]any{"public-key": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM", "short-id": "abcd1234"}}),
		"trojan ss-opts":         trojanMapping(map[string]any{"ss-opts": map[string]any{"enabled": true, "method": "aes-128-gcm", "password": "p"}}),
		"trojan ech":             trojanMapping(map[string]any{"ech-opts": map[string]any{"enable": true}}),
		"trojan shadow-tls":      trojanMapping(map[string]any{"shadow-tls-opts": map[string]any{"password": "p", "version": 3}}),
		"trojan name-cert":       trojanMapping(map[string]any{"name-cert-verify": "x.example.com"}),
		"trojan client cert":     trojanMapping(map[string]any{"certificate": "x", "private-key": "y"}),
		"trojan odd hello":       trojanMapping(map[string]any{"client-fingerprint": "chrome120"}),
		"trojan smux":            trojanMapping(map[string]any{"smux": map[string]any{"enabled": true}}),
		"vmess alterId":          vmessMapping(map[string]any{"alterId": 4}),
		"vmess none":             vmessMapping(map[string]any{"cipher": "none"}),
		"vmess zero":             vmessMapping(map[string]any{"cipher": "zero"}),
		"vmess ws http upgrade":  vmessMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/x", "v2ray-http-upgrade": true}}),
		"vmess ws odd hello":     vmessMapping(map[string]any{"network": "ws", "client-fingerprint": "chrome120", "ws-opts": map[string]any{"path": "/x"}}),
		"vmess grpc":             vmessMapping(map[string]any{"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "g"}}),
		"vmess h2":               vmessMapping(map[string]any{"network": "h2", "h2-opts": map[string]any{"path": "/"}}),
		"vmess http":             vmessMapping(map[string]any{"network": "http", "http-opts": map[string]any{"path": []string{"/"}}}),
		"vmess reality":          vmessMapping(map[string]any{"client-fingerprint": "chrome", "reality-opts": map[string]any{"public-key": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM"}}),
		"vmess packet-addr":      vmessMapping(map[string]any{"xudp": nil, "packet-addr": true}),
		"vmess packetaddr enc":   vmessMapping(map[string]any{"xudp": nil, "packet-encoding": "packetaddr"}),
		"vmess ech":              vmessMapping(map[string]any{"ech-opts": map[string]any{"enable": true}}),
		"vmess smux":             vmessMapping(map[string]any{"smux": map[string]any{"enabled": true}}),
		"vmess client cert":      vmessMapping(map[string]any{"certificate": "x", "private-key": "y"}),
	} {
		if got := xrayImpl(t, m); got != "unsupported" {
			t.Errorf("%s: served by %s, want unavailable node", name, got)
		}
	}
	// Invalid native definitions remain parse errors.
	for name, m := range map[string]map[string]any{
		"ss bad key":     ssMapping(map[string]any{"cipher": "2022-blake3-aes-256-gcm", "password": "short"}),
		"ss port":        ssMapping(map[string]any{"port": 0}),
		"trojan bad pin": trojanMapping(map[string]any{"fingerprint": "chrome"}),
		"vmess bad uuid": vmessMapping(map[string]any{"uuid": strings.Repeat("x", 40)}),
		"vmess bad pin":  vmessMapping(map[string]any{"fingerprint": "chrome"}),
		"trojan no pass": trojanMapping(map[string]any{"password": ""}),
	} {
		n, err := nativeNodeOf(m)
		if err == nil {
			n.Close()
			t.Errorf("%s: invalid node accepted", name)
		}
	}
}

// A VMess node that has UDP on without XUDP (common in Clash files) is served as a TCP-only node.
func TestVMessUDPWithoutXUDPIsTCPOnly(t *testing.T) {
	n, err := nativeNodeOf(vmessMapping(map[string]any{"xudp": nil}))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.ob == nil || len(n.Info().Unsupported) != 0 || n.Info().UDP {
		t.Fatalf("ob %v info %+v", n.ob, n.Info())
	}
}

func TestXrayUnsupportedReasonsDoNotExposeCredentials(t *testing.T) {
	cases := []struct {
		m    map[string]any
		want []string
	}{
		{ssMapping(map[string]any{"plugin": "obfs", "plugin-opts": map[string]any{"mode": "tls", "host": "secret-obfs-host"}, "cipher": "rc4-md5"}), []string{"plugin", "plugin-opts", "cipher"}},
		{trojanMapping(map[string]any{"network": "ws", "ws-opts": map[string]any{"path": "/secret-path", "v2ray-http-upgrade": true}, "client-fingerprint": "chrome-secret"}), []string{"v2ray-http-upgrade", "client-fingerprint"}},
		{vmessMapping(map[string]any{"alterId": 2, "network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "secret-svc"}}), []string{"alterId", "network"}},
	}
	logged := captureLog(t, func() {
		for _, tc := range cases {
			n, err := nativeNodeOf(tc.m)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			if !reflect.DeepEqual(n.Info().Unsupported, tc.want) {
				t.Errorf("reasons %v want %v", n.Info().Unsupported, tc.want)
			}
		}
	})
	if nativeLogContainsSecret(logged) {
		t.Fatalf("native constructor unexpectedly logs credentials: %s", logged)
	}
}
func TestXrayNodeKeepsIdentity(t *testing.T) {
	for _, m := range []map[string]any{ssMapping(map[string]any{"dialer-proxy": "Entry"}), trojanMapping(map[string]any{"dialer-proxy": "Entry"}), vmessMapping(map[string]any{"dialer-proxy": "Entry"})} {
		n, err := nativeNodeOf(m)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := m["type"].(string)
		if want == "ss" {
			want = "shadowsocks"
		}
		if n.Name() != "SecretNodeName" || n.Info().Type != want || !n.SupportsUDP() || n.def.Server != "secret-server.example.com" || n.def.Port != m["port"].(int) || n.def.DialerProxy != "Entry" {
			t.Fatal("identity lost")
		}
		n.ResetSession()
		n.Close()
	}
	n, err := nativeNodeOf(vmessMapping(map[string]any{"udp": false, "xudp": nil}))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.SupportsUDP() {
		t.Fatal("UDP unexpectedly enabled")
	}
	// A native VMess with xudp opens the same multi-destination association tested below.
	p, err := nativeNodeOf(vmessMapping(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.SupportsUDP() {
		t.Fatal("XUDP capability lost")
	}
}

// xrayNodes are the Xray server's inbounds as mihomo nodes (mappings).
func xrayNodes(e *vlesstest.Env) map[string]map[string]any {
	node := func(typ, addr string, extra map[string]any) map[string]any {
		h, p := func() (string, int) { h, ps, _ := net.SplitHostPort(addr); var n int; fmt.Sscan(ps, &n); return h, n }()
		return withKeys(map[string]any{"name": "xray", "type": typ, "server": h, "port": p, "udp": true}, extra)
	}
	nodes := map[string]map[string]any{
		"trojan":      node("trojan", e.TrojanTLS, map[string]any{"password": vlesstest.TrojanPassword, "sni": vlesstest.ServerName, "fingerprint": e.Pin}),
		"vmess":       node("vmess", e.VMessTCP, map[string]any{"uuid": vlesstest.UUID, "alterId": 0, "cipher": "auto", "xudp": true}),
		"vmess + tls": node("vmess", e.VMessTLS, map[string]any{"uuid": vlesstest.UUID, "alterId": 0, "cipher": "auto", "xudp": true, "tls": true, "servername": vlesstest.ServerName, "fingerprint": e.Pin}),
	}
	for _, m := range vlesstest.SSMethods() {
		nodes["ss "+m] = node("ss", e.SS[m], map[string]any{"cipher": m, "password": vlesstest.SSPassword(m)})
	}
	return nodes
}

// TCP through the adapter, against a real Xray server, for every kind of inbound; and what the engine looks for on the
// connection.
func TestXrayNodeTCPThroughAdapterAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	for name, m := range xrayNodes(e) {
		t.Run(name, func(t *testing.T) {
			if got := xrayImpl(t, m); got != "v2" {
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
			// A node test (what groups run) goes through the same dial.
			localProbes(t)
			ranges204 := "204"
			tctx, tcancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer tcancel()
			if _, err := p.URLTest(tctx, autoTestURL, ranges204); err != nil {
				t.Errorf("node test: %v", err)
			}
		})
	}
}

// UDP through the adapter: several destinations on one association, each reply from its own destination.
func TestXrayNodeUDPThroughAdapterAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	for name, m := range xrayNodes(e) {
		t.Run(name, func(t *testing.T) {
			p, err := nativeNodeFixture(m)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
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

// A refused native connection fails promptly with the underlying connection error.
func TestXrayNodeDialErrorRemainsPrompt(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	h, ps, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscan(ps, &port)
	for name, m := range map[string]map[string]any{
		"ss":     ssMapping(map[string]any{"server": h, "port": port}),
		"trojan": trojanMapping(map[string]any{"server": h, "port": port}),
		"vmess":  vmessMapping(map[string]any{"server": h, "port": port, "tls": false}),
	} {
		p, err := nativeNodeFixture(m)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = p.DialContext(context.Background(), tcpMetadata(80))
		if err == nil || !strings.Contains(err.Error(), "connection refused") || time.Since(start) > time.Second {
			t.Fatalf("%s: err %v after %v", name, err, time.Since(start))
		}
		p.Close()
	}
}

// ResetSession ends a dial in progress through the adapter (patch 5), and Close refuses new dials.
func TestXrayNodeResetAndCloseThroughAdapter(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never answers the TLS handshake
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
	for name, m := range map[string]map[string]any{
		"trojan": trojanMapping(map[string]any{"server": h, "port": port}),
		"vmess":  vmessMapping(map[string]any{"server": h, "port": port}),
	} {
		p, err := nativeNodeFixture(m)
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
				t.Fatalf("%s reset: %v after %v", name, err, time.Since(start))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: ResetSession did not end the dial", name)
		}
		_ = p.Close()
		if _, err := p.DialContext(context.Background(), tcpMetadata(80)); err == nil {
			t.Fatalf("%s: a closed node dialed", name)
		}
	}
}

// xrayLink is an Xray inbound as a subscription share link.
func xrayLink(e *vlesstest.Env, kind, name string) string {
	switch kind {
	case "ss":
		return fmt.Sprintf("ss://%s@%s#%s", base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:"+vlesstest.SSPassword("aes-128-gcm"))), e.SS["aes-128-gcm"], name)
	case "ss2022":
		m := "2022-blake3-aes-256-gcm"
		return fmt.Sprintf("ss://%s@%s#%s", base64.RawURLEncoding.EncodeToString([]byte(m+":"+vlesstest.SSPassword(m))), e.SS[m], name)
	case "trojan":
		return fmt.Sprintf("trojan://%s@%s?sni=%s&allowInsecure=1#%s", vlesstest.TrojanPassword, e.TrojanTLS, vlesstest.ServerName, name)
	}
	h, ps, _ := net.SplitHostPort(e.VMessTCP)
	js, _ := json.Marshal(map[string]string{"v": "2", "ps": name, "add": h, "port": ps, "id": vlesstest.UUID, "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "tls": ""})
	return "vmess://" + base64.StdEncoding.EncodeToString(js)
}

// (The converter has no way to skip certificate verification for a vmess link, so VMess under TLS is covered by the
// adapter tests above, whose mappings can pin the certificate.)
var xrayKinds = []string{"ss", "ss2022", "trojan", "vmess"}

// A node from a subscription link, through the whole engine: UDP to several destinations, the event, and strict flows.
func TestUDPAndTCPThroughXrayNodesInTheEngine(t *testing.T) {
	e := vlesstest.Start(t)
	for _, kind := range xrayKinds {
		t.Run(kind, func(t *testing.T) {
			startCoreWithLinks(t, xrayLink(e, kind, "Node"), "IN-USER,com.example.udp,Node\nIN-USER,"+chainApp+",Node\nMATCH,DIRECT")
			x, ok := exitNamed("Node")
			if !ok {
				t.Fatal("node missing")
			}
			if n, ok := x.(*nodeExit); !ok || n.ob == nil {
				t.Fatalf("node is not native: %T", x)
			}
			events := collectEvents(t)
			a, b := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
			app := openUDPFlow(t, vlessUDPApp, 52401, 0)
			for i := 0; i < 6; i++ {
				d := []*udpEchoServer{a, b}[i%2]
				r := app.expectEcho(lo(d.port), []byte(fmt.Sprintf("through %s %d", kind, i)))
				if r.src != lo(d.port) {
					t.Fatalf("reply %d from %v, want %v", i, r.src, lo(d.port))
				}
			}
			app.send([]byte{udpControl})
			evs := events.end(t, 52401)
			if last := evs[len(evs)-1]; chainLast(last) != "Node" || last.Rule != "InUser" || last.Failure != "" {
				t.Errorf("final event %+v", last)
			}
			// Strict UDP and TCP through the node.
			strict := openUDPFlow(t, vlessUDPApp, 52402, FlagStrict)
			strict.expectEcho(lo(a.port), []byte("strict"))
			conn := dialFlags(t, "127.0.0.1", e.Echo, Identity{Process: "p", User: chainApp}, 52403, FlagStrict)
			if _, err := tryEcho(conn, 8*time.Second); err != nil {
				t.Fatalf("strict TCP: %v", err)
			}
			_ = conn.Close()
		})
	}
}

// A server that is down: the association cannot be opened and the datagrams are dropped, never sent DIRECT (strict or not),
// and the failure is reported.
func TestUDPXrayNodeDownDropsAndNeverGoesDirect(t *testing.T) {
	e := vlesstest.Start(t)
	dead := fmt.Sprintf("trojan://%s@127.0.0.1:%d?sni=%s&allowInsecure=1#Node", vlesstest.TrojanPassword, rl1FreePort(t), vlesstest.ServerName)
	_ = e
	for _, flags := range []Flags{0, FlagStrict} {
		startCoreWithLinks(t, dead, "IN-USER,com.example.udp,Node\nMATCH,DIRECT")
		events := collectEvents(t)
		echo := newUDPEcho(t, "127.0.0.1")
		port := uint16(52410 + int(flags))
		app := openUDPFlow(t, vlessUDPApp, port, flags)
		app.sendTo(lo(echo.port), []byte("x"))
		app.expectSilence(4 * time.Second)
		if n := len(echo.sources()); n != 0 {
			t.Fatalf("flags %d: the datagram went around the node (%d at the destination)", flags, n)
		}
		app.send([]byte{udpControl})
		evs := events.end(t, port)
		if last := evs[len(evs)-1]; last.Failure == "" || chainLast(last) != "Node" {
			t.Errorf("flags %d: final event %+v", flags, last)
		}
		Stop()
	}
}

// Each kind as the landing of a chain whose entry is a Hysteria 2 node, TCP and UDP (the landing's traffic rides the
// entry's stream), and as the entry of a chain whose landing is a SOCKS server.
func TestXrayNodesInChains(t *testing.T) {
	e := vlesstest.Start(t)
	srv := hy2test.Start(t, hy2test.Options{})
	hy := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", srv.Addr.Port)
	for _, kind := range xrayKinds {
		t.Run(kind+" landing", func(t *testing.T) {
			startProfile(t, Options{ShareLinks: xrayLink(e, kind, "Landing") + "\n" + hy, Rules: "IN-USER," + chainApp + ",Landing\nMATCH,DIRECT",
				Profile: profileJSON(t, Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Hy2"}}})})
			events := collectEvents(t)
			settle()
			before := srv.Handshakes.Load()
			conn := dialFlags(t, "127.0.0.1", e.Echo, Identity{Process: "p", User: chainApp}, 52420, 0)
			if _, err := tryEcho(conn, 8*time.Second); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			ev := events.endWithin(t, 52420, 5*time.Second)
			if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"Hy2"}) {
				t.Errorf("chain %v entry %v, want Landing through [Hy2]", ev.Chain, ev.Entry)
			}
			if srv.Handshakes.Load() < before || srv.Handshakes.Load() < 1 {
				t.Error("the entry never reached the Hysteria 2 server")
			}
			echo := newUDPEcho(t, "127.0.0.1")
			app := openUDPFlow(t, Identity{Process: "p", User: chainApp}, 52421, 0)
			app.expectEcho(lo(echo.port), []byte("udp through the chain"))
			app.send([]byte{udpControl})
			uev := events.end(t, 52421)
			if last := uev[len(uev)-1]; chainLast(last) != "Landing" || last.Failure != "" {
				t.Errorf("UDP chain %v failure %q, want Landing", last.Chain, last.Failure)
			}
		})
		t.Run(kind+" entry", func(t *testing.T) {
			echo, _ := echoServer(t)
			landing, relayed := socksServer(t, echo)
			startProfile(t, Options{ShareLinks: socksLink(landing, "Landing") + "\n" + xrayLink(e, kind, "Entry"), Rules: chainRules("Landing"),
				Profile: profileJSON(t, Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Entry"}}})})
			events := collectEvents(t)
			settle()
			r0 := relayed.Load()
			conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: chainApp}, 52430, 0)
			if _, err := tryEcho(conn, 8*time.Second); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if d := relayed.Load() - r0; d != 1 {
				t.Errorf("the landing server relayed %d connections, want 1 (through the entry)", d)
			}
			ev := events.endWithin(t, 52430, 5*time.Second)
			if chainLast(ev) != "Landing" || !reflect.DeepEqual(ev.Entry, []string{"Entry"}) {
				t.Errorf("chain %v entry %v, want Landing through [Entry]", ev.Chain, ev.Entry)
			}
		})
	}
}
