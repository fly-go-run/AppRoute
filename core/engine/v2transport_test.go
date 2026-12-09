package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// V2-R8b: WebSocket (VLESS, VMess, Trojan) and XHTTP (VLESS) nodes served by V2's outbounds, against a real Xray server.

func hostPortInt(addr string) (string, int) {
	h, ps, _ := net.SplitHostPort(addr)
	var p int
	fmt.Sscan(ps, &p)
	return h, p
}

// transportNodes are the Xray server's WebSocket and XHTTP inbounds as mihomo nodes.
func transportNodes(x *vlesstest.Transports) map[string]map[string]any {
	node := func(typ, addr string, extra map[string]any) map[string]any {
		h, p := hostPortInt(addr)
		return withKeys(map[string]any{"name": "xray", "type": typ, "server": h, "port": p, "udp": true}, extra)
	}
	tls := map[string]any{"tls": true, "servername": vlesstest.ServerName, "fingerprint": x.Pin}
	vless := map[string]any{"uuid": vlesstest.UUID}
	ws := map[string]any{"network": "ws", "ws-opts": map[string]any{"path": x.WSPath}}
	return map[string]map[string]any{
		"vless ws":        node("vless", x.VLESSWS, withKeys(vless, ws)),
		"vless ws tls":    node("vless", x.VLESSWSTLS, withKeys(withKeys(vless, ws), tls)),
		"vmess ws":        node("vmess", x.VMessWS, map[string]any{"uuid": vlesstest.UUID, "alterId": 0, "cipher": "auto", "xudp": true, "network": "ws", "ws-opts": map[string]any{"path": x.WSPath + "?ed=2048"}}),
		"vmess ws tls":    node("vmess", x.VMessWSTLS, withKeys(map[string]any{"uuid": vlesstest.UUID, "alterId": 0, "cipher": "auto", "xudp": true, "network": "ws", "ws-opts": map[string]any{"path": x.WSPath}}, tls)),
		"trojan ws":       node("trojan", x.TrojanWSTLS, map[string]any{"password": vlesstest.TrojanPassword, "sni": vlesstest.ServerName, "fingerprint": x.Pin, "network": "ws", "ws-opts": map[string]any{"path": x.WSPath}}),
		"vless xhttp":     node("vless", x.XHTTPPlain, withKeys(vless, map[string]any{"network": "xhttp", "xhttp-opts": map[string]any{"path": x.XHTTPPath}})),
		"vless xhttp tls": node("vless", x.XHTTPTLS, withKeys(withKeys(vless, tls), map[string]any{"network": "xhttp", "client-fingerprint": "chrome", "xhttp-opts": map[string]any{"path": x.XHTTPPath, "mode": "packet-up"}})),
		"vless xhttp reality": node("vless", x.XHTTPReality, withKeys(vless, map[string]any{"network": "xhttp", "tls": true, "servername": vlesstest.ServerName, "client-fingerprint": "chrome",
			"reality-opts": map[string]any{"public-key": x.PublicKey, "short-id": vlesstest.ShortID, "support-x25519mlkem768": true}, "xhttp-opts": map[string]any{"path": x.XHTTPPath}})),
	}
}

// transportImpl says which implementation serves a node of any of the three types.
func transportImpl(t *testing.T, m map[string]any) string {
	t.Helper()
	n, err := nativeNodeOf(m)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.ob != nil {
		return "v2"
	}
	return "unsupported"
}

// TCP and UDP through the adapter for every transport node, and what the engine looks for on the connection.
func TestTransportNodesThroughAdapterAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	x := vlesstest.StartTransports(t, e)
	for name, m := range transportNodes(x) {
		t.Run(name, func(t *testing.T) {
			if got := transportImpl(t, m); got != "v2" {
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
			// UDP: two destinations on one association.
			md := flowTo("udp", netip.MustParseAddr("127.0.0.1"), uint16(e.UDPEcho))
			pc, err := p.ListenPacketContext(ctx, md)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
			for i, port := range []int{e.UDPEcho, e.UDPEcho2, e.UDPEcho} {
				msg := fmt.Sprintf("udp %d", i)
				if _, err := pc.WriteTo([]byte(msg), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 64)
				n, from, err := pc.ReadFrom(b)
				if err != nil || string(b[:n]) != msg || from.(*net.UDPAddr).Port != port {
					t.Fatalf("udp echo %d = %q from %v, %v", i, b[:n], from, err)
				}
			}
		})
	}
}

// The first write of a WebSocket node with early data is what dials: a dead server shows on that write, with mihomo's
// text, and a node without early data shows it on the dial.
func TestTransportDialErrorsRemainPrompt(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	h, port := hostPortInt(addr)
	for name, m := range map[string]map[string]any{
		"vless ws":    {"name": "n", "type": "vless", "server": h, "port": port, "uuid": vlesstest.UUID, "network": "ws", "ws-opts": map[string]any{"path": "/x"}},
		"vless xhttp": {"name": "n", "type": "vless", "server": h, "port": port, "uuid": vlesstest.UUID, "network": "xhttp", "xhttp-opts": map[string]any{"path": "/x"}},
		"vmess ws":    {"name": "n", "type": "vmess", "server": h, "port": port, "uuid": vlesstest.UUID, "alterId": 0, "cipher": "auto", "xudp": true, "network": "ws", "ws-opts": map[string]any{"path": "/x"}},
		"trojan ws":   {"name": "n", "type": "trojan", "server": h, "port": port, "password": "p", "network": "ws", "ws-opts": map[string]any{"path": "/x"}},
	} {
		if got := transportImpl(t, m); got != "v2" {
			t.Fatalf("%s: served by %s", name, got)
		}
		p, err := nativeNodeFixture(m)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = p.DialContext(context.Background(), tcpMetadata(80))
		if err == nil || !strings.Contains(err.Error(), "connection refused") || time.Since(start) > 2*time.Second {
			t.Fatalf("%s: err %v after %v", name, err, time.Since(start))
		}
		p.Close()
	}
}

// ResetSession and Close through the adapter on an XHTTP node: a dial that waits for a server that never answers ends.
func TestXHTTPNodeResetAndCloseThroughAdapter(t *testing.T) {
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
	h, port := hostPortInt(l.Addr().String())
	m := map[string]any{"name": "n", "type": "vless", "server": h, "port": port, "uuid": vlesstest.UUID, "tls": true, "skip-cert-verify": true,
		"network": "xhttp", "xhttp-opts": map[string]any{"path": "/x"}}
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
