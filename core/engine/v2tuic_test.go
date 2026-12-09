package engine

import (
	"context"
	"fmt"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic/tuictest"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	VT "github.com/fly-go-run/AppRoute/V2/outbound/tuic"
)

var tuicTestUUID = tuictest.UUIDString()

func tuicMapping(extra map[string]any) map[string]any {
	m := map[string]any{"name": "SecretNodeName", "type": "tuic", "server": "secret-server.example.com", "port": 443,
		"uuid": tuicTestUUID, "password": "secret-password", "udp": true}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

// tuicImpl says which implementation serves a parsed node: "v2" or "mihomo".
func tuicImpl(t *testing.T, mapping map[string]any) string {
	t.Helper()
	n, err := nativeNodeOf(mapping)
	if err != nil {
		return "invalid"
	}
	defer n.Close()
	if n.ob != nil {
		return "v2"
	}
	return "unsupported"
}

func TestTuicNodesWithSupportedOptionsAreServedByV2(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"plain":        nil,
		"sni+skip":     {"sni": "example.com", "skip-cert-verify": true},
		"pin":          {"fingerprint": strings.Repeat("ab", 32)},
		"alpn":         {"alpn": []string{"h3", "h3-29"}},
		"disable-sni":  {"disable-sni": true},
		"reduce-rtt":   {"reduce-rtt": true},
		"quic relay":   {"udp-relay-mode": "quic"},
		"native relay": {"udp-relay-mode": "native"},
		"cubic":        {"congestion-controller": "cubic"},
		"bbr":          {"congestion-controller": "bbr"},
		"bbr profile":  {"congestion-controller": "bbr", "bbr-profile": "aggressive"},
		"heartbeat":    {"heartbeat-interval": 5000},
		"streams":      {"max-open-streams": 50},
		"ip":           {"ip": "192.0.2.10"},
		"windows":      {"recv-window": 8388608, "recv-window-conn": 2097152, "disable-mtu-discovery": true},
		"packet size":  {"max-udp-relay-packet-size": 1200, "max-datagram-frame-size": 1350},
		"v4 leftovers": {"request-timeout": 8000, "fast-open": true},
		"ip version":   {"ip-version": "ipv4-prefer"},
		"no udp flag":  {"udp": nil},
	} {
		if got := tuicImpl(t, tuicMapping(extra)); got != "v2" {
			t.Errorf("%s: served by %s", name, got)
		}
	}
}

// max-datagram-frame-size reaches V2's node (the transport parameter and the cap on what it sends); a value too small
// to carry a packet leaves the node to mihomo.
func TestTuicMaxDatagramFrameSizeIsMapped(t *testing.T) {
	for _, v := range []int{1350, 600} {
		n, err := nativeNodeOf(tuicMapping(map[string]any{"max-datagram-frame-size": v}))
		if err != nil {
			t.Fatal(err)
		}
		cfg, ok := n.def.Config.(VT.Config)
		n.Close()
		if !ok || cfg.MaxDatagramFrame != v {
			t.Errorf("frame=%d config=%+v", v, cfg)
		}
	}
	if got := tuicImpl(t, tuicMapping(map[string]any{"max-datagram-frame-size": 20})); got != "invalid" {
		t.Fatalf("undersized frame: %s", got)
	}
}

func TestTuicNodesWithOtherOptionsAreUnavailable(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"v4 token":         {"token": "tok", "uuid": nil, "password": nil},
		"udp-over-stream":  {"udp-over-stream": true},
		"ech":              {"ech-opts": map[string]any{"enable": true}},
		"name-cert-verify": {"name-cert-verify": "x.example.com"},
		"new_reno":         {"congestion-controller": "new_reno"},
		"bbr_meta_v1":      {"congestion-controller": "bbr_meta_v1"},
		"cwnd":             {"cwnd": 64},
		"odd bbr profile":  {"congestion-controller": "bbr", "bbr-profile": "turbo"},
		"dialer":           {"dialer-proxy": "Entry"},
	} {
		if got := tuicImpl(t, tuicMapping(extra)); got != "unsupported" {
			t.Errorf("%s: served by %s, want mihomo's outbound", name, got)
		}
	}
	// A uuid V2 cannot read stays mihomo's (which reads it as the zero uuid, as before).
	if got := tuicImpl(t, tuicMapping(map[string]any{"uuid": "not-a-uuid"})); got != "invalid" {
		t.Errorf("bad uuid: served by %s", got)
	}
}

func TestTuicUnsupportedReasonsHaveOptionNamesOnly(t *testing.T) {
	var n *nodeExit
	var err error
	logged := captureLog(t, func() {
		n, err = nativeNodeOf(tuicMapping(map[string]any{"congestion-controller": "new_reno", "name-cert-verify": "secret-name.example.com", "token": "secret-token"}))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if got := strings.Join(n.Info().Unsupported, ", "); got != "token, name-cert-verify, congestion-controller" {
		t.Fatal(got)
	}
	if nativeLogContainsSecret(logged) {
		t.Fatalf("native constructor logged: %s", logged)
	}
}

func TestTuicNodeKeepsIdentity(t *testing.T) {
	n, err := nativeNodeOf(tuicMapping(map[string]any{"ip": "192.0.2.10"}))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	cfg, ok := n.def.Config.(VT.Config)
	if n.Name() != "SecretNodeName" || n.Info().Type != "tuic" || !n.SupportsUDP() || !ok || cfg.IP != "192.0.2.10" || cfg.Port != 443 {
		t.Fatal("native identity changed")
	}
	n.ResetSession()
}

func tuicServer(t *testing.T) int { return tuictest.Start(t, tuictest.Options{}).Port }

func tuicNodeFor(port int, extra map[string]any) map[string]any {
	m := map[string]any{"name": "TU", "server": "127.0.0.1", "port": port, "password": tuictest.Password, "sni": tuictest.ServerName, "skip-cert-verify": true}
	for k, v := range extra {
		m[k] = v
	}
	return tuicMapping(m)
}

// TCP and UDP (both relay modes) through the adapter against the sing-box TUIC server (separate process), then a reset.
func TestTuicNodeThroughAdapterAgainstTestServer(t *testing.T) {
	port := tuicServer(t)
	echo, _ := echoServer(t)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	for _, mode := range []string{"native", "quic"} {
		t.Run(mode, func(t *testing.T) {
			m := tuicNodeFor(port, map[string]any{"udp-relay-mode": mode})
			if got := tuicImpl(t, m); got != "v2" {
				t.Fatalf("served by %s", got)
			}
			p, err := nativeNodeFixture(m)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			for i := 0; i < 3; i++ {
				c, err := p.DialContext(ctx, tcpMetadata(echo))
				if err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				msg := fmt.Sprintf("through tuic %d", i)
				if _, err := c.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
					t.Fatalf("echo = %q, %v", got, err)
				}
				if chains := c.Chains(); len(chains) == 0 || chains[0] != "TU" {
					t.Errorf("chains %v", chains)
				}
				_ = c.Close()
			}
			md := flowTo("udp", netip.MustParseAddr("127.0.0.1"), uint16(udpEcho.port))
			pc, err := p.ListenPacketContext(ctx, md)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpEcho.port}
			for i := 0; i < 3; i++ {
				if _, err := pc.WriteTo([]byte("udp through tuic"), dst); err != nil {
					t.Fatal(err)
				}
				_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 100)
				n, from, err := pc.ReadFrom(buf)
				if err != nil || string(buf[:n]) != "udp through tuic" || from.(*net.UDPAddr).Port != udpEcho.port {
					t.Fatalf("udp echo: %q from %v, %v", buf[:n], from, err)
				}
			}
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
		})
	}
}

// A TUIC node as the entry of a chain: a SOCKS5 landing node reaches its server through it (the node's dialer-proxy
// names the entry, as the engine's chain profile compiles it).
func TestTuicAsChainEntry(t *testing.T) {
	port := tuicServer(t)
	echo, _ := echoServer(t)
	landing, relayed := socksServer(t, echo)
	entry, err := nativeNodeFixture(tuicNodeFor(port, map[string]any{"name": "TuEntry"}))
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	land, err := nativeNodeFixture(map[string]any{"name": "Landing", "type": "socks5", "server": "127.0.0.1", "port": landing, "dialer-proxy": "TuEntry"})
	if err != nil {
		t.Fatal(err)
	}
	defer land.Close()
	if got := tuicImpl(t, tuicNodeFor(port, nil)); got != "v2" {
		t.Fatalf("entry served by %s", got)
	}
	useNativeFixtureSnapshot(t, map[string]*fixtureNodeClient{"TuEntry": entry, "Landing": land})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := land.DialContext(ctx, tcpMetadata(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte("via tuic entry"))
	got := make([]byte, len("via tuic entry"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "via tuic entry" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if relayed.Load() != 1 {
		t.Errorf("the landing server relayed %d connections, want 1", relayed.Load())
	}
}
