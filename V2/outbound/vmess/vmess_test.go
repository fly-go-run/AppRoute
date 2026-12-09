package vmess

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xtest"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// The tests talk to a real Xray server (vlesstest) with VMess inbounds, plain and under TLS.

func config(e *vlesstest.Env, tls bool) Config {
	if tls {
		h, p := xtest.HostPort(e.VMessTLS)
		return Config{Server: h, Port: p, UUID: vlesstest.UUID, UDP: true, TLS: true, ServerName: vlesstest.ServerName, PinSHA256: e.Pin}
	}
	h, p := xtest.HostPort(e.VMessTCP)
	return Config{Server: h, Port: p, UUID: vlesstest.UUID, UDP: true}
}

func newNode(t testing.TB, c Config) outbound.Outbound {
	t.Helper()
	o, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func TestAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	for name, mod := range map[string]struct {
		tls bool
		f   func(*Config)
	}{
		"tcp auto":          {false, nil},
		"tcp aes":           {false, func(c *Config) { c.Security = "aes-128-gcm" }},
		"tcp chacha":        {false, func(c *Config) { c.Security = "chacha20-poly1305" }},
		"tcp global pad":    {false, func(c *Config) { c.GlobalPadding = true }},
		"tcp auth length":   {false, func(c *Config) { c.AuthenticatedLength = true }},
		"tls":               {true, nil},
		"tls chrome":        {true, func(c *Config) { c.Fingerprint = "chrome" }},
		"tls chacha padded": {true, func(c *Config) { c.Security = "chacha20-poly1305"; c.GlobalPadding = true }},
	} {
		t.Run(name, func(t *testing.T) {
			c := config(e, mod.tls)
			if mod.f != nil {
				mod.f(&c)
			}
			o := newNode(t, c)
			t.Run("tcp", func(t *testing.T) { xtest.TCP(t, o, e) })
			t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
		})
	}
}

func TestLifecycle(t *testing.T) {
	e := vlesstest.Start(t)
	mk := func(tls bool) func(string) outbound.Outbound {
		return func(addr string) outbound.Outbound {
			h, p := xtest.HostPort(addr)
			return newNode(t, Config{Server: h, Port: p, UUID: vlesstest.UUID, TLS: tls, SkipVerify: true})
		}
	}
	t.Run("plain", func(t *testing.T) { xtest.Lifecycle(t, newNode(t, config(e, false)), e, mk(false), false) })
	t.Run("tls", func(t *testing.T) { xtest.Lifecycle(t, newNode(t, config(e, true)), e, mk(true), true) })
	t.Run("node close ends streams", func(t *testing.T) {
		xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, config(e, false)) }, e)
	})
}

// A wrong id gives a stream that ends; the error text never holds the id.
func TestWrongID(t *testing.T) {
	e := vlesstest.Start(t)
	c := config(e, false)
	c.UUID = "11111111-2222-3333-4444-555555555555"
	o := newNode(t, c)
	conn := xtest.Dial(t, o, e.Echo)
	_, _ = conn.Write([]byte("hello"))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := conn.Read(make([]byte, 5))
	if err == nil {
		t.Fatal("a stream with the wrong id carried data")
	}
	if strings.Contains(err.Error(), c.UUID) {
		t.Errorf("error shows the id: %v", err)
	}
}

func TestUDPOffAndConfig(t *testing.T) {
	e := vlesstest.Start(t)
	c := config(e, false)
	c.UDP = false
	o := newNode(t, c)
	if o.SupportsUDP() {
		t.Error("UDP claimed")
	}
	if _, err := o.ListenUDP(context.Background()); err != outbound.ErrUDPUnsupported {
		t.Errorf("ListenUDP without UDP = %v", err)
	}
	pc, err := newNode(t, config(e, false)).ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(make([]byte, 9000), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho}); err == nil {
		t.Error("an oversize datagram was accepted")
	}
	pc.Close()

	good := Config{Server: "s", Port: 443, UUID: vlesstest.UUID}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no server":   func(c *Config) { c.Server = "" },
		"no port":     func(c *Config) { c.Port = 0 },
		"bad id":      func(c *Config) { c.UUID = strings.Repeat("x", 40) },
		"none":        func(c *Config) { c.Security = "none" },
		"zero":        func(c *Config) { c.Security = "zero" },
		"aes-256-gcm": func(c *Config) { c.Security = "aes-256-gcm" },
		"bad pin":     func(c *Config) { c.TLS, c.PinSHA256 = true, "chrome" },
	} {
		c := good
		mod(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Interop with the owner's server software: sing-box VMess inbounds, plain and under TLS (UDP is XUDP, which sing-box's
// inbound takes from a client that asks for it).
func TestAgainstSingBox(t *testing.T) {
	e := vlesstest.StartSingBox(t)
	peer := xtest.Peer{Echo: e.Echo, Bulk: e.Bulk, UDPEcho: e.UDPEcho, UDPEcho2: e.UDPEcho2}
	for name, tc := range map[string]struct {
		addr string
		tls  bool
		sec  string
	}{"tcp": {e.VMess, false, ""}, "tcp chacha": {e.VMess, false, "chacha20-poly1305"}, "tls": {e.VMessTLS, true, "aes-128-gcm"}} {
		t.Run(name, func(t *testing.T) {
			h, p := xtest.HostPort(tc.addr)
			c := Config{Server: h, Port: p, UUID: vlesstest.UUID, Security: tc.sec, UDP: true, TLS: tc.tls, ServerName: vlesstest.ServerName, PinSHA256: e.Pin}
			xtest.Smoke(t, newNode(t, c), peer)
		})
	}
}
