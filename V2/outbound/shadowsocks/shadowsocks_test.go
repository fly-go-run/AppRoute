package shadowsocks

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xtest"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// The tests talk to a real Xray server (vlesstest) for every method it serves.

func newNode(t testing.TB, e *vlesstest.Env, method string, mod func(*Config)) outbound.Outbound {
	t.Helper()
	h, p := xtest.HostPort(e.SS[method])
	cfg := Config{Server: h, Port: p, Method: method, Password: vlesstest.SSPassword(method), UDP: true}
	if mod != nil {
		mod(&cfg)
	}
	o, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func TestTCPAndUDPAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	for _, m := range vlesstest.SSMethods() {
		t.Run(m, func(t *testing.T) {
			o := newNode(t, e, m, nil)
			if !o.SupportsUDP() {
				t.Fatal("UDP not supported")
			}
			t.Run("tcp", func(t *testing.T) { xtest.TCP(t, o, e) })
			t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
		})
	}
}

func TestLifecycle(t *testing.T) {
	e := vlesstest.Start(t)
	mk := func(addr string) outbound.Outbound {
		h, p := xtest.HostPort(addr)
		o, err := New(Config{Server: h, Port: p, Method: AES256GCM, Password: "x"})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	xtest.Lifecycle(t, newNode(t, e, AES256GCM, nil), e, mk, false)
	t.Run("node close ends streams", func(t *testing.T) {
		xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, e, ChaCha20Poly1305, nil) }, e)
	})
}

// A wrong password gives a stream that ends, and no reply to a datagram; nothing hangs and nothing panics.
func TestWrongPassword(t *testing.T) {
	e := vlesstest.Start(t)
	for _, m := range []string{AES128GCM, Blake3AES256GCM} {
		t.Run(m, func(t *testing.T) {
			bad := func(c *Config) {
				if m == Blake3AES256GCM {
					c.Password = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // the right length, the wrong bytes
				} else {
					c.Password = "not the password"
				}
			}
			o := newNode(t, e, m, bad)
			c := xtest.Dial(t, o, e.Echo)
			_, _ = c.Write([]byte("hello"))
			_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
			if _, err := c.Read(make([]byte, 5)); err == nil {
				t.Fatal("read from a stream with the wrong password succeeded")
			}
			pc, err := o.ListenUDP(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_, _ = pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho})
			_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if _, _, err := pc.ReadFrom(make([]byte, 16)); !os.IsTimeout(err) {
				t.Fatalf("datagram with the wrong password: read = %v, want a timeout", err)
			}
		})
	}
}

func TestUDPLimits(t *testing.T) {
	e := vlesstest.Start(t)
	o := newNode(t, e, AES128GCM, nil)
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho}
	if _, err := pc.WriteTo(make([]byte, MaxDatagram+1), dst); err == nil {
		t.Error("an oversize datagram was accepted")
	}
	if _, err := pc.WriteTo([]byte("x"), nil); err == nil {
		t.Error("a datagram without a destination was accepted")
	}
	pc.Close()
	if _, err := pc.WriteTo([]byte("x"), dst); err == nil {
		t.Error("write after Close")
	}
	noUDP := newNode(t, e, AES128GCM, func(c *Config) { c.UDP = false })
	if noUDP.SupportsUDP() {
		t.Error("UDP claimed")
	}
	if _, err := noUDP.ListenUDP(context.Background()); err != outbound.ErrUDPUnsupported {
		t.Errorf("ListenUDP without UDP = %v", err)
	}
}

func TestConfigChecks(t *testing.T) {
	good := Config{Server: "s", Port: 1, Method: "aes-128-gcm", Password: "p"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no server":      func(c *Config) { c.Server = "" },
		"no port":        func(c *Config) { c.Port = 0 },
		"no password":    func(c *Config) { c.Password = "" },
		"rc4-md5":        func(c *Config) { c.Method = "rc4-md5" },
		"aes-256-cfb":    func(c *Config) { c.Method = "aes-256-cfb" },
		"none":           func(c *Config) { c.Method = "none" },
		"2022 short key": func(c *Config) { c.Method = Blake3AES256GCM; c.Password = "c2hvcnQ=" },
		"2022 text key":  func(c *Config) { c.Method = Blake3AES128GCM; c.Password = "not base64!" },
		"2022 chacha psk": func(c *Config) {
			c.Method = Blake3ChaCha20Poly1305
			c.Password = vlesstest.SSPassword(Blake3ChaCha20Poly1305) + ":" + vlesstest.SSPassword(Blake3ChaCha20Poly1305)
		},
	} {
		c := good
		mod(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The error text never holds the password.
	c := good
	c.Method, c.Password = Blake3AES256GCM, "super-secret-key"
	if _, err := New(c); err == nil || strings.Contains(err.Error(), "super-secret") {
		t.Errorf("error %v", err)
	}
}

// Interop with the owner's server software: sing-box serves the same ciphers, TCP and UDP.
func TestAgainstSingBox(t *testing.T) {
	e := vlesstest.StartSingBox(t)
	for m, addr := range e.SS {
		t.Run(m, func(t *testing.T) {
			h, p := xtest.HostPort(addr)
			o, err := New(Config{Server: h, Port: p, Method: m, Password: vlesstest.SSPassword(m), UDP: true})
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			xtest.Smoke(t, o, xtest.Peer{Echo: e.Echo, Bulk: e.Bulk, UDPEcho: e.UDPEcho, UDPEcho2: e.UDPEcho2})
		})
	}
}
