package trojan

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

// The tests talk to a real Xray server (vlesstest) with a Trojan inbound under TLS.

func config(e *vlesstest.Env) Config {
	h, p := xtest.HostPort(e.TrojanTLS)
	return Config{Server: h, Port: p, Password: vlesstest.TrojanPassword, UDP: true, ServerName: vlesstest.ServerName, PinSHA256: e.Pin}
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
	for name, mod := range map[string]func(*Config){
		"pinned":          nil,
		"chrome hello":    func(c *Config) { c.Fingerprint = "chrome" },
		"skip verify":     func(c *Config) { c.PinSHA256, c.SkipVerify = "", true },
		"alpn h2 and 1.1": func(c *Config) { c.ALPN = []string{"h2", "http/1.1"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := config(e)
			if mod != nil {
				mod(&c)
			}
			o := newNode(t, c)
			t.Run("tcp", func(t *testing.T) { xtest.TCP(t, o, e) })
			t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
		})
	}
}

func TestLifecycle(t *testing.T) {
	e := vlesstest.Start(t)
	mk := func(addr string) outbound.Outbound {
		h, p := xtest.HostPort(addr)
		return newNode(t, Config{Server: h, Port: p, Password: "x", SkipVerify: true})
	}
	xtest.Lifecycle(t, newNode(t, config(e)), e, mk, true)
	t.Run("node close ends streams", func(t *testing.T) {
		xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, config(e)) }, e)
	})
}

func TestWrongPasswordAndCertificate(t *testing.T) {
	e := vlesstest.Start(t)
	c := config(e)
	c.Password = "wrong"
	o := newNode(t, c)
	conn := xtest.Dial(t, o, e.Echo)
	_, _ = conn.Write([]byte("hello"))
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Read(make([]byte, 5)); err == nil {
		t.Fatal("a stream with the wrong password carried data")
	}
	// An unpinned self-signed certificate fails the dial, and says why without the password.
	c = config(e)
	c.PinSHA256 = ""
	o2 := newNode(t, c)
	_, err := o2.DialTCP(context.Background(), "127.0.0.1", uint16(e.Echo))
	if err == nil || strings.Contains(err.Error(), vlesstest.TrojanPassword) {
		t.Fatalf("dial with an untrusted certificate = %v", err)
	}
	c = config(e)
	c.PinSHA256 = strings.Repeat("00", 32)
	if _, err := newNode(t, c).DialTCP(context.Background(), "127.0.0.1", uint16(e.Echo)); err == nil {
		t.Fatal("dial with the wrong pin succeeded")
	}
}

func TestUDPLimitsAndWait(t *testing.T) {
	e := vlesstest.Start(t)
	o := newNode(t, config(e))
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho}
	// A read before the first datagram waits for it and honours its deadline.
	_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	start := time.Now()
	if _, _, err := pc.ReadFrom(make([]byte, 8)); !os.IsTimeout(err) || time.Since(start) > time.Second {
		t.Fatalf("read before any write = %v after %v", err, time.Since(start))
	}
	if _, err := pc.WriteTo(make([]byte, MaxDatagram+1), dst); err == nil {
		t.Error("an oversize datagram was accepted")
	}
	// A reader that is waiting wakes when the first datagram goes out.
	errc := make(chan error, 1)
	_ = pc.SetReadDeadline(time.Time{})
	go func() {
		b := make([]byte, 16)
		n, _, err := pc.ReadFrom(b)
		if err == nil && string(b[:n]) != "wake" {
			err = os.ErrInvalid
		}
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond)
	_, _ = pc.WriteTo([]byte("wake"), dst)
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reader never woke")
	}
	noUDP := config(e)
	noUDP.UDP = false
	if _, err := newNode(t, noUDP).ListenUDP(context.Background()); err != outbound.ErrUDPUnsupported {
		t.Errorf("ListenUDP without UDP = %v", err)
	}
	// Close wakes a blocked read.
	pc2, _ := o.ListenUDP(context.Background())
	_, _ = pc2.WriteTo([]byte("x"), dst)
	go func() { time.Sleep(200 * time.Millisecond); pc2.Close() }()
	_ = pc2.SetReadDeadline(time.Time{})
	b := make([]byte, 8)
	_, _, _ = pc2.ReadFrom(b) // the echo
	if _, _, err := pc2.ReadFrom(b); err == nil {
		t.Error("read after Close")
	}
}

func TestConfigChecks(t *testing.T) {
	good := Config{Server: "s", Port: 443, Password: "p"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no server":   func(c *Config) { c.Server = "" },
		"no port":     func(c *Config) { c.Port = 0 },
		"no password": func(c *Config) { c.Password = "" },
		"bad pin":     func(c *Config) { c.PinSHA256 = "chrome" },
		"fingerprint": func(c *Config) { c.Fingerprint = "chrome120" },
	} {
		c := good
		mod(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Interop with the owner's server software: a sing-box Trojan inbound under TLS.
func TestAgainstSingBox(t *testing.T) {
	e := vlesstest.StartSingBox(t)
	h, p := xtest.HostPort(e.Trojan)
	o := newNode(t, Config{Server: h, Port: p, Password: vlesstest.TrojanPassword, UDP: true, ServerName: vlesstest.ServerName, PinSHA256: e.Pin})
	xtest.Smoke(t, o, xtest.Peer{Echo: e.Echo, Bulk: e.Bulk, UDPEcho: e.UDPEcho, UDPEcho2: e.UDPEcho2})
}
