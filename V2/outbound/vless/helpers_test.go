package vless

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// The tests talk to a real Xray server (vlesstest). Its first build takes a minute or two; later runs reuse it.

func fixture(t *testing.T) *vlesstest.Env {
	t.Helper()
	return vlesstest.Start(t)
}

func hostPort(addr string) (string, uint16) {
	h, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return h, uint16(n)
}

type nodeKind int

const (
	kindRealityVision nodeKind = iota
	kindRealityPlain
	kindTLSVision
	kindTLSPlain
	kindTCP
)

func (k nodeKind) String() string {
	return [...]string{"reality+vision", "reality", "tls+vision", "tls", "tcp"}[k]
}

var allKinds = []nodeKind{kindRealityVision, kindRealityPlain, kindTLSVision, kindTLSPlain, kindTCP}

// nodeConfig is a node for one of the server's inbounds.
func nodeConfig(e *vlesstest.Env, k nodeKind) Config {
	c := Config{UUID: vlesstest.UUID, KeyExchange: KeyExchangeKeep}
	switch k {
	case kindRealityVision, kindRealityPlain:
		c.Security, c.ServerName, c.Fingerprint = SecurityReality, vlesstest.ServerName, "chrome"
		c.RealityPublicKey, c.RealityShortID = e.PublicKey, vlesstest.ShortID
		c.Server, c.Port = hostPort(map[nodeKind]string{kindRealityVision: e.RealityVision, kindRealityPlain: e.RealityPlain}[k])
	case kindTLSVision, kindTLSPlain:
		c.Security, c.ServerName, c.Fingerprint, c.PinSHA256 = SecurityTLS, vlesstest.ServerName, "chrome", e.Pin
		c.Server, c.Port = hostPort(map[nodeKind]string{kindTLSVision: e.TLSVision, kindTLSPlain: e.TLSPlain}[k])
	case kindTCP:
		c.Server, c.Port = hostPort(e.TCPPlain)
	}
	if k == kindRealityVision || k == kindTLSVision {
		c.Flow = FlowVision
	}
	return c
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

func dial(t testing.TB, o outbound.Outbound, port int) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := o.DialTCP(ctx, "127.0.0.1", uint16(port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

// roundTrip writes msg and reads it back.
func roundTrip(t testing.TB, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo = %q, %v; want %q", got, err, msg)
	}
}

func isSub(err error, s string) bool { return err != nil && strings.Contains(err.Error(), s) }

// innerTLS speaks TLS 1.3 over c: the traffic of a browser through the proxy, and what makes Vision switch to direct
// copy.
func innerTLS(t testing.TB, c net.Conn) *tls.Conn {
	t.Helper()
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("inner TLS handshake: %v", err)
	}
	return tc
}

// helloGroups reads one TLS record from c and returns the named groups of the key_share extension of the ClientHello
// in it, and the ALPN protocols.
func helloGroups(t testing.TB, c net.Conn) (groups []uint16, alpn []string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("read record header: %v", err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatalf("read record: %v", err)
	}
	// handshake header (4), version (2), random (32), session id, ciphers, compression, extensions
	p := body[4+2+32:]
	p = p[1+int(p[0]):]
	p = p[2+(int(p[0])<<8|int(p[1])):]
	p = p[1+int(p[0]):]
	exts := p[2:]
	for len(exts) >= 4 {
		typ, n := int(exts[0])<<8|int(exts[1]), int(exts[2])<<8|int(exts[3])
		data := exts[4 : 4+n]
		exts = exts[4+n:]
		switch typ {
		case 0x0033: // key_share
			shares := data[2:]
			for len(shares) >= 4 {
				g, l := uint16(shares[0])<<8|uint16(shares[1]), int(shares[2])<<8|int(shares[3])
				groups = append(groups, g)
				shares = shares[4+l:]
			}
		case 0x0010: // ALPN
			list := data[2:]
			for len(list) > 0 {
				alpn = append(alpn, string(list[1:1+int(list[0])]))
				list = list[1+int(list[0]):]
			}
		}
	}
	return groups, alpn
}

// helloCatcher is a server that reads one ClientHello of each connection, reports its groups and closes.
func helloCatcher(t testing.TB) (addr string, hellos chan []uint16) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	hellos = make(chan []uint16, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				g, _ := helloGroups(t, c)
				hellos <- g
			}()
		}
	}()
	return l.Addr().String(), hellos
}
