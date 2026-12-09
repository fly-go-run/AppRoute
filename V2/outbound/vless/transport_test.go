package vless

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xtest"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// V2-R8b: VLESS over WebSocket and XHTTP, against a real Xray server (and sing-box for WebSocket).

func wsNode(x *vlesstest.Transports, tls bool, ws transport.WebSocket) Config {
	c := Config{UUID: vlesstest.UUID, WebSocket: &ws}
	if tls {
		c.Server, c.Port = hostPort(x.VLESSWSTLS)
		c.Security, c.ServerName, c.PinSHA256 = SecurityTLS, vlesstest.ServerName, x.Pin
	} else {
		c.Server, c.Port = hostPort(x.VLESSWS)
	}
	if ws.Path == "" {
		c.WebSocket.Path = x.WSPath
	}
	return c
}

func TestWebSocketAgainstXray(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	for name, c := range map[string]Config{
		"plain":                  wsNode(x, false, transport.WebSocket{}),
		"tls":                    wsNode(x, true, transport.WebSocket{}),
		"early data in the path": wsNode(x, false, transport.WebSocket{Path: x.WSPath + "?ed=2048"}),
		"early data and tls":     wsNode(x, true, transport.WebSocket{MaxEarlyData: 2048, EarlyDataHeader: "Sec-WebSocket-Protocol"}),
		"headers":                wsNode(x, false, transport.WebSocket{Headers: map[string]string{"X-Test": "1", "Host": "front.example.com"}}),
	} {
		t.Run(name, func(t *testing.T) {
			o := newNode(t, c)
			t.Run("tcp", func(t *testing.T) { xtest.TCPWithoutHalfClose(t, o, e) })
			t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
			t.Run("close write ends the stream", func(t *testing.T) { xtest.CloseWriteEnds(t, o, e) })
		})
	}
	t.Run("chrome hello", func(t *testing.T) {
		c := wsNode(x, true, transport.WebSocket{})
		c.Fingerprint = "chrome"
		xtest.TCPWithoutHalfClose(t, newNode(t, c), e)
	})
}

// With early data the first write travels in the upgrade request: a small one, one that is just at the limit, and one
// that is over it (which then goes in a frame after the upgrade).
func TestWebSocketEarlyDataSizes(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	o := newNode(t, wsNode(x, false, transport.WebSocket{MaxEarlyData: 300, EarlyDataHeader: "Sec-WebSocket-Protocol"}))
	// The VLESS request header is 22 bytes plus the address; the payload makes up the rest.
	for _, n := range []int{1, 100, 250, 270, 271, 272, 273, 280, 4000} {
		c := xtest.Dial(t, o, e.Echo)
		msg := bytes.Repeat([]byte{byte(n)}, n)
		go func() { _, _ = c.Write(msg) }()
		got := make([]byte, n)
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("echo of %d bytes: %v", n, err)
		}
	}
}

func TestWebSocketLifecycle(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	mk := func(addr string) outbound.Outbound {
		c := wsNode(x, true, transport.WebSocket{})
		c.Server, c.Port = hostPort(addr)
		return newNode(t, c)
	}
	xtest.Lifecycle(t, newNode(t, wsNode(x, true, transport.WebSocket{})), e, mk, true)
	t.Run("node close ends streams", func(t *testing.T) {
		xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, wsNode(x, false, transport.WebSocket{})) }, e)
	})
	// A path the server does not serve is refused at the upgrade, which the dial reports without the path.
	c := wsNode(x, false, transport.WebSocket{Path: "/secret-wrong-path"})
	_, err := newNode(t, c).DialTCP(context.Background(), "127.0.0.1", uint16(e.Echo))
	if err == nil || strings.Contains(err.Error(), "secret-wrong-path") {
		t.Fatalf("dial to a wrong path = %v", err)
	}
}

func TestWebSocketAgainstSingBox(t *testing.T) {
	e := fixture(t)
	s := vlesstest.StartSingBoxWS(t)
	peer := xtest.Peer{Echo: e.Echo, Bulk: e.Bulk, UDPEcho: e.UDPEcho, UDPEcho2: e.UDPEcho2}
	for name, c := range map[string]Config{
		"plain":      {UUID: vlesstest.UUID, WebSocket: &transport.WebSocket{Path: s.Path}},
		"tls":        {UUID: vlesstest.UUID, WebSocket: &transport.WebSocket{Path: s.Path}, Security: SecurityTLS, ServerName: vlesstest.ServerName, PinSHA256: s.Pin},
		"early data": {UUID: vlesstest.UUID, WebSocket: &transport.WebSocket{Path: s.Path + "?ed=2048"}},
	} {
		c.Server, c.Port = hostPort(s.VLESS)
		if c.Security == SecurityTLS {
			c.Server, c.Port = hostPort(s.VLESSTLS)
		}
		t.Run(name, func(t *testing.T) { xtest.Smoke(t, newNode(t, c), peer) })
	}
}

// xhttpNode is a node for one of the XHTTP inbounds; kind is plain, h2, h1 (TLS with http/1.1 only) or reality.
func xhttpNode(x *vlesstest.Transports, kind, mode string) Config {
	c := Config{UUID: vlesstest.UUID, XHTTP: &transport.XHTTP{Path: x.XHTTPPath, Mode: mode}}
	switch kind {
	case "plain":
		c.Server, c.Port = hostPort(x.XHTTPPlain)
	case "h2", "h1":
		c.Server, c.Port = hostPort(x.XHTTPTLS)
		c.Security, c.ServerName, c.PinSHA256, c.Fingerprint = SecurityTLS, vlesstest.ServerName, x.Pin, "chrome"
		if kind == "h1" {
			c.ALPN = []string{"http/1.1"}
		}
	case "reality":
		c.Server, c.Port = hostPort(x.XHTTPReality)
		c.Security, c.ServerName, c.Fingerprint = SecurityReality, vlesstest.ServerName, "chrome"
		c.RealityPublicKey, c.RealityShortID, c.KeyExchange = x.PublicKey, vlesstest.ShortID, KeyExchangeKeep
	}
	return c
}

func TestXHTTPAgainstXray(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	for _, kind := range []string{"plain", "h2", "h1", "reality"} {
		for _, mode := range []string{"auto", "packet-up", "stream-up", "stream-one"} {
			// Xray's server cannot read a request body after it has answered over HTTP/1.1: stream-up does not work
			// there at all, and a stream-one request body that ends (a half-close) takes the answer with it.
			h1 := kind == "plain" || kind == "h1"
			if h1 && mode == "stream-up" {
				continue
			}
			t.Run(kind+" "+mode, func(t *testing.T) {
				o := newNode(t, xhttpNode(x, kind, mode))
				t.Run("tcp", func(t *testing.T) {
					if h1 && mode == "stream-one" {
						xtest.TCPWithoutHalfClose(t, o, e)
						return
					}
					xtest.TCP(t, o, e)
				})
				t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
			})
		}
	}
}

// Options that change the wire form (padding in a header, the session in the query, the sequence in a header) are
// understood by a server set the same way and by none other.
func TestXHTTPOptions(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	custom := func(mode string) Config {
		c := xhttpNode(x, "h2", mode)
		c.Server, c.Port = hostPort(x.XHTTPCustom)
		c.XHTTP.XPaddingObfsMode, c.XHTTP.XPaddingKey, c.XHTTP.XPaddingHeader = true, "pk", "X-Pad"
		c.XHTTP.XPaddingPlacement, c.XHTTP.XPaddingMethod, c.XHTTP.XPaddingBytes = "header", "tokenish", "200-300"
		c.XHTTP.SessionPlacement, c.XHTTP.SessionKey, c.XHTTP.SeqPlacement, c.XHTTP.SeqKey = "query", "sid", "header", "X-Sq"
		return c
	}
	for _, mode := range []string{"packet-up", "stream-up"} {
		t.Run("matching options "+mode, func(t *testing.T) { xtest.TCP(t, newNode(t, custom(mode)), e) })
		t.Run("default options are refused "+mode, func(t *testing.T) {
			c := custom(mode)
			c.XHTTP = &transport.XHTTP{Path: x.XHTTPPath, Mode: mode}
			conn, err := newNode(t, c).DialTCP(context.Background(), "127.0.0.1", uint16(e.Echo))
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			_, _ = conn.Write([]byte("hi"))
			if _, err := conn.Read(make([]byte, 2)); err == nil {
				t.Fatal("a server with other padding and session options carried the stream")
			}
		})
	}
	// Plain options the server does not look at.
	for name, mod := range map[string]func(*transport.XHTTP){
		"host and headers": func(h *transport.XHTTP) { h.Host = "front.example.com"; h.Headers = map[string]string{"X-A": "1"} },
		"padding":          func(h *transport.XHTTP) { h.XPaddingBytes = "150-200" },
		"no grpc header":   func(h *transport.XHTTP) { h.NoGRPCHeader = true },
		"small posts":      func(h *transport.XHTTP) { h.ScMaxEachPostBytes, h.ScMinPostsIntervalMs = "20000", "1" },
	} {
		t.Run(name, func(t *testing.T) {
			c := xhttpNode(x, "h2", "packet-up")
			mod(c.XHTTP)
			xtest.TCP(t, newNode(t, c), e)
		})
	}
}

func TestXHTTPLifecycle(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	for _, kind := range []string{"plain", "h2"} {
		t.Run(kind, func(t *testing.T) {
			mk := func(addr string) outbound.Outbound {
				c := xhttpNode(x, kind, "auto")
				c.Server, c.Port = hostPort(addr)
				return newNode(t, c)
			}
			xtest.Lifecycle(t, newNode(t, xhttpNode(x, kind, "packet-up")), e, mk, kind != "plain")
			t.Run("node close ends streams", func(t *testing.T) {
				xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, xhttpNode(x, kind, "stream-up")) }, e)
			})
		})
	}
}

// ResetSession drops the shared connection: streams that run go on, and the next one connects again.
func TestXHTTPResetSessionDropsTheSharedConnection(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	o := newNode(t, xhttpNode(x, "h2", "packet-up"))
	old := xtest.Dial(t, o, e.Echo)
	roundTrip(t, old, "before")
	o.ResetSession()
	roundTrip(t, old, "still") // the stream that ran is not cut
	fresh := xtest.Dial(t, o, e.Echo)
	roundTrip(t, fresh, "after")
	if old.LocalAddr().String() == fresh.LocalAddr().String() {
		t.Errorf("both streams ride on %s: the shared connection was not dropped", old.LocalAddr())
	}
}

// Many streams on one HTTP/2 connection share it: the server sees one connection for all.
func TestXHTTPStreamsShareOneConnection(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	o := newNode(t, xhttpNode(x, "h2", "packet-up"))
	addrs := map[string]bool{}
	for i := 0; i < 8; i++ {
		c := xtest.Dial(t, o, e.Echo)
		roundTrip(t, c, fmt.Sprintf("s%d", i))
		addrs[c.LocalAddr().String()] = true
	}
	if len(addrs) != 1 {
		t.Errorf("8 streams used %d connections: %v", len(addrs), addrs)
	}
}

func TestXHTTPWrongPathEnds(t *testing.T) {
	e := fixture(t)
	x := vlesstest.StartTransports(t, e)
	c := xhttpNode(x, "h2", "packet-up")
	c.XHTTP.Path = "/wrong"
	o := newNode(t, c)
	conn, err := o.DialTCP(context.Background(), "127.0.0.1", uint16(e.Echo))
	if err != nil {
		return // reported on the dial: fine
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = conn.Write([]byte("hi"))
	if _, err := conn.Read(make([]byte, 2)); err == nil {
		t.Fatal("a stream on a wrong path carried data")
	}
}

func TestTransportConfigChecks(t *testing.T) {
	base := Config{Server: "s", Port: 1, UUID: vlesstest.UUID}
	for name, mod := range map[string]func(*Config){
		"both transports":      func(c *Config) { c.WebSocket, c.XHTTP = &transport.WebSocket{}, &transport.XHTTP{} },
		"ws with a flow":       func(c *Config) { c.WebSocket, c.Security, c.Flow = &transport.WebSocket{}, SecurityTLS, FlowVision },
		"xhttp with a flow":    func(c *Config) { c.XHTTP, c.Security, c.Flow = &transport.XHTTP{}, SecurityTLS, FlowVision },
		"ws with reality":      func(c *Config) { c.WebSocket, c.Security = &transport.WebSocket{}, SecurityReality },
		"xhttp bad mode":       func(c *Config) { c.XHTTP = &transport.XHTTP{Mode: "stream-down"} },
		"xhttp bad range":      func(c *Config) { c.XHTTP = &transport.XHTTP{XPaddingBytes: "10-x"} },
		"xhttp zero padding":   func(c *Config) { c.XHTTP = &transport.XHTTP{XPaddingBytes: "0-0"} },
		"xhttp host in header": func(c *Config) { c.XHTTP = &transport.XHTTP{Headers: map[string]string{"Host": "x"}} },
		"xhttp get in stream":  func(c *Config) { c.XHTTP = &transport.XHTTP{Mode: "stream-up", UplinkHTTPMethod: "GET"} },
	} {
		c := base
		mod(&c)
		if o, err := New(c); err == nil {
			_ = o.Close()
			t.Errorf("%s accepted", name)
		}
	}
}

// The error of a failed XHTTP dial holds what went wrong with the connection and none of the request (its path and
// session id are the node's).
func TestXHTTPDialErrorHasNoPath(t *testing.T) {
	l, _ := newDeadPort(t)
	h, p := hostPort(l)
	for _, mode := range []string{"packet-up", "stream-one"} {
		c := Config{Server: h, Port: p, UUID: vlesstest.UUID, XHTTP: &transport.XHTTP{Path: "/secret-path", Mode: mode}}
		_, err := newNode(t, c).DialTCP(context.Background(), "127.0.0.1", 80)
		if err == nil || strings.Contains(err.Error(), "secret-path") {
			t.Fatalf("%s: dial to a dead port = %v", mode, err)
		}
	}
}

func newDeadPort(t *testing.T) (string, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr, nil
}

// A bad XHTTP path is refused when the node is made, and the error does not repeat it.
func TestXHTTPBadPathErrorHasNoSecret(t *testing.T) {
	c := Config{Server: "s", Port: 1, UUID: vlesstest.UUID, XHTTP: &transport.XHTTP{Path: "/secret-token/%"}}
	o, err := New(c)
	if err == nil {
		_ = o.Close()
		t.Fatal("a path that is not a URL was accepted")
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error repeats the path: %v", err)
	}
}
