package trojan

import (
	"testing"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xtest"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// V2-R8b: Trojan over WebSocket (always under TLS), against Xray and sing-box.

func wsConfig(addr, pin string, ws transport.WebSocket) Config {
	h, p := xtest.HostPort(addr)
	return Config{Server: h, Port: p, Password: vlesstest.TrojanPassword, UDP: true, ServerName: vlesstest.ServerName, PinSHA256: pin, WebSocket: &ws}
}

func TestWebSocketAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	x := vlesstest.StartTransports(t, e)
	ws := transport.WebSocket{Path: x.WSPath}
	for name, mod := range map[string]func(*Config){
		"pinned":       nil,
		"chrome hello": func(c *Config) { c.Fingerprint = "chrome" },
		// The ALPN of a node is for TCP: a WebSocket upgrade needs http/1.1 whatever it says.
		"alpn h2 and 1.1": func(c *Config) { c.ALPN = []string{"h2", "http/1.1"} },
		"early data": func(c *Config) {
			c.WebSocket = &transport.WebSocket{Path: x.WSPath, MaxEarlyData: 2048, EarlyDataHeader: "Sec-WebSocket-Protocol"}
		},
		"early data in the path": func(c *Config) { c.WebSocket = &transport.WebSocket{Path: x.WSPath + "?ed=2048"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := wsConfig(x.TrojanWSTLS, x.Pin, ws)
			if mod != nil {
				mod(&c)
			}
			o := newNode(t, c)
			t.Run("tcp", func(t *testing.T) { xtest.TCPWithoutHalfClose(t, o, e) })
			t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
			t.Run("close write ends the stream", func(t *testing.T) { xtest.CloseWriteEnds(t, o, e) })
		})
	}
	t.Run("lifecycle", func(t *testing.T) {
		mk := func(addr string) outbound.Outbound { return newNode(t, wsConfig(addr, "", ws)) }
		xtest.Lifecycle(t, newNode(t, wsConfig(x.TrojanWSTLS, x.Pin, ws)), e, mk, true)
		xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, wsConfig(x.TrojanWSTLS, x.Pin, ws)) }, e)
	})
}

func TestWebSocketAgainstSingBox(t *testing.T) {
	e := vlesstest.Start(t)
	s := vlesstest.StartSingBoxWS(t)
	peer := xtest.Peer{Echo: e.Echo, Bulk: e.Bulk, UDPEcho: e.UDPEcho, UDPEcho2: e.UDPEcho2}
	for name, ws := range map[string]transport.WebSocket{
		"plain":      {Path: s.Path},
		"early data": {Path: s.Path + "?ed=2048"},
	} {
		t.Run(name, func(t *testing.T) { xtest.Smoke(t, newNode(t, wsConfig(s.TrojanTLS, s.Pin, ws)), peer) })
	}
}
