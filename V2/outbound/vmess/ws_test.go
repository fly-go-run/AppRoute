package vmess

import (
	"testing"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xtest"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// V2-R8b: VMess over WebSocket, against Xray and sing-box.

func wsConfig(addr string, tls bool, pin string, ws transport.WebSocket) Config {
	h, p := xtest.HostPort(addr)
	c := Config{Server: h, Port: p, UUID: vlesstest.UUID, UDP: true, WebSocket: &ws}
	if tls {
		c.TLS, c.ServerName, c.PinSHA256 = true, vlesstest.ServerName, pin
	}
	return c
}

func TestWebSocketAgainstXray(t *testing.T) {
	e := vlesstest.Start(t)
	x := vlesstest.StartTransports(t, e)
	ws := transport.WebSocket{Path: x.WSPath}
	early := transport.WebSocket{Path: x.WSPath, MaxEarlyData: 2048, EarlyDataHeader: "Sec-WebSocket-Protocol"}
	for name, c := range map[string]Config{
		"plain":              wsConfig(x.VMessWS, false, "", ws),
		"tls":                wsConfig(x.VMessWSTLS, true, x.Pin, ws),
		"early data":         wsConfig(x.VMessWS, false, "", early),
		"early data and tls": wsConfig(x.VMessWSTLS, true, x.Pin, early),
	} {
		t.Run(name, func(t *testing.T) {
			o := newNode(t, c)
			t.Run("tcp", func(t *testing.T) { xtest.TCPWithoutHalfClose(t, o, e) })
			t.Run("udp", func(t *testing.T) { xtest.UDP(t, o, e) })
			t.Run("close write ends the stream", func(t *testing.T) { xtest.CloseWriteEnds(t, o, e) })
		})
	}
	t.Run("chrome hello", func(t *testing.T) {
		c := wsConfig(x.VMessWSTLS, true, x.Pin, ws)
		c.Fingerprint = "chrome"
		xtest.TCPWithoutHalfClose(t, newNode(t, c), e)
	})
	t.Run("lifecycle", func(t *testing.T) {
		mk := func(addr string) outbound.Outbound { return newNode(t, wsConfig(addr, true, "", ws)) }
		xtest.Lifecycle(t, newNode(t, wsConfig(x.VMessWSTLS, true, x.Pin, ws)), e, mk, true)
		xtest.NodeClosed(t, func() outbound.Outbound { return newNode(t, wsConfig(x.VMessWS, false, "", ws)) }, e)
	})
}

func TestWebSocketAgainstSingBox(t *testing.T) {
	e := vlesstest.Start(t)
	s := vlesstest.StartSingBoxWS(t)
	peer := xtest.Peer{Echo: e.Echo, Bulk: e.Bulk, UDPEcho: e.UDPEcho, UDPEcho2: e.UDPEcho2}
	ws := transport.WebSocket{Path: s.Path}
	for name, c := range map[string]Config{
		"plain":      wsConfig(s.VMess, false, "", ws),
		"tls":        wsConfig(s.VMessTLS, true, s.Pin, ws),
		"early data": wsConfig(s.VMess, false, "", transport.WebSocket{Path: s.Path + "?ed=2048"}),
	} {
		t.Run(name, func(t *testing.T) { xtest.Smoke(t, newNode(t, c), peer) })
	}
}
