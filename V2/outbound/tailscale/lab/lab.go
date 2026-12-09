// Package lab is the test bed of the Tailscale outbound: Tailscale's own test control server, a local DERP and STUN
// server, and a peer node with TCP, UDP and HTTP services. Test-only (nothing in the shipped build imports it): it
// stands in for a real tailnet.
package lab

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// Control is a running test control server with a DERP and STUN server next to it.
type Control struct {
	Srv *testcontrol.Server
	URL string
	// Domain is the tailnet's MagicDNS suffix.
	Domain string
}

// StartControl starts the control server on 127.0.0.1. requireAuth makes new nodes wait for a login link that the
// test completes with Srv.CompleteAuth; authKey, when set, is the only key the server accepts.
func StartControl(t testing.TB, requireAuth bool, authKey string) *Control {
	t.Helper()
	netns.SetEnabled(false)
	derpMap := runDERPAndSTUN(t)
	c := &Control{Domain: "lab-tailnet.ts.net"}
	c.Srv = &testcontrol.Server{
		DERPMap:        derpMap,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: c.Domain,
		RequireAuth:    requireAuth,
		RequireAuthKey: authKey,
		Logf:           logger.Discard,
	}
	c.Srv.HTTPTestServer = httptest.NewUnstartedServer(c.Srv)
	ln, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		c.Srv.HTTPTestServer.Close()
		t.Fatal(err)
	}
	c.Srv.HTTPTestServer.Listener.Close()
	c.Srv.HTTPTestServer.Listener = ln
	c.Srv.HTTPTestServer.Start()
	t.Cleanup(c.Srv.HTTPTestServer.Close)
	c.URL = c.Srv.HTTPTestServer.URL
	return c
}

// Peer is a tsnet node that answers on the tailnet: TCP echo on 7001, UDP echo on 7002 (both address families), HTTP
// "peer-ok" on 80.
type Peer struct {
	Srv *tsnet.Server
	IP  netip.Addr
	IP6 netip.Addr
}

// StartPeer joins the control server as hostname with a throw-away identity.
func StartPeer(t testing.TB, c *Control, hostname, authKey string) *Peer {
	t.Helper()
	s := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), hostname),
		ControlURL: c.URL,
		Hostname:   hostname,
		AuthKey:    authKey,
		Ephemeral:  true,
	}
	t.Cleanup(func() { s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := s.Up(ctx)
	if err != nil {
		t.Fatalf("peer up: %v", err)
	}
	p := &Peer{Srv: s}
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() {
			p.IP = ip
		} else {
			p.IP6 = ip
		}
	}

	tcp, err := s.Listen("tcp", ":7001")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			cn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer cn.Close(); io.Copy(cn, cn) }()
		}
	}()
	for _, ip := range []netip.Addr{p.IP, p.IP6} {
		if !ip.IsValid() {
			continue
		}
		udp, err := s.ListenPacket("udp", netip.AddrPortFrom(ip, 7002).String())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := udp.ReadFrom(buf)
				if err != nil {
					return
				}
				udp.WriteTo(buf[:n], from)
			}
		}()
	}
	web, err := s.Listen("tcp", ":80")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "peer-ok") }))
	return p
}

// LocalListener is a plain TCP listener on loopback that counts connections: if a "tailnet" dial ever reaches it, the
// dial left through a system socket.
type LocalListener struct {
	L     net.Listener
	Count chan struct{}
}

func NewLocalListener(t testing.TB) *LocalListener {
	l, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ll := &LocalListener{L: l, Count: make(chan struct{}, 16)}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			ll.Count <- struct{}{}
			c.Close()
		}
	}()
	return ll
}

// runDERPAndSTUN serves a DERP relay (TLS, a throw-away certificate the clients are told to accept) and a STUN server
// on loopback, and returns the map that points the nodes at them.
func runDERPAndSTUN(t testing.TB) *tailcfg.DERPMap {
	t.Helper()
	const ip = "127.0.0.1"
	d := derpserver.New(key.NewNode(), logger.Discard)
	ln, err := vlesstest.ListenLow("tcp4", ip)
	if err != nil {
		t.Fatal(err)
	}
	httpsrv := httptest.NewUnstartedServer(derpserver.Handler(d))
	httpsrv.Listener.Close()
	httpsrv.Listener = ln
	httpsrv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	httpsrv.StartTLS()
	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, lowSTUNListener{})
	t.Cleanup(func() {
		httpsrv.CloseClientConnections()
		httpsrv.Close()
		d.Close()
		stunCleanup()
	})
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
			Name: "t1", RegionID: 1, HostName: ip, IPv4: ip, IPv6: "none",
			STUNPort: stunAddr.Port, DERPPort: ln.Addr().(*net.TCPAddr).Port, InsecureForTests: true, STUNTestIP: ip,
		}}},
	}}
}

// stuntest asks for :0 internally. Its injectable listener keeps the STUN service
// on loopback below the ephemeral range without changing Tailscale's own sockets.
type lowSTUNListener struct{}

func (lowSTUNListener) ListenPacket(_ context.Context, network, _ string) (net.PacketConn, error) {
	return vlesstest.ListenPacketLow(network, "127.0.0.1")
}
