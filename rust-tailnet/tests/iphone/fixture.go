//go:build ios && approute_ts_lab

// Test-only control and echo service in the same sandbox as the guest.
// No listener is opened on the LAN. All keys die with this invocation.
package main

import "C"
import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// A c-archive needs a main package; Host.m is the program.
func main() {}

//export PhoneFixture
func PhoneFixture(root *C.char) *C.char {
	netns.SetEnabled(false)
	const loop = "127.0.0.1"
	const auth = "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	d := derpserver.New(key.NewNode(), logger.Discard)
	relay := httptest.NewUnstartedServer(derpserver.Handler(d))
	relay.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	relay.StartTLS()
	service := &testcontrol.Server{
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{Name: "t1", RegionID: 1, HostName: loop, IPv4: loop, IPv6: "none", STUNPort: -1, DERPPort: relay.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true}}},
		}},
		DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "lab-tailnet.ts.net", RequireAuthKey: auth, Logf: logger.Discard,
	}
	service.HTTPTestServer = httptest.NewUnstartedServer(service)
	service.HTTPTestServer.Start()
	server := &tsnet.Server{Dir: filepath.Join(C.GoString(root), "peer"), ControlURL: service.HTTPTestServer.URL, Hostname: "peer", AuthKey: auth, Ephemeral: true, Logf: logger.Discard, UserLogf: logger.Discard}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	status, err := server.Up(ctx)
	if err != nil {
		return nil
	}
	var addr netip.Addr
	for _, ip := range status.TailscaleIPs {
		if ip.Is4() {
			addr = ip
		}
	}
	if !addr.IsValid() {
		return nil
	}
	tcp, err := server.Listen("tcp", ":7001")
	if err != nil {
		return nil
	}
	udp, err := server.ListenPacket("udp", netip.AddrPortFrom(addr, 7002).String())
	if err != nil {
		return nil
	}
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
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
	return C.CString(service.HTTPTestServer.URL + " " + addr.String())
}
