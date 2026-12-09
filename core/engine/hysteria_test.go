package engine

import (
	"fmt"
	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
	"sync/atomic"
	"testing"
	"time"
)

func hysteria2Server(t *testing.T) (int, *atomic.Int32) {
	s := hy2test.Start(t, hy2test.Options{DisableUDP: true})
	return s.Addr.Port, &s.Handshakes
}
func hysteria2ServerWith(t *testing.T, handler any) (int, *atomic.Int32) {
	o := hy2test.Options{}
	switch h := handler.(type) {
	case udpRelayHandler:
		o.OnUDP = func() { h.sessions.Add(1) }
	case countedRelay:
		o.OnUDP = func() { h.sessions.Add(1) }
		o.OnTCP = func() { h.tcp.Add(1) }
	default:
		t.Fatal("unsupported fixture handler")
	}
	s := hy2test.Start(t, o)
	return s.Addr.Port, &s.Handshakes
}

// A Hysteria 2 node keeps one QUIC session for all its flows. After a network change that session belongs to the old
// network, so NetworkChanged must close it: the next flow reconnects (a new handshake) and works.
func TestNetworkChangedResetsHysteria2Session(t *testing.T) {
	hyPort, handshakes := hysteria2Server(t)
	echoPort, _ := echoServer(t)
	link := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", hyPort)
	startCoreWithLinks(t, link, "IN-USER,com.example.foo,Hy2\nMATCH,DIRECT")
	shortQuietWindow(t, time.Hour)

	eventuallyEcho(t, echoPort, fooApp, 10*time.Second)
	if n := handshakes.Load(); n != 1 {
		t.Fatalf("%d handshakes after the first flow, want 1", n)
	}
	if err := echoOnce(echoPort, fooApp); err != nil || handshakes.Load() != 1 {
		t.Fatalf("second flow: err %v, %d handshakes; the session should be shared", err, handshakes.Load())
	}

	NetworkChanged(false)
	eventuallyEcho(t, echoPort, fooApp, 10*time.Second)
	if n := handshakes.Load(); n != 2 {
		t.Fatalf("%d handshakes after the network change, want 2 (a new session)", n)
	}
}
