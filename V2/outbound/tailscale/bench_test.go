package tailscale

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// The cost of this package's guard and wrappers over what tsnet gives directly, on the same node: a UDP echo round trip
// through the raw netstack socket and through ListenUDP, and a new stream through the raw netstack dial and DialTCP.
//
//	go test ./outbound/tailscale -run '^$' -bench . -benchtime 2000x
func benchNode(b *testing.B) (*Node, *lab.Peer) {
	b.Helper()
	c := lab.StartControl(b, false, "")
	peer := lab.StartPeer(b, c, "peer", "")
	n, err := New(Config{Dir: b.TempDir(), Hostname: "approute", ControlURL: c.URL, Ephemeral: true})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { n.Close() })
	if err := n.Start(); err != nil {
		b.Fatal(err)
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if s, has, _ := n.live.get(); has && s.String() == "Running" {
			break
		}
		if time.Now().After(end) {
			b.Fatal("node not running")
		}
	}
	return n, peer
}

func echoUDP(b *testing.B, pc net.PacketConn, dst net.Addr) {
	buf := make([]byte, 1200)
	rb := make([]byte, 2048)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pc.WriteTo(buf, dst); err != nil {
			b.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := pc.ReadFrom(rb); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUDPEchoRaw(b *testing.B) {
	n, peer := benchNode(b)
	srv := n.srv.Load()
	v4, _ := ownAddrs(srv)
	pc, err := listenPacket(srv, v4)
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	echoUDP(b, pc, net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer.IP, 7002)))
}

func BenchmarkUDPEchoListenUDP(b *testing.B) {
	n, peer := benchNode(b)
	pc, err := n.ListenUDP(ctx30Bench())
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	echoUDP(b, pc, net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer.IP, 7002)))
}

// Both families on one association: reads go through the queue.
func BenchmarkUDPEchoListenUDPTwoSockets(b *testing.B) {
	n, peer := benchNode(b)
	pc, err := n.ListenUDP(ctx30Bench())
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	pc.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer.IP6, 7002)))
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	pc.ReadFrom(make([]byte, 8))
	echoUDP(b, pc, net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer.IP, 7002)))
}

func oneStream(b *testing.B, dial func() (net.Conn, error)) {
	rb := make([]byte, 1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := dial()
		if err != nil {
			b.Fatal(err)
		}
		c.Write([]byte("y"))
		if _, err := io.ReadFull(c, rb); err != nil {
			b.Fatal(err)
		}
		c.Close()
	}
}

func BenchmarkNewStreamRaw(b *testing.B) {
	n, peer := benchNode(b)
	srv := n.srv.Load()
	oneStream(b, func() (net.Conn, error) {
		n.opens.add() // as DialTCP does, so Close settles
		return netstackDialTCP(ctx30Bench(), srv, netip.AddrPortFrom(peer.IP, 7001))
	})
}

func BenchmarkNewStreamDialTCP(b *testing.B) {
	n, peer := benchNode(b)
	oneStream(b, func() (net.Conn, error) { return n.DialTCP(ctx30Bench(), peer.IP.String(), 7001) })
}
