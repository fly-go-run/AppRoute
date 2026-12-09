package vlesstest

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"syscall"
	"testing"
)

// UDP test servers listen below the ephemeral port range (macOS: 49152-65535), never on a port the kernel picked.
//
// A server bound to 127.0.0.1:P and an outgoing socket of another process bound to [::]:P (the system gave it P as its
// ephemeral port; a wildcard bind does not conflict with a specific address on macOS) share the port. The server's reply
// to the Xray or sing-box outbound socket is then delivered to the more specific socket, the server itself (an echo that
// answers an echo, endlessly: tens of thousands of datagrams a second) or an inbound (Xray's Shadowsocks inbound, "failed to
// match an user"), and the client's read times out. One in a few hundred datagrams under load was lost that way.
const (
	lowPortFirst = 20000
	lowPortLast  = 30000 // exclusive; below macOS and Linux default ephemeral ranges
)

// ListenPacketLow listens for UDP on host (an IP literal, no brackets) at a random port below the ephemeral range.
func ListenPacketLow(network, host string) (net.PacketConn, error) {
	for try := 0; try < 500; try++ {
		pc, err := net.ListenPacket(network, net.JoinHostPort(host, fmt.Sprint(lowPortFirst+rand.IntN(lowPortLast-lowPortFirst))))
		if err == nil {
			return pc, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			return nil, err
		}
	}
	return nil, errors.New("no UDP port free below the ephemeral range")
}

// portReservations keeps a server's inbounds distinct while its configuration is
// assembled. Release immediately before starting the external server: probing and
// closing each socket separately lets later inbounds pick the same port again.
type portReservations struct {
	sockets []io.Closer
}

func (p *portReservations) tcp(t testing.TB) int {
	t.Helper()
	ln, err := ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	p.sockets = append(p.sockets, ln)
	return ln.Addr().(*net.TCPAddr).Port
}

func (p *portReservations) udp(t testing.TB, withTCP bool) int {
	t.Helper()
	if withTCP {
		ln, pc, err := ListenEchoLow()
		if err != nil {
			t.Fatal(err)
		}
		p.sockets = append(p.sockets, ln, pc)
		return pc.LocalAddr().(*net.UDPAddr).Port
	}
	pc, err := ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	p.sockets = append(p.sockets, pc)
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func (p *portReservations) release() {
	for _, socket := range p.sockets {
		_ = socket.Close()
	}
	p.sockets = nil
}

// ListenLow listens for TCP on host at a random port below the ephemeral range.
func ListenLow(network, host string) (net.Listener, error) {
	for try := 0; try < 500; try++ {
		ln, err := net.Listen(network, net.JoinHostPort(host, fmt.Sprint(lowPortFirst+rand.IntN(lowPortLast-lowPortFirst))))
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			return nil, err
		}
	}
	return nil, errors.New("no TCP port free below the ephemeral range")
}

// ListenEchoLow holds both loopback sockets on the same low port. Keeping the first
// socket open until the second binds avoids releasing and racing for a chosen port.
func ListenEchoLow() (net.Listener, *net.UDPConn, error) {
	for try := 0; try < 500; try++ {
		port := lowPortFirst + rand.IntN(lowPortLast-lowPortFirst)
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				continue
			}
			return nil, nil, err
		}
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			return ln, pc, nil
		}
		_ = ln.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, err
		}
	}
	return nil, nil, errors.New("no TCP/UDP port free below the ephemeral range")
}
