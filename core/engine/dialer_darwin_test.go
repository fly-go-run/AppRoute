//go:build darwin

package engine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// A listen socket with an interface set is bound to it, in its own family: the wildcard address it is made with is not a
// destination that the dial-side check would skip.
func TestListenBindsTheInterface(t *testing.T) {
	ifc, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("no lo0")
	}
	s := &netSockets{iface: "lo0"}
	for network, level := range map[string][2]int{"udp4": {unix.IPPROTO_IP, unix.IP_BOUND_IF}, "udp6": {unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF}} {
		pc, err := s.listen(context.Background(), network)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		rc, err := pc.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var gerr error
		if err := rc.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), level[0], level[1]) }); err != nil || gerr != nil {
			t.Fatalf("%s: getsockopt %v %v", network, err, gerr)
		}
		_ = pc.Close()
		if got != ifc.Index {
			t.Errorf("%s: bound to interface %d, want lo0 (%d)", network, got, ifc.Index)
		}
	}
}

// Outgoing TCP sockets carry Surge's keepalive (60 s idle, 2 s interval, 3 probes), set on the socket itself.
func TestDialSetsTheKeepAlive(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	c, err := (&netSockets{}).dialOne(context.Background(), netip.MustParseAddrPort(l.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]int{
		"SO_KEEPALIVE":  {unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1},
		"TCP_KEEPALIVE": {unix.IPPROTO_TCP, unix.TCP_KEEPALIVE, 60},
		"TCP_KEEPINTVL": {unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 2},
		"TCP_KEEPCNT":   {unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3},
	}
	for name, w := range want {
		var got int
		var gerr error
		if err := rc.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), w[0], w[1]) }); err != nil || gerr != nil {
			t.Fatalf("%s: %v %v", name, err, gerr)
		}
		if (name == "SO_KEEPALIVE" && got == 0) || (name != "SO_KEEPALIVE" && got != w[2]) {
			t.Errorf("%s = %d, want %d", name, got, w[2])
		}
	}
}
