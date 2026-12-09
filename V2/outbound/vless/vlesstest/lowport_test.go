package vlesstest

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

// The UDP test servers stay out of the ephemeral range, where the system hands out the outgoing sockets of Xray and
// sing-box (see lowport.go).
func TestUDPServersListenBelowTheEphemeralRange(t *testing.T) {
	for i := 0; i < 50; i++ {
		pc, err := ListenPacketLow("udp4", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if port := pc.LocalAddr().(*net.UDPAddr).Port; port < lowPortFirst || port >= lowPortLast {
			t.Fatalf("port %d outside [%d, %d)", port, lowPortFirst, lowPortLast)
		}
		_ = pc.Close()
	}
	pc, err := ListenPacketLow("udp6", "::1")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = pc.Close()
	reserved := &portReservations{}
	defer reserved.release()
	for _, tcp := range []bool{false, true} {
		if p := reserved.udp(t, tcp); p < lowPortFirst || p >= lowPortLast {
			t.Fatalf("port %d outside [%d, %d)", p, lowPortFirst, lowPortLast)
		}
	}
}

// Six Shadowsocks inbounds share one sing-box configuration. A port must stay
// reserved on both protocols until every inbound has been assigned, not merely
// be free when it is first probed.
func TestServerPortsStayReservedUntilLaunch(t *testing.T) {
	reserved := &portReservations{}
	defer reserved.release()
	ports := []int{reserved.udp(t, true), reserved.udp(t, true)}
	if ports[0] == ports[1] {
		t.Fatalf("two inbounds received port %d", ports[0])
	}
	for _, port := range ports {
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp4", addr)
		if err == nil {
			_ = ln.Close()
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("TCP reservation for %s: %v", addr, err)
		}
		pc, err := net.ListenPacket("udp4", addr)
		if err == nil {
			_ = pc.Close()
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("UDP reservation for %s: %v", addr, err)
		}
	}
	reserved.release()
	for _, port := range ports {
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
	}
}
