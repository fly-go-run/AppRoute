package tuic

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestTUICDirectIPAddress(t *testing.T) {
	cases := []*net.UDPAddr{
		{IP: net.IPv4(1, 2, 3, 4), Port: 53},
		{IP: net.ParseIP("::ffff:1.2.3.4"), Port: 53},
		{IP: net.ParseIP("2001:db8::1"), Port: 443},
	}
	for _, ua := range cases {
		ap := ua.AddrPort()
		got := newIPAddress(ap.Addr(), ap.Port())
		ip, _ := netip.AddrFromSlice(ua.IP)
		want, err := newAddress(ip.String(), uint16(ua.Port))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%v: got %+v, want %+v", ua, got, want)
		}
	}
	ua := cases[0]
	allocs := testing.AllocsPerRun(1000, func() {
		ap := ua.AddrPort()
		_ = newIPAddress(ap.Addr(), ap.Port())
	})
	if allocs != 0 {
		t.Fatalf("newIPAddress allocated %.2f times per op, want 0", allocs)
	}
}

type mockBufPacketConn struct {
	net.PacketConn
	maxOK      int
	readTries  []int
	writeTries []int
}

func (m *mockBufPacketConn) SetReadBuffer(n int) error {
	m.readTries = append(m.readTries, n)
	if n > m.maxOK {
		return errors.New("too large")
	}
	return nil
}

func (m *mockBufPacketConn) SetWriteBuffer(n int) error {
	m.writeTries = append(m.writeTries, n)
	if n > m.maxOK {
		return errors.New("too large")
	}
	return nil
}

func (m *mockBufPacketConn) SetDeadline(time.Time) error { return nil }

func TestTUICTuneUDPBuffersFallback(t *testing.T) {
	m := &mockBufPacketConn{maxOK: 2 << 20}
	tuneUDPBuffers(m)
	want := []int{4 << 20, 2 << 20}
	if len(m.readTries) != len(want) || m.readTries[0] != want[0] || m.readTries[1] != want[1] {
		t.Fatalf("readTries = %v, want %v", m.readTries, want)
	}
	if len(m.writeTries) != len(want) || m.writeTries[0] != want[0] || m.writeTries[1] != want[1] {
		t.Fatalf("writeTries = %v, want %v", m.writeTries, want)
	}
}
