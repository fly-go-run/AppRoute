package outbound_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// Interop with the owner's server software: a sing-box 1.13.18 Hysteria 2 inbound with Salamander and a declared
// bandwidth (the same server process as the VLESS interop tests).

func singboxHy2Config(e *vlesstest.SingBox) outbound.Hysteria2Config {
	host, port, _ := net.SplitHostPort(e.Hy2)
	var p int
	fmt.Sscan(port, &p)
	return outbound.Hysteria2Config{
		Server: host, Port: uint16(p), Password: e.Hy2Password, ServerName: e.ServerName, PinSHA256: e.Pin,
		Obfs: "salamander", ObfsPassword: e.Hy2Obfs,
		UpBps: 100_000_000 / 8, DownBps: 100_000_000 / 8,
		HandshakeTimeout: 5 * time.Second,
	}
}

func TestSingBoxHysteria2TCPAndUDP(t *testing.T) {
	e := vlesstest.StartSingBox(t)
	o := newNode(t, singboxHy2Config(e))

	// TCP, small and large.
	echoOnce(t, o, e.Echo, 100)
	echoOnce(t, o, e.Echo, 3_000_000)

	// Bulk both ways with the bandwidth set on both sides: it completes, and how fast is logged.
	for _, mode := range []byte{'D', 'U'} {
		c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(e.Bulk))
		if err != nil {
			t.Fatal(err)
		}
		const size = 20 << 20
		hdr := make([]byte, 9)
		hdr[0] = mode
		hdr[5], hdr[6], hdr[7], hdr[8] = 0x01, 0x40, 0x00, 0x00 // 20 MiB = 0x01400000
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		start := time.Now()
		if _, err := c.Write(hdr); err != nil {
			t.Fatal(err)
		}
		if mode == 'D' {
			if n, err := io.CopyN(io.Discard, c, size); err != nil || n != size {
				t.Fatalf("download %d: %v", n, err)
			}
		} else {
			chunk := make([]byte, 64<<10)
			for sent := 0; sent < size; sent += len(chunk) {
				if _, err := c.Write(chunk); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Fatalf("upload ack: %v", err)
			}
		}
		t.Logf("sing-box hysteria2 %c 20 MiB with 100 Mbit/s declared both ways: %.1f Mbit/s", mode, float64(size)*8/1e6/time.Since(start).Seconds())
		_ = c.Close()
	}

	// UDP: two destinations on one association, replies from their sources, a datagram over the MTU.
	pc, err := o.ListenUDP(ctx5(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dsts := []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho}, {IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho2}}
	for i := 0; i < 20; i++ {
		d := dsts[i%2]
		msg := []byte(fmt.Sprintf("datagram %d", i))
		if _, err := pc.WriteTo(msg, d); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 1500)
		n, from, err := pc.ReadFrom(b)
		if err != nil || !bytes.Equal(b[:n], msg) || from.String() != d.String() {
			t.Fatalf("got %q from %v (%v), want %q from %v", b[:n], from, err, msg, d)
		}
	}
	big := make([]byte, 3000)
	_, _ = rand.Read(big)
	if _, err := pc.WriteTo(big, dsts[0]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4000)
	if n, _, err := pc.ReadFrom(b); err != nil || !bytes.Equal(b[:n], big) {
		t.Fatalf("a 3000-byte datagram: n=%d %v", n, err)
	}
	// One socket for the association at the server.
	pc2, err := o.ListenUDP(ctx5(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	who := func(pc net.PacketConn, port int) string {
		if _, err := pc.WriteTo([]byte("who"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := pc.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
	w1, w2, w3 := who(pc, e.UDPWho), who(pc, e.UDPWho2), who(pc2, e.UDPWho)
	t.Logf("sing-box hysteria2 server-side sockets: association 1 %s / %s, association 2 %s", w1, w2, w3)
	if w1 == w3 {
		t.Errorf("two associations share a server-side socket")
	}
}
