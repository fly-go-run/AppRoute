package tuic

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic/tuictest"
)

func cfgFor(s *tuictest.Server) Config {
	return Config{
		Server: "127.0.0.1", Port: uint16(s.Port), UUID: tuictest.UUID, Password: tuictest.Password,
		ServerName: tuictest.ServerName, PinSHA256: s.Pin, HandshakeTimeout: 5 * time.Second,
	}
}

func newNode(t testing.TB, cfg Config) outbound.Outbound {
	t.Helper()
	o, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func ctx20(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func echoOnce(t testing.TB, o outbound.Outbound, port, size int) {
	t.Helper()
	c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	want := make([]byte, size)
	_, _ = rand.Read(want)
	go func() { _, _ = c.Write(want) }()
	got := make([]byte, size)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("byte %d differs", i)
		}
	}
}

func udpRoundTrip(t testing.TB, pc net.PacketConn, to *net.UDPAddr, msg []byte) {
	t.Helper()
	if _, err := pc.WriteTo(msg, to); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 70000)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read (%d bytes sent): %v", len(msg), err)
	}
	if string(buf[:n]) != string(msg) || from.String() != to.String() {
		t.Fatalf("got %d bytes from %v, want %d from %v", n, from, len(msg), to)
	}
}

func loopback(port int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port} }
