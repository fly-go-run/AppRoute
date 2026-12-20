package outbound

import (
	"context"
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
)

func TestMobileHysteriaIdle(t *testing.T) {
	srv := hy2test.Start(t, hy2test.Options{})
	port := uint16(hy2test.Echo(t))
	o, err := NewHysteria2(Hysteria2Config{Server: "127.0.0.1", Port: uint16(srv.Addr.Port), Password: srv.Password, ServerName: "localhost", PinSHA256: srv.PinSHA256})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	h := o.(*hy2)
	if (h.idleTimeout == time.Minute) != (runtime.GOOS == "android" || runtime.GOOS == "ios") {
		t.Fatal("unexpected platform idle policy")
	}
	h.idleTimeout = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	pc, err := h.ListenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	current := func() *h2session { h.mu.Lock(); defer h.mu.Unlock(); return h.cur }
	first := current()
	time.Sleep(2 * h.idleTimeout)
	if current() != first || first == nil {
		t.Fatal("reaped an active UDP association")
	}
	c, err := h.DialTCP(ctx, "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pc.Close()
	time.Sleep(2 * h.idleTimeout)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "ok" || current() != first {
		t.Fatal("active TCP stream lost", err)
	}
	c.Close()
	for end := time.Now().Add(2 * time.Second); current() != nil && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if current() != nil {
		t.Fatal("idle session retained")
	}
	pc2, err := h.ListenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	if current() == first || srv.Handshakes.Load() < 2 {
		t.Fatal("reconnect did not create a fresh session")
	}
}
