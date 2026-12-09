package outbound_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

func cfgFor(s *hy2test.Server) outbound.Hysteria2Config {
	return outbound.Hysteria2Config{
		Server: "127.0.0.1", Port: uint16(s.Addr.Port), Password: s.Password,
		ServerName: "localhost", PinSHA256: s.PinSHA256, HandshakeTimeout: 5 * time.Second,
	}
}

func newNode(t testing.TB, cfg outbound.Hysteria2Config) outbound.Outbound {
	t.Helper()
	o, err := outbound.NewHysteria2(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func ctx5(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func echoOnce(t testing.TB, o outbound.Outbound, port int, size int) {
	t.Helper()
	c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(port))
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
	if !bytes.Equal(got, want) {
		t.Fatal("echo differs")
	}
}

func TestHysteria2TCPEcho(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))
	echoOnce(t, o, echo, 100_000)
	// A name is passed to the server as it is: "localhost" resolves there.
	c, err := o.DialTCP(ctx5(t), "localhost", uint16(echo))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("hi"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hi" {
		t.Fatalf("name target: %q %v", b, err)
	}
	_ = c.Close()
	if n := s.Handshakes.Load(); n != 1 {
		t.Fatalf("handshakes = %d, want one shared session", n)
	}
}

func TestHysteria2UDPEcho(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))
	pc, err := o.ListenUDP(ctx5(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echo}
	for i := 0; i < 20; i++ {
		msg := []byte("datagram " + strconv.Itoa(i))
		if _, err := pc.WriteTo(msg, dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 1500)
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		if string(b[:n]) != string(msg) || from.String() != dst.String() {
			t.Fatalf("got %q from %v", b[:n], from)
		}
	}
	// A larger-than-MTU datagram is fragmented and put together again.
	big := make([]byte, 3000)
	_, _ = rand.Read(big)
	if _, err := pc.WriteTo(big, dst); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4000)
	n, _, err := pc.ReadFrom(b)
	if err != nil || !bytes.Equal(b[:n], big) {
		t.Fatalf("large datagram: n=%d err=%v", n, err)
	}
	// The destination may be a name.
	if _, err := pc.WriteTo([]byte("n"), &outbound.HostAddr{Host: "localhost", Port: uint16(echo)}); err != nil {
		t.Fatal(err)
	}
	if n, _, err = pc.ReadFrom(b); err != nil || string(b[:n]) != "n" {
		t.Fatalf("named destination: %q %v", b[:n], err)
	}
}

func TestHysteria2UDPDeadlineAndClose(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	o := newNode(t, cfgFor(s))
	pc, err := o.ListenUDP(ctx5(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	if _, _, err := pc.ReadFrom(make([]byte, 10)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("deadline ignored")
	}
	// A deadline set while a read waits wakes it.
	_ = pc.SetReadDeadline(time.Time{})
	res := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(make([]byte, 10)); res <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = pc.SetReadDeadline(time.Now())
	select {
	case err := <-res:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("deadline set during a read did not wake it")
	}
	_ = pc.SetReadDeadline(time.Time{})
	go func() { _, _, err := pc.ReadFrom(make([]byte, 10)); res <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = pc.Close()
	select {
	case err := <-res:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not wake the read")
	}
	if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestHysteria2UDPDisabledByServer(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{DisableUDP: true})
	o := newNode(t, cfgFor(s))
	if _, err := o.ListenUDP(ctx5(t)); !errors.Is(err, outbound.ErrUDPUnsupported) {
		t.Fatalf("err = %v, want ErrUDPUnsupported", err)
	}
	// TCP is not affected.
	echoOnce(t, o, hy2test.Echo(t), 1000)
}

func TestHysteria2Salamander(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{Obfs: "salamander", ObfsPassword: "obfs-secret"})
	echo := hy2test.Echo(t)

	cfg := cfgFor(s)
	cfg.Obfs, cfg.ObfsPassword = "salamander", "obfs-secret"
	echoOnce(t, newNode(t, cfg), echo, 50_000)

	for name, bad := range map[string]outbound.Hysteria2Config{
		"no obfs": cfgFor(s),
		"wrong password": func() outbound.Hysteria2Config {
			c := cfgFor(s)
			c.Obfs, c.ObfsPassword = "salamander", "other-secret"
			return c
		}(),
	} {
		bad.HandshakeTimeout = 1500 * time.Millisecond
		o := newNode(t, bad)
		if _, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); err == nil {
			t.Fatalf("%s: connected", name)
		}
	}
}

func TestHysteria2PortHopping(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for two hops (5 s each at least)")
	}
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	ports := hy2test.Forward(t, s.Addr, 4)
	cfg := cfgFor(s)
	cfg.Port = 0
	cfg.Ports = ports
	cfg.HopMin, cfg.HopMax = time.Second, time.Second // raised to the 5 s minimum
	o := newNode(t, cfg)

	pc, err := o.ListenUDP(ctx5(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echo}
	ping := func() {
		t.Helper()
		if _, err := pc.WriteTo([]byte("p"), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 10)
		if _, _, err := pc.ReadFrom(b); err != nil {
			t.Fatalf("after hops: %v", err)
		}
	}
	// One session carries traffic across at least two hops (a new socket and a new server port each time).
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		ping()
		echoOnce(t, o, echo, 2000)
		time.Sleep(500 * time.Millisecond)
	}
	if n := s.Handshakes.Load(); n != 1 {
		t.Fatalf("handshakes = %d: a hop must not start a new session", n)
	}
}

func TestHysteria2WrongPasswordAndPin(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)

	bad := cfgFor(s)
	bad.Password = "nope"
	o := newNode(t, bad)
	if _, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); err == nil {
		t.Fatal("wrong password connected")
	}

	bad = cfgFor(s)
	bad.PinSHA256 = "00" + s.PinSHA256[2:]
	o = newNode(t, bad)
	if _, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); err == nil {
		t.Fatal("wrong pin connected")
	}
	// A pin replaces skip-verify; it does not add to it.
	bad.SkipVerify = true
	o = newNode(t, bad)
	if _, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); err == nil {
		t.Fatal("wrong pin connected with SkipVerify")
	}

	// The same pin with colons and capitals.
	ok := cfgFor(s)
	pin := []byte(s.PinSHA256)
	var colon []byte
	for i := 0; i < len(pin); i += 2 {
		if i > 0 {
			colon = append(colon, ':')
		}
		colon = append(colon, bytes.ToUpper(pin[i:i+2])...)
	}
	ok.PinSHA256 = string(colon)
	echoOnce(t, newNode(t, ok), echo, 100)

	// Without a pin the self-signed certificate is not trusted; SkipVerify accepts it.
	none := cfgFor(s)
	none.PinSHA256 = ""
	o = newNode(t, none)
	if _, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	none.SkipVerify = true
	echoOnce(t, newNode(t, none), echo, 100)
}

func TestHysteria2ResetSession(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))

	c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("a"))
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	o.ResetSession()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(b); err == nil {
		t.Fatal("stream survived a session reset")
	}
	_ = c.Close()
	echoOnce(t, o, echo, 1000)
	if n := s.Handshakes.Load(); n != 2 {
		t.Fatalf("handshakes = %d, want 2 (one before the reset, one after)", n)
	}
}

// A reset during a handshake: the session it builds is on the old network and must not be installed.
func TestHysteria2ResetDuringHandshake(t *testing.T) {
	hole, err := vlesstest.ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	cfg := outbound.Hysteria2Config{Server: "127.0.0.1", Port: uint16(hole.LocalAddr().(*net.UDPAddr).Port), Password: "pw", SkipVerify: true, HandshakeTimeout: 30 * time.Second}
	o := newNode(t, cfg)
	res := make(chan error, 1)
	go func() {
		_, err := o.DialTCP(context.Background(), "127.0.0.1", 9)
		res <- err
	}()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	o.ResetSession()
	// The waiting dial starts a new handshake against the same black hole; end it through its own context instead.
	o.Close()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("dial succeeded against a black hole")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("a closed outbound kept the dial waiting for %v", time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dial not released")
	}
}

func TestHysteria2ConcurrentStreams(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo))
			if err != nil {
				failed.Add(1)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			msg := make([]byte, 20_000)
			_, _ = rand.Read(msg)
			go func() { _, _ = c.Write(msg) }()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := failed.Load(); n != 0 {
		t.Fatalf("%d of 100 streams failed", n)
	}
	if n := s.Handshakes.Load(); n != 1 {
		t.Fatalf("handshakes = %d, want 1 session for 100 streams", n)
	}
}

func TestHysteria2Cancel(t *testing.T) {
	hole, err := vlesstest.ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	cfg := outbound.Hysteria2Config{Server: "127.0.0.1", Port: uint16(hole.LocalAddr().(*net.UDPAddr).Port), Password: "pw", SkipVerify: true, HandshakeTimeout: 30 * time.Second}
	o := newNode(t, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	res := make(chan error, 1)
	go func() { _, err := o.DialTCP(ctx, "127.0.0.1", 9); res <- err }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-res:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not release the dial")
	}
	// A deadline is a deadline.
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := o.DialTCP(ctx, "127.0.0.1", 9); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("deadline ignored")
	}
}

// One dial that gives up does not take the handshake down with it: the next dial joins it.
func TestHysteria2CancelledDialDoesNotCancelTheHandshake(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	var slow atomic.Bool
	slow.Store(true)
	cfg := cfgFor(s)
	cfg.Dialer.ListenPacket = func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
		if slow.Load() {
			time.Sleep(300 * time.Millisecond)
		}
		return net.ListenPacket("udp4", "")
	}
	o := newNode(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := o.DialTCP(ctx, "127.0.0.1", uint16(echo)); err == nil {
		t.Fatal("expected the short dial to give up")
	}
	echoOnce(t, o, echo, 100)
	if n := s.Handshakes.Load(); n != 1 {
		t.Fatalf("handshakes = %d, want the second dial to join the first handshake", n)
	}
}

func TestHysteria2ReconnectsAfterTheServerClosedTheSession(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))
	echoOnce(t, o, echo, 100)
	s.Kick()
	// The next traffic makes the server close the connection; this stream may fail with it.
	if c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); err == nil {
		_, _ = c.Write([]byte("x"))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Read(make([]byte, 1))
		_ = c.Close()
	}
	time.Sleep(300 * time.Millisecond)
	s.Unkick()
	// The session is gone: the next dial notices on its own and connects again; the application sees no error.
	echoOnce(t, o, echo, 1000)
	if n := s.Handshakes.Load(); n != 2 {
		t.Fatalf("handshakes = %d, want 2", n)
	}
}

func TestHysteria2DialerIsUsed(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	var resolved, listened atomic.Int32
	cfg := cfgFor(s)
	cfg.Server = "node.test"
	cfg.Dialer = outbound.Dialer{
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			resolved.Add(1)
			if host != "node.test" {
				t.Errorf("resolved %q", host)
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		ListenPacket: func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
			listened.Add(1)
			if server.Port() != uint16(s.Addr.Port) {
				t.Errorf("server = %v", server)
			}
			return net.ListenPacket("udp4", "")
		},
	}
	echoOnce(t, newNode(t, cfg), echo, 100)
	if resolved.Load() != 1 || listened.Load() != 1 {
		t.Fatalf("resolved %d, listened %d", resolved.Load(), listened.Load())
	}
}

func TestHysteria2ServerAddressesAreTriedInOrder(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	cfg := cfgFor(s)
	cfg.Server = "node.test"
	cfg.HandshakeTimeout = 6 * time.Second
	cfg.Dialer.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		// The first address has no server behind it (a port nobody answers on is only a black hole for UDP).
		return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	cfg.Dialer.ListenPacket = func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "")
	}
	start := time.Now()
	echoOnce(t, newNode(t, cfg), echo, 100)
	if time.Since(start) > 6*time.Second {
		t.Fatalf("second address took %v", time.Since(start))
	}
}

func TestHysteria2Bandwidth(t *testing.T) {
	// Brutal (both speeds known, the server does not ask for BBR) and BBR both carry data.
	for name, o := range map[string]hy2test.Options{"brutal": {}, "bbr": {IgnoreClientBandwidth: true}} {
		s := hy2test.Start(t, o)
		cfg := cfgFor(s)
		cfg.UpBps, cfg.DownBps = 50_000_000/8, 100_000_000/8
		echoOnce(t, newNode(t, cfg), hy2test.Echo(t), 2_000_000)
		_ = name
	}
}

func TestHysteria2ConfigErrors(t *testing.T) {
	for name, c := range map[string]outbound.Hysteria2Config{
		"no server":     {Port: 443},
		"no port":       {Server: "x"},
		"bad pin":       {Server: "x", Port: 1, PinSHA256: "zz"},
		"browser name":  {Server: "x", Port: 1, PinSHA256: "chrome"},
		"short pin":     {Server: "x", Port: 1, PinSHA256: "abcd"},
		"unknown obfs":  {Server: "x", Port: 1, Obfs: "gecko", ObfsPassword: "abcdef"},
		"tiny window":   {Server: "x", Port: 1, MaxConnWindow: 100},
		"short obfs pw": {Server: "x", Port: 1, Obfs: "salamander", ObfsPassword: "abc"},
	} {
		if _, err := outbound.NewHysteria2(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHysteria2Close(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))
	c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo))
	if err != nil {
		t.Fatal(err)
	}
	_ = o.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream survived Close")
	}
	if _, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(echo)); !errors.Is(err, outbound.ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
	if _, err := o.ListenUDP(ctx5(t)); !errors.Is(err, outbound.ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
}

// The upstream client drops a datagram that does not fit its 4096-byte buffer and reports success; here it is an error,
// and the largest one that fits is fragmented and echoed.
func TestHysteria2UDPOversizedDatagramIsAnError(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	echo := hy2test.Echo(t)
	o := newNode(t, cfgFor(s))
	pc, err := o.ListenUDP(ctx5(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echo}
	// 8 bytes of header, 1 of length and the destination text.
	fit := 4096 - (8 + 1 + len(dst.AddrPort().String()))
	for _, size := range []int{4096, 8000, fit + 1} {
		if n, err := pc.WriteTo(make([]byte, size), dst); err == nil || n != 0 || !errors.Is(err, syscall.EMSGSIZE) {
			t.Errorf("%d bytes: n=%d err=%v, want EMSGSIZE", size, n, err)
		}
	}
	big := make([]byte, fit)
	_, _ = rand.Read(big)
	if _, err := pc.WriteTo(big, dst); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 5000)
	n, _, err := pc.ReadFrom(b)
	if err != nil || !bytes.Equal(b[:n], big) {
		t.Fatalf("largest datagram: n=%d err=%v", n, err)
	}
}

// Close ends a Write that is blocked on flow control (the target does not read), so nothing stays behind on the shared
// session.
func TestHysteria2CloseWakesABlockedWrite(t *testing.T) {
	s := hy2test.Start(t, hy2test.Options{})
	o := newNode(t, cfgFor(s))
	l, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { // accepts and never reads
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	c, err := o.DialTCP(ctx5(t), "127.0.0.1", uint16(l.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	var written atomic.Int64
	res := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := c.Write(buf)
			written.Add(int64(n))
			if err != nil {
				res <- err
				return
			}
		}
	}()
	// Blocked: no progress for a while.
	for last, still := int64(-1), 0; still < 5; time.Sleep(200 * time.Millisecond) {
		if now := written.Load(); now == last {
			still++
		} else {
			last, still = now, 0
		}
	}
	select {
	case err := <-res:
		t.Fatalf("write ended before Close: %v", err)
	default:
	}
	_ = c.Close()
	select {
	case <-res:
	case <-time.After(3 * time.Second):
		t.Fatal("Close left the blocked Write running")
	}
}
