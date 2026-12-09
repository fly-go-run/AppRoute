package tuic

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic/tuictest"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

func TestTCPAgainstSingBox(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	o := newNode(t, cfgFor(s))
	echoOnce(t, o, s.Echo, 100)
	echoOnce(t, o, s.Echo, 3_000_000)
	// A name goes to the server as a name.
	c, err := o.DialTCP(ctx20(t), "localhost", uint16(s.Echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("by name"))
	got := make([]byte, 7)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "by name" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestConcurrentStreamsShareOneSession(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	o := newNode(t, cfgFor(s))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); echoOnce(t, o, s.Echo, 200_000) }()
	}
	wg.Wait()
	if n := len(o.(*node).sessions); n != 1 {
		t.Fatalf("%d sessions", n)
	}
}

func TestWrongPasswordFails(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.Password = "not the password"
	o := newNode(t, cfg)
	c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo))
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		_, _ = c.Write([]byte("hello"))
		_, err = c.Read(make([]byte, 5))
		_ = c.Close()
	}
	if err == nil {
		t.Fatal("a wrong password carried data")
	}
}

func TestUDPNativeAgainstSingBox(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	o := newNode(t, cfgFor(s))
	pc, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	// Two destinations on one association, replies from their own sources.
	for i := 0; i < 10; i++ {
		udpRoundTrip(t, pc, loopback([]int{s.UDPEcho, s.UDPEcho2}[i%2]), []byte("datagram"))
	}
	// A datagram over the path's size is fragmented and reassembled, both ways.
	big := make([]byte, 5000) // loopback's own limit for one UDP datagram is 9216 bytes
	_, _ = rand.Read(big)
	udpRoundTrip(t, pc, loopback(s.UDPEcho), big)
	// Two associations are two sockets at the server.
	pc2, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	buf := make([]byte, 100)
	who := func(pc net.PacketConn) string {
		_, _ = pc.WriteTo([]byte("who"), loopback(s.UDPWho))
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	if a, b, c := who(pc), who(pc), who(pc2); a != b || a == c {
		t.Fatalf("server-side sockets: %s %s / %s", a, b, c)
	}
}

func TestUDPQuicModeAgainstSingBox(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.UDPMode = "quic"
	o := newNode(t, cfg)
	pc, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for i := 0; i < 10; i++ {
		udpRoundTrip(t, pc, loopback([]int{s.UDPEcho, s.UDPEcho2}[i%2]), []byte("over a stream"))
	}
	big := make([]byte, 8000)
	_, _ = rand.Read(big)
	udpRoundTrip(t, pc, loopback(s.UDPEcho), big)
}

func TestMaxUDPPacketForcesFragments(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.MaxUDPPacket = 300
	o := newNode(t, cfg)
	pc, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	big := bytes.Repeat([]byte("0123456789"), 100)
	udpRoundTrip(t, pc, loopback(s.UDPEcho), big)
}

// A configured packet size larger than the connection can carry must not lose every large datagram: the fragments are
// cut again to what the library says fits.
func TestConfiguredPacketSizeLargerThanThePath(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	for name, mod := range map[string]func(*Config){
		"size above the path":  func(c *Config) { c.MaxUDPPacket = 1252; c.DisableMTUDiscovery = true },
		"size far above":       func(c *Config) { c.MaxUDPPacket = 4000 },
		"frame size parameter": func(c *Config) { c.MaxDatagramFrame = 1350 },
		"frame size small":     func(c *Config) { c.MaxDatagramFrame = 600 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := cfgFor(s)
			mod(&cfg)
			o := newNode(t, cfg)
			pc, err := o.ListenUDP(ctx20(t))
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for _, size := range []int{1000, 1400, 2500, 6000} {
				big := make([]byte, size)
				_, _ = rand.Read(big)
				udpRoundTrip(t, pc, loopback(s.UDPEcho), big)
			}
		})
	}
}

func TestMaxDatagramFrameCapsThePayload(t *testing.T) {
	o, err := New(Config{Server: "x", Port: 1, MaxDatagramFrame: 1350, MaxUDPPacket: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if n := o.(*node); n.maxPayload != 1350-packetHeader-19 || n.qcfg.MaxDatagramFrameSize != 1350 {
		t.Errorf("payload cap %d, frame %d", n.maxPayload, n.qcfg.MaxDatagramFrameSize)
	}
	o, _ = New(Config{Server: "x", Port: 1, MaxDatagramFrame: 1350, MaxUDPPacket: 300})
	if n := o.(*node); n.maxPayload != 300 {
		t.Errorf("the smaller configured size wins: %d", n.maxPayload)
	}
	if _, err := New(Config{Server: "x", Port: 1, MaxDatagramFrame: 20}); err == nil {
		t.Error("a frame size with no room for a payload was accepted")
	}
}

func TestResetSessionEndsStreamsAndAssociations(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	o := newNode(t, cfgFor(s))
	c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pc, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, _ = c.Write([]byte("x"))
	_, _ = io.ReadFull(c, make([]byte, 1))

	readErr := make(chan error, 2)
	go func() { _, err := c.Read(make([]byte, 1)); readErr <- err }()
	go func() { _, _, err := pc.ReadFrom(make([]byte, 1)); readErr <- err }()
	time.Sleep(100 * time.Millisecond)
	o.ResetSession()
	for i := 0; i < 2; i++ {
		select {
		case err := <-readErr:
			if err == nil {
				t.Fatal("a read returned no error after the reset")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("ResetSession did not end a blocked read")
		}
	}
	// The next dial connects again.
	echoOnce(t, o, s.Echo, 1000)
	pc2, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	udpRoundTrip(t, pc2, loopback(s.UDPEcho), []byte("again"))
}

func TestCloseEndsEverything(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	o := newNode(t, cfgFor(s))
	c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("x"))
	_, _ = io.ReadFull(c, make([]byte, 1))
	readErr := make(chan error, 2)
	go func() { _, err := c.Read(make([]byte, 1)); readErr <- err }()
	go func() { _, _, err := pc.ReadFrom(make([]byte, 1)); readErr <- err }()
	time.Sleep(100 * time.Millisecond)
	_ = o.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-readErr:
		case <-time.After(3 * time.Second):
			t.Fatal("Close did not end a blocked read")
		}
	}
	if _, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo)); !errors.Is(err, outbound.ErrClosed) {
		t.Fatalf("dial after Close: %v", err)
	}
}

func TestCloseWakesABlockedWrite(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.RecvWindowConn = 64 << 10 // little room in the server's direction too
	o := newNode(t, cfg)
	// The Bulk target never reads in mode 'D', so what we send piles up against flow control.
	c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Bulk))
	if err != nil {
		t.Fatal(err)
	}
	var wrote atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		hdr := append([]byte{'D'}, 0, 0, 0, 0, 0, 0, 0, 1)
		_, _ = c.Write(hdr)
		for {
			n, err := c.Write(buf)
			wrote.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	time.Sleep(500 * time.Millisecond)
	_ = c.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Close did not wake the writer (wrote %d)", wrote.Load())
	}
}

func TestContextEndsAHandshake(t *testing.T) {
	// A UDP port nobody answers on.
	pc, err := vlesstest.ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	cfg := Config{Server: "127.0.0.1", Port: uint16(pc.LocalAddr().(*net.UDPAddr).Port), HandshakeTimeout: 5 * time.Second}
	o := newNode(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := o.DialTCP(ctx, "127.0.0.1", 80); err == nil {
		t.Fatal("dial through a server that never answers succeeded")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the dial took %v", d)
	}
}

func TestStreamsBeyondTheLimitUseAnotherSession(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.MaxOpenStreams = 3
	o := newNode(t, cfg)
	var conns []net.Conn
	for i := 0; i < 7; i++ {
		c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo))
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		_, _ = c.Write([]byte("x"))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(o.(*node).sessions); n != 3 {
		t.Fatalf("%d sessions for 7 streams at 3 per session", n)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	// Slots come back as streams close.
	n := o.(*node)
	n.mu.Lock()
	for _, s := range n.sessions {
		if s.streams != 0 {
			t.Errorf("a session still counts %d streams", s.streams)
		}
	}
	n.mu.Unlock()
}

func TestZeroRTTReconnection(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{ZeroRTT: true})
	cfg := cfgFor(s)
	cfg.ReduceRTT = true
	o := newNode(t, cfg)
	echoOnce(t, o, s.Echo, 1000)
	o.ResetSession()
	// The second connection resumes the first one's session and may send in the first flight.
	echoOnce(t, o, s.Echo, 1000)
	pc, err := o.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpRoundTrip(t, pc, loopback(s.UDPEcho), []byte("after resumption"))
	if st := o.(*node).sessions[0].conn.ConnectionState(); !st.Used0RTT {
		t.Logf("the second connection did not use 0-RTT (server allowed it; the library decides)")
	}
}

func TestBBRAgainstSingBox(t *testing.T) {
	for _, profile := range []string{"", "conservative", "aggressive"} {
		s := tuictest.Start(t, tuictest.Options{Congestion: "bbr"})
		cfg := cfgFor(s)
		cfg.Congestion, cfg.BBRProfile = "bbr", profile
		o := newNode(t, cfg)
		echoOnce(t, o, s.Echo, 3_000_000)
		pc, err := o.ListenUDP(ctx20(t))
		if err != nil {
			t.Fatal(err)
		}
		udpRoundTrip(t, pc, loopback(s.UDPEcho), []byte("with bbr"))
		_ = pc.Close()
		// Bulk both ways: the controller must keep the connection moving.
		for _, mode := range []byte{'D', 'U'} {
			c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Bulk))
			if err != nil {
				t.Fatal(err)
			}
			const size = 20 << 20
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			_, _ = c.Write([]byte{mode, 0, 0, 0, 0, 0x01, 0x40, 0, 0})
			if mode == 'D' {
				if n, err := io.CopyN(io.Discard, c, size); err != nil {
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
			_ = c.Close()
		}
	}
}

func TestBulkSpeed(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	o := newNode(t, cfgFor(s))
	for _, mode := range []byte{'D', 'U'} {
		c, err := o.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Bulk))
		if err != nil {
			t.Fatal(err)
		}
		const size = 20 << 20
		hdr := []byte{mode, 0, 0, 0, 0, 0x01, 0x40, 0, 0}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		start := time.Now()
		_, _ = c.Write(hdr)
		if mode == 'D' {
			if n, err := io.CopyN(io.Discard, c, size); err != nil {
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
		t.Logf("20 MiB %c: %.0f Mbit/s", mode, float64(size)*8/1e6/time.Since(start).Seconds())
		_ = c.Close()
	}
}

func TestCertificateChecks(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.PinSHA256 = ""
	if c, err := newNode(t, cfg).DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo)); err == nil {
		_ = c.Close()
		t.Fatal("a self-signed certificate was accepted without a pin or skip-cert-verify")
	}
	cfg.SkipVerify = true
	echoOnce(t, newNode(t, cfg), s.Echo, 100)
}

func TestDisableSNIStillChecksThePin(t *testing.T) {
	s := tuictest.Start(t, tuictest.Options{})
	cfg := cfgFor(s)
	cfg.DisableSNI = true
	o := newNode(t, cfg)
	echoOnce(t, o, s.Echo, 1000) // no server name sent, the pinned certificate accepted
	cfg.PinSHA256 = "00" + cfg.PinSHA256[2:]
	bad := newNode(t, cfg)
	if c, err := bad.DialTCP(ctx20(t), "127.0.0.1", uint16(s.Echo)); err == nil {
		_ = c.Close()
		t.Fatal("a wrong pin was accepted without a server name")
	}
}

func TestConfigErrors(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no server": {Port: 1}, "no port": {Server: "x"}, "bad ip": {Server: "x", Port: 1, IP: "nope"},
		"bad udp mode": {Server: "x", Port: 1, UDPMode: "stream"}, "bad congestion": {Server: "x", Port: 1, Congestion: "reno"}, "bad bbr profile": {Server: "x", Port: 1, Congestion: "bbr", BBRProfile: "fast"},
		"bad pin": {Server: "x", Port: 1, PinSHA256: "zz"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
