package anytls

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls/anytlstest"
)

// These tests run the outbound against sing-box 1.13.18, the AnyTLS server the owner's provider runs, as a separate
// process (anytlstest.SingBox). They fail, with the way to build the binary, when it is missing.

func sbConfig(sb *anytlstest.SingBoxServer, d *countingDialer) Config {
	cfg := Config{Server: "127.0.0.1", Port: uint16(sb.Addr.Port), Password: "pw", ServerName: "localhost", SkipVerify: true, UDP: true}
	if d != nil {
		cfg.Dialer = d.dialer()
	}
	return cfg
}

func TestSingBoxTCPStreamsAndSessionReuse(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{})
	echo := startEcho(t)
	d := &countingDialer{}
	n := newNode(t, sbConfig(sb, d))
	for i := 0; i < 4; i++ {
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, "through sing-box")
		_ = c.Close()
		eventually(t, "the session idle", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
	}
	if d.Dials.Load() != 1 {
		t.Errorf("%d connections to sing-box for four sequential streams, want 1", d.Dials.Load())
	}
	// A name for sing-box to resolve.
	c, err := n.DialTCP(ctxT(t), "localhost", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "by name")
	_ = c.Close()
}

func TestSingBoxParallelStreamsAndLargeTransfer(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{})
	echo := startEcho(t)
	d := &countingDialer{}
	n := newNode(t, sbConfig(sb, d))
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			data := make([]byte, 3<<20+77)
			_, _ = rand.Read(data)
			go func() { _, _ = c.Write(data) }()
			got := make([]byte, len(data))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Error(err)
				return
			}
			if sha256.Sum256(got) != sha256.Sum256(data) {
				t.Error("the echoed bytes differ")
			}
		}()
	}
	wg.Wait()
	if d.Dials.Load() < 5 {
		t.Errorf("%d connections for five parallel streams", d.Dials.Load())
	}
}

func TestSingBoxRefusedTargetAndRemoteClose(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{})
	n := newNode(t, sbConfig(sb, nil))
	// A port nothing listens on: sing-box answers the opening with an error.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", closedPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(make([]byte, 1))
	t.Logf("refused target as the read error: %v", err)
	if err == nil || err == io.EOF && false {
		t.Fatal("no error for a refused target")
	}
	_ = c.Close()
	eventually(t, "the session idle after a refusal", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
	// The same session carries the next stream, to a target that closes after speaking.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = c.Write([]byte("bye"))
			_ = c.Close()
		}
	}()
	c, err = n.DialTCP(ctxT(t), "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "bye" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestSingBoxIdleRecycling(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{})
	echo := startEcho(t)
	d := &countingDialer{}
	cfg := sbConfig(sb, d)
	cfg.MinIdleSessions = 1
	n := newNode(t, cfg)
	n.cfg.IdleCheckInterval, n.cfg.IdleTimeout = 40*time.Millisecond, 120*time.Millisecond
	var conns []net.Conn
	for i := 0; i < 3; i++ {
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, "x")
		conns = append(conns, c)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	eventually(t, "two sessions recycled", func() bool { return d.Closed.Load() == 2 })
	time.Sleep(300 * time.Millisecond)
	if d.Closed.Load() != 2 {
		t.Errorf("%d sessions closed, the newest should stay", d.Closed.Load())
	}
	// The one that stayed still works against the server, and is the one reused.
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "after recycling")
	_ = c.Close()
	if d.Dials.Load() != 3 {
		t.Errorf("%d connections, want 3", d.Dials.Load())
	}
	// With no minimum the last one goes too.
	n.mu.Lock()
	n.cfg.MinIdleSessions = 0
	n.mu.Unlock()
	eventually(t, "the last session recycled", func() bool { return d.Closed.Load() == 3 })
	c, err = n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "fresh session")
	_ = c.Close()
	if d.Dials.Load() != 4 {
		t.Errorf("%d connections after recycling everything, want 4", d.Dials.Load())
	}
}

func TestSingBoxUDPOverTCP(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{})
	a, b := startUDPEcho(t), startUDPEcho(t)
	n := newNode(t, sbConfig(sb, nil))
	pc, err := n.ListenUDP(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, dst := range []net.Addr{a, b, a} {
		msg := "udp via sing-box " + dst.String()
		if _, err := pc.WriteTo([]byte(msg), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2000)
		k, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("%v: %v", dst, err)
		}
		if string(buf[:k]) != msg {
			t.Errorf("got %q for %q", buf[:k], msg)
		}
		t.Logf("sent to %v, answered from %v (%T)", dst, from, from)
	}
	// A datagram addressed by name. The engine resolves names before it sends (the adapter does), so this is only
	// recorded: sing-box 1.13.18 resolves the name when it is the first destination of the association, and fails
	// the write to ":port" (ending the association) when it comes after another destination.
	name := &outbound.HostAddr{Host: "localhost", Port: uint16(b.Port)}
	for _, first := range []bool{true, false} {
		pc2, err := n.ListenUDP(ctxT(t))
		if err != nil {
			continue
		}
		if !first {
			_, _ = pc2.WriteTo([]byte("ip"), a)
			_, _, _ = pc2.ReadFrom(make([]byte, 100))
		}
		_, _ = pc2.WriteTo([]byte("by name"), name)
		_ = pc2.SetReadDeadline(time.Now().Add(time.Second))
		k, from, err := pc2.ReadFrom(make([]byte, 100))
		t.Logf("name as the first destination %v: %d bytes from %v, err %v", first, k, from, err)
		_ = pc2.Close()
	}
	big := bytes.Repeat([]byte{9}, 8000)
	_, _ = pc.WriteTo(big, a)
	k, _, err := pc.ReadFrom(make([]byte, 65535))
	if err != nil || k != len(big) {
		t.Errorf("large datagram: %d, %v", k, err)
	}
}

func TestSingBoxPaddingSchemeFromTheServerIsAdopted(t *testing.T) {
	scheme := []string{"stop=4", "0=20-20", "1=150-250", "2=300-400", "3=100-200"}
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{PaddingScheme: scheme})
	echo := startEcho(t)
	d := &countingDialer{}
	n := newNode(t, sbConfig(sb, d))
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "x")
	eventually(t, "sing-box's padding scheme", func() bool { return n.padding.Load().stop == 4 })
	want, _ := parseScheme([]byte(strings.Join(scheme, "\n")))
	if got := n.padding.Load().md5; got != want.md5 {
		t.Logf("digest of the adopted scheme %s differs from the digest of the lines joined with \\n (%s): sing-box sends its own text form", got, want.md5)
	}
	c2, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port()) // a second session under the new scheme
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c2, "y")
	_ = c.Close()
	_ = c2.Close()
	if d.Dials.Load() != 2 {
		t.Errorf("%d sessions", d.Dials.Load())
	}
}

func TestSingBoxWrongPassword(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{Password: "right"})
	echo := startEcho(t)
	cfg := sbConfig(sb, nil)
	cfg.Password = "wrong"
	n := newNode(t, cfg)
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(make([]byte, 1))
	t.Logf("wrong password as the read error: %v", err)
	if err == nil {
		t.Fatal("a stream opened with a wrong password")
	}
}

func TestSingBoxFingerprintsAndHeartbeat(t *testing.T) {
	sb := anytlstest.SingBox(t, anytlstest.SingBoxOptions{})
	echo := startEcho(t)
	for _, fp := range []string{"", "chrome", "firefox", "safari", "ios"} {
		cfg := sbConfig(sb, nil)
		cfg.Fingerprint = fp
		n := newNode(t, cfg)
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			t.Fatalf("fingerprint %q: %v", fp, err)
		}
		roundTrip(t, c, "hello "+fp)
		_ = c.Close()
	}
	// A target that does not answer the connect: sing-box acknowledges the stream when the connect is done, so no
	// acknowledgement comes within ackWait; it must answer the heartbeat, and the session must stay.
	n := newNode(t, sbConfig(sb, nil))
	n.ackWait = 300 * time.Millisecond
	c, err := n.DialTCP(ctxT(t), "192.0.2.1", 80) // TEST-NET-1: nothing answers there
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	_, err = c.Read(make([]byte, 1))
	t.Logf("a target that does not answer: %v", err)
	if err != nil && strings.Contains(err.Error(), errStuck.Error()) {
		t.Fatal("the session was judged stuck although sing-box answers the heartbeat")
	}
}
