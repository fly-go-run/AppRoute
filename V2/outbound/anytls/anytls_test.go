package anytls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls/anytlstest"
)

func TestStreamsEchoAndSessionsAreReused(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	for i := 0; i < 3; i++ {
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, "hello anytls")
		_ = c.Close()
		// The session goes back to the pool when the close has been processed.
		eventually(t, "the session to be idle", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
	}
	if got := srv.Sessions.Load(); got != 1 {
		t.Errorf("%d sessions for three sequential streams, want 1", got)
	}
	if got := srv.Streams.Load(); got != 3 {
		t.Errorf("%d streams, want 3", got)
	}
}

func TestParallelStreamsUseOneSessionEachAndAreReusedAfterwards(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	run := func() {
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
				if err != nil {
					t.Error(err)
					return
				}
				roundTrip(t, c, "ping")
				time.Sleep(50 * time.Millisecond)
				_ = c.Close()
			}()
		}
		wg.Wait()
		eventually(t, "all sessions idle", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == len(n.all) })
	}
	run()
	first := srv.Sessions.Load()
	if first < 2 {
		t.Fatalf("%d sessions for parallel streams", first)
	}
	run()
	if got := srv.Sessions.Load(); got != first {
		t.Errorf("sessions grew from %d to %d: the idle ones were not reused", first, got)
	}
}

func TestLargeTransferBothWays(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	data := make([]byte, 6<<20+123)
	_, _ = rand.Read(data)
	go func() {
		// Odd write sizes, across the frame size.
		for off := 0; off < len(data); {
			k := min(len(data)-off, 100000+off%7919)
			if _, err := c.Write(data[off : off+k]); err != nil {
				t.Error(err)
				return
			}
			off += k
		}
	}()
	got := make([]byte, len(data))
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatal("the echoed bytes differ")
	}
}

func TestSettingsAndPaddingUpdate(t *testing.T) {
	scheme := "stop=3\n0=10-10\n1=200-200\n2=300-300"
	srv := anytlstest.Start(t, anytlstest.Options{Scheme: scheme})
	echo := startEcho(t)
	cfg := testConfig(srv)
	cfg.ClientName = "AppRoute/test"
	n := newNode(t, cfg)
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "x")
	if got := srv.Clients(); len(got) != 1 || got[0] != "AppRoute/test" {
		t.Errorf("clients %q", got)
	}
	if got := srv.MD5s(); len(got) != 1 || got[0] != defaultPadScheme.md5 {
		t.Errorf("md5 %q, want the default scheme's %s", got, defaultPadScheme.md5)
	}
	eventually(t, "the scheme update", func() bool { return n.padding.Load().stop == 3 })
	_ = c.Close()
	// A second session starts with the server's scheme.
	var second []net.Conn
	for i := 0; i < 2; i++ { // the first is reused; the second needs a new session
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			t.Fatal(err)
		}
		second = append(second, c)
	}
	for _, c := range second {
		roundTrip(t, c, "y")
		defer c.Close()
	}
	got := srv.MD5s()
	if len(got) != 2 || got[1] != n.padding.Load().md5 {
		t.Errorf("the new session reported %q, want the server's scheme", got)
	}
}

func TestClientNameDefaultsToEmpty(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, c, "x")
	_ = c.Close()
	if got := srv.Clients(); len(got) != 1 || got[0] != "" {
		t.Errorf("clients %q", got)
	}
}

func TestWrongPasswordFailsOnFirstRead(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{Password: "other"})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		return // also fine: the refusal may be seen at dial time
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v, want the connection to fail", err)
	}
	if srv.BadAuth.Load() != 1 {
		t.Errorf("bad auth count %d", srv.BadAuth.Load())
	}
}

func TestServerRefusalComesOnFirstReadAndSessionStaysUsable(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{RefuseWith: "no route to host"})
	n := newNode(t, testConfig(srv))
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", 9)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(make([]byte, 1))
	if err == nil || !strings.Contains(err.Error(), "no route to host") {
		t.Fatalf("read: %v", err)
	}
	_ = c.Close()
	eventually(t, "the session back in the pool", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
}

func TestAlertEndsTheSession(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{Alert: "too old"})
	var logged []string
	var mu sync.Mutex
	cfg := testConfig(srv)
	cfg.Logf = func(s string) { mu.Lock(); logged = append(logged, s); mu.Unlock() }
	n := newNode(t, cfg)
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", 9)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err = c.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("read: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logged) == 0 || !strings.Contains(logged[0], "too old") {
		t.Errorf("log %q", logged)
	}
}

func TestDialHonoursContextDuringTLSHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never answers the hello
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	n := newNode(t, Config{Server: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port), Password: "pw", SkipVerify: true})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	_, err = n.DialTCP(ctx, "example.com", 80)
	if err == nil || time.Since(began) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(began))
	}
}

func TestHandshakeTimeoutBoundsADialWithNoDeadline(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	n := newNode(t, Config{Server: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port), Password: "pw", SkipVerify: true, HandshakeTimeout: 150 * time.Millisecond})
	began := time.Now()
	if _, err := n.DialTCP(context.Background(), "example.com", 80); err == nil || time.Since(began) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(began))
	}
}

func TestCloseWakesBlockedReaderAndReadDeadlineWorks(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, c, "x")
	_ = c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read with deadline: %v", err)
	}
	_ = c.SetReadDeadline(time.Time{})
	errc := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); errc <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = c.Close()
	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("woken with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("close did not wake the reader")
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Error("write after close succeeded")
	}
}

func TestRemoteCloseGivesEOFAfterTheData(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write([]byte("bye"))
			_ = c.Close()
		}
	}()
	n := newNode(t, testConfig(srv))
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "bye" {
		t.Fatalf("got %q, %v", got, err)
	}
	// The server ended the stream: the session is free for the next one without a Close of ours.
	eventually(t, "the session to be idle", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
}

func TestWriteDeadlineUnblocksAStuckWriteAndTheSessionIsDropped(t *testing.T) {
	// A target that never reads fills the socket buffers; a write with a deadline must come back.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(30 * time.Second)
		}
	}()
	srv := anytlstest.Start(t, anytlstest.Options{})
	n := newNode(t, testConfig(srv))
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	big := make([]byte, 1<<20)
	done := make(chan error, 1)
	_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	go func() {
		for {
			if _, err := c.Write(big); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stuck write never returned")
	}
}

func TestCloseDuringBlockedWriteReturns(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(30 * time.Second)
		}
	}()
	srv := anytlstest.Start(t, anytlstest.Options{})
	n := newNode(t, testConfig(srv))
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	done := make(chan error, 1)
	go func() {
		big := make([]byte, 1<<20)
		for {
			if _, err := c.Write(big); err != nil {
				done <- err
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	closed := make(chan struct{})
	go func() { _ = c.Close(); close(closed) }()
	for _, ch := range []<-chan struct{}{closed} {
		select {
		case <-ch:
		case <-time.After(8 * time.Second):
			t.Fatal("Close blocked behind the stuck write")
		}
	}
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("the blocked write was not woken by Close")
	}
}

func TestResetSessionClosesIdleKeepsBusyStreamAndDoesNotPoolIt(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	d := &countingDialer{}
	cfg := testConfig(srv)
	cfg.Dialer = d.dialer()
	n := newNode(t, cfg)
	busy, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, busy, "busy")
	other, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, other, "other")
	_ = other.Close()
	eventually(t, "one idle session", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
	n.ResetSession()
	eventually(t, "the idle session to close", func() bool { return d.Closed.Load() == 1 })
	roundTrip(t, busy, "still here") // a stream of the old session goes on
	_ = busy.Close()
	eventually(t, "the retired session to close", func() bool { return d.Closed.Load() == 2 })
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "new")
	_ = c.Close()
	if d.Dials.Load() != 3 {
		t.Errorf("%d connections to the server, want 3 (a new one after the reset)", d.Dials.Load())
	}
}

func TestResetSessionEndsADialInProgress(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	n := newNode(t, Config{Server: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port), Password: "pw", SkipVerify: true})
	errc := make(chan error, 1)
	go func() { _, err := n.DialTCP(context.Background(), "example.com", 80); errc <- err }()
	time.Sleep(100 * time.Millisecond)
	n.ResetSession()
	select {
	case err := <-errc:
		if !errors.Is(err, errReset) {
			t.Errorf("err %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the dial survived the reset")
	}
}

func TestCloseEndsStreamsAndRefusesNewDials(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, c, "x")
	_ = n.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read after node close: %v", err)
	}
	if _, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port()); !errors.Is(err, outbound.ErrClosed) {
		t.Errorf("dial after close: %v", err)
	}
}

func TestIdleSessionsAreRecycledKeepingTheNewestMinIdle(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	d := &countingDialer{}
	cfg := testConfig(srv)
	cfg.Dialer = d.dialer()
	cfg.MinIdleSessions = 1
	n := newNode(t, cfg)
	n.cfg.IdleCheckInterval, n.cfg.IdleTimeout = 40*time.Millisecond, 100*time.Millisecond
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
	eventually(t, "two of three sessions recycled", func() bool { return d.Closed.Load() == 2 })
	time.Sleep(300 * time.Millisecond) // the one kept stays, however many checks pass
	if d.Closed.Load() != 2 {
		t.Errorf("%d sessions closed, want the newest to stay", d.Closed.Load())
	}
	n.mu.Lock()
	if len(n.idle) != 1 || n.idle[0].seq != 3 {
		t.Errorf("idle pool %d", len(n.idle))
	}
	n.mu.Unlock()
}

func TestIdleTimerStopsWhenThePoolIsEmpty(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	n.cfg.IdleCheckInterval, n.cfg.IdleTimeout = 30*time.Millisecond, 60*time.Millisecond
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, c, "x")
	_ = c.Close()
	eventually(t, "the pool to empty", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.all) == 0 })
	time.Sleep(100 * time.Millisecond)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.timer != nil {
		t.Error("a check is still scheduled with nothing to check")
	}
}

func TestDisableReuseClosesTheSessionWithTheStream(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	d := &countingDialer{}
	cfg := testConfig(srv)
	cfg.Dialer = d.dialer()
	cfg.DisableReuse = true
	n := newNode(t, cfg)
	for i := 0; i < 2; i++ {
		c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		roundTrip(t, c, "x")
		_ = c.Close()
	}
	eventually(t, "both sessions closed", func() bool { return d.Closed.Load() == 2 })
	if d.Dials.Load() != 2 {
		t.Errorf("%d connections", d.Dials.Load())
	}
}

func TestIdleSessionClosedByTheServerIsNotReused(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	d := &countingDialer{}
	cfg := testConfig(srv)
	cfg.Dialer = d.dialer()
	n := newNode(t, cfg)
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	roundTrip(t, c, "x")
	_ = c.Close()
	eventually(t, "idle", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return len(n.idle) == 1 })
	n.mu.Lock()
	s := n.idle[0]
	n.mu.Unlock()
	_ = s.conn.Close() // as if the server (or a middlebox) had dropped it
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "again")
	_ = c.Close()
	if srv.Sessions.Load() != 2 {
		t.Errorf("%d sessions, want a new one after the old was dropped", srv.Sessions.Load())
	}
}

func TestStuckSessionIsClosedAfterTheHeartbeatGoesUnanswered(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{Stuck: true})
	n := newNode(t, testConfig(srv))
	n.ackWait = 150 * time.Millisecond
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", 9)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	began := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v, want the stuck session to fail the stream", err)
	}
	if d := time.Since(began); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestSlowTargetDoesNotKillTheSession(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{AckDelay: 600 * time.Millisecond})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	n.ackWait = 100 * time.Millisecond
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "slow but alive")
	if srv.Sessions.Load() != 1 {
		t.Errorf("%d sessions", srv.Sessions.Load())
	}
}

func TestV1ServerWorks(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{V1: true})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	n.ackWait = 50 * time.Millisecond // a v1 server never acknowledges: no watchdog
	c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(300 * time.Millisecond)
	roundTrip(t, c, "v1")
}

func TestUDPOverTCPManyDestinationsOneAssociation(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	a, b := startUDPEcho(t), startUDPEcho(t)
	n := newNode(t, testConfig(srv))
	pc, err := n.ListenUDP(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, dst := range []*net.UDPAddr{a, b, a} {
		if _, err := pc.WriteTo([]byte("dgram "+dst.String()), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2000)
		k, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:k]) != "dgram "+dst.String() || from.(*net.UDPAddr).Port != dst.Port {
			t.Errorf("got %q from %v for %v", buf[:k], from, dst)
		}
	}
	// An empty datagram and a large one.
	big := bytes.Repeat([]byte{7}, 8000)
	for _, p := range [][]byte{{}, big} {
		if _, err := pc.WriteTo(p, a); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		k, _, err := pc.ReadFrom(buf)
		if err != nil || k != len(p) {
			t.Fatalf("len %d: got %d, %v", len(p), k, err)
		}
	}
	if srv.Packets.Load() != 5 {
		t.Errorf("%d datagrams reached the server's association", srv.Packets.Load())
	}
}

func TestUDPDisabledAndReadBufferShorterThanDatagram(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	cfg := testConfig(srv)
	cfg.UDP = false
	n := newNode(t, cfg)
	if n.SupportsUDP() {
		t.Error("supports UDP")
	}
	if _, err := n.ListenUDP(ctxT(t)); !errors.Is(err, outbound.ErrUDPUnsupported) {
		t.Errorf("err %v", err)
	}
	n = newNode(t, testConfig(srv))
	echo := startUDPEcho(t)
	pc, _ := n.ListenUDP(ctxT(t))
	defer pc.Close()
	_, _ = pc.WriteTo([]byte("0123456789"), echo)
	_, _ = pc.WriteTo([]byte("next"), echo)
	small := make([]byte, 4)
	k, _, err := pc.ReadFrom(small)
	if err != nil || string(small[:k]) != "0123" {
		t.Fatalf("%q %v", small[:k], err)
	}
	k, _, err = pc.ReadFrom(make([]byte, 100)) // the cut datagram did not take the next one with it
	if err != nil || k != 4 {
		t.Fatalf("next: %d %v", k, err)
	}
}

func TestPinAndVerification(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	dial := func(cfg Config) error {
		n := newNode(t, cfg)
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			return err
		}
		defer c.Close()
		roundTrip(t, c, "tls")
		return nil
	}
	base := testConfig(srv)
	base.SkipVerify = false
	if err := dial(base); err == nil {
		t.Error("a self-signed certificate was accepted")
	}
	pinned := base
	pinned.PinSHA256 = hexOf(srv.CertSHA256[:])
	if err := dial(pinned); err != nil {
		t.Errorf("pinned: %v", err)
	}
	pinned.PinSHA256 = strings.Repeat("00", 32)
	if err := dial(pinned); err == nil {
		t.Error("a wrong pin was accepted")
	}
	skip := testConfig(srv)
	for _, fp := range []string{"chrome", "firefox", "safari", "ios", "random"} {
		skip.Fingerprint = fp
		if err := dial(skip); err != nil {
			t.Errorf("fingerprint %s: %v", fp, err)
		}
	}
	// By IP literal as the server name, with a certificate that has the address.
	ip := base
	ip.ServerName = "127.0.0.1"
	ip.PinSHA256 = ""
	ip.Fingerprint = ""
	if err := dial(ip); err == nil {
		t.Error("self-signed accepted by address")
	}
}

func hexOf(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, hex[c>>4], hex[c&15])
	}
	return string(out)
}

func TestConfigChecks(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no server":   {Port: 443, Password: "p"},
		"no port":     {Server: "h", Password: "p"},
		"no password": {Server: "h", Port: 443},
		"bad pin":     {Server: "h", Port: 443, Password: "p", PinSHA256: "chrome"},
		"bad fp":      {Server: "h", Port: 443, Password: "p", Fingerprint: "netscape"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	n := newNode(t, Config{Server: "h", Port: 443, Password: "p", IdleCheckInterval: 2 * time.Second, IdleTimeout: 5 * time.Second})
	if n.cfg.IdleCheckInterval != 30*time.Second || n.cfg.IdleTimeout != 30*time.Second {
		t.Errorf("small pool timings kept: %v %v", n.cfg.IdleCheckInterval, n.cfg.IdleTimeout)
	}
}

func TestConcurrentDialCloseResetRace(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				c, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
				if err != nil {
					continue
				}
				if (i+j)%3 == 0 {
					_, _ = c.Write([]byte("abc"))
					_ = c.Close()
					continue
				}
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = c.Write([]byte("abc"))
				buf := make([]byte, 3)
				_, _ = io.ReadFull(c, buf)
				_ = c.Close()
				if j == 4 && i%4 == 0 {
					n.ResetSession()
				}
			}
		}(i)
	}
	wg.Wait()
}

// A stream closed while the server is still sending leaves frames in flight; the session goes back to the pool and
// the next stream on it must not see them.
func TestAbortedDownloadDoesNotPoisonTheNextStream(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				junk := bytes.Repeat([]byte{0xEE}, 32<<10)
				for i := 0; i < 400; i++ {
					if _, err := c.Write(junk); err != nil {
						return
					}
				}
			}()
		}
	}()
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	for round := 0; round < 5; round++ {
		c, err := n.DialTCP(ctxT(t), "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadFull(c, make([]byte, 10))
		_ = c.Close()
		e, err := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, e, "clean")
		_ = e.Close()
	}
	if srv.Sessions.Load() > 3 {
		t.Errorf("%d sessions: the aborted ones were not reused", srv.Sessions.Load())
	}
}

func TestEmptyWriteAndDoubleClose(t *testing.T) {
	srv := anytlstest.Start(t, anytlstest.Options{})
	echo := startEcho(t)
	n := newNode(t, testConfig(srv))
	c, _ := n.DialTCP(ctxT(t), "127.0.0.1", echo.port())
	if k, err := c.Write(nil); k != 0 || err != nil {
		t.Errorf("empty write: %d %v", k, err)
	}
	roundTrip(t, c, "x")
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	if err := c.Close(); err != nil {
		t.Errorf("second close: %v", err)
	}
}

// A reader that never lets the queue empty must not make the queue's slice grow with the bytes transferred.
func TestReceiveQueueStaysBoundedWhenItNeverDrains(t *testing.T) {
	st := newStream(&session{done: make(chan struct{})}, 1)
	buf := make([]byte, 100)
	st.push(getBuf(100))
	for i := 0; i < 200000; i++ {
		st.push(getBuf(100))
		if n, err := st.Read(buf); n != 100 || err != nil {
			t.Fatalf("read %d %v", n, err)
		}
	}
	if c := cap(st.q); c > 64 {
		t.Errorf("queue capacity %d after a long transfer, want it bounded", c)
	}
}
