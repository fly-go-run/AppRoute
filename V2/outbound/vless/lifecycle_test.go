package vless

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// A server that speaks first (SSH, SMTP) is read before anything is written: the read sends the request after the
// grace period for a first write, and the banner arrives.
func TestServerSpeaksFirst(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Banner)
			start := time.Now()
			got := make([]byte, len("banner\n"))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "banner\n" {
				t.Fatalf("banner = %q, %v", got, err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("the banner took %v", d)
			}
			roundTrip(t, c, "after")
		})
	}
}

// An empty first write starts the stream (the engine does this for a connection whose client has sent nothing yet), so a
// server that speaks first is heard at once, not after the grace period. NeedHandshake tells the engine to do it.
func TestEmptyFirstWriteStartsTheStream(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Banner)
			f := c.(*flow)
			if !f.NeedHandshake() {
				t.Fatal("NeedHandshake is false before the first write")
			}
			start := time.Now()
			if n, err := c.Write(nil); n != 0 || err != nil {
				t.Fatalf("empty write: %d, %v", n, err)
			}
			if f.NeedHandshake() {
				t.Fatal("NeedHandshake after the first write")
			}
			got := make([]byte, len("banner\n"))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "banner\n" {
				t.Fatalf("banner = %q, %v", got, err)
			}
			if k != kindTCP && time.Since(start) > firstWriteWait/2 {
				t.Fatalf("the banner took %v after an empty write", time.Since(start))
			}
			roundTrip(t, c, "after")
		})
	}
}

// The first write carries the request: the target sees the data of a client that writes first with no delay.
func TestWriteFirstHasNoGracePeriod(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Echo)
			start := time.Now()
			roundTrip(t, c, "now")
			if d := time.Since(start); d > firstWriteWait/2 {
				t.Fatalf("write-first round trip took %v", d)
			}
		})
	}
}

// CloseWrite ends the uplink and leaves the downlink open: the answer to a request that was followed by a half-close
// arrives. (Xray does not pass the half-close on to the target; it ends the stream a second after the uplink ended, so
// the target here answers within that second.)
func TestHalfClose(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Delayed)
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatalf("CloseWrite: %v", err)
			}
			got := make([]byte, 5)
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "reply" {
				t.Fatalf("answer after half-close = %q, %v", got, err)
			}
		})
	}
}

// hidingConn is a connection that cannot half-close, like the stream of a chain entry.
type hidingConn struct{ c net.Conn }

func (h hidingConn) Read(p []byte) (int, error)         { return h.c.Read(p) }
func (h hidingConn) Write(p []byte) (int, error)        { return h.c.Write(p) }
func (h hidingConn) Close() error                       { return h.c.Close() }
func (h hidingConn) LocalAddr() net.Addr                { return h.c.LocalAddr() }
func (h hidingConn) RemoteAddr() net.Addr               { return h.c.RemoteAddr() }
func (h hidingConn) SetDeadline(t time.Time) error      { return h.c.SetDeadline(t) }
func (h hidingConn) SetReadDeadline(t time.Time) error  { return h.c.SetReadDeadline(t) }
func (h hidingConn) SetWriteDeadline(t time.Time) error { return h.c.SetWriteDeadline(t) }

// Over a connection that cannot half-close, CloseWrite ends the stream (as a relay does for a connection without it),
// so a flow whose app has gone does not stay open.
func TestCloseWriteWithoutHalfCloseSupportEndsTheStream(t *testing.T) {
	e := fixture(t)
	cfg := nodeConfig(e, kindTCP)
	cfg.Dialer = outbound.Dialer{DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return hidingConn{c}, err
	}}
	c := dial(t, newNode(t, cfg), e.Echo)
	roundTrip(t, c, "x")
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the stream is still open")
	}
}

// A dial that never completes ends with its context, in the time the context says, and with an error that tells why.
func TestCancelDuringDial(t *testing.T) {
	e := fixture(t)
	stuck := func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	for _, k := range allKinds {
		t.Run(k.String()+"/connect", func(t *testing.T) {
			cfg := nodeConfig(e, k)
			cfg.Dialer = outbound.Dialer{DialTCP: stuck}
			o := newNode(t, cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := o.DialTCP(ctx, "127.0.0.1", 80)
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
				t.Fatalf("stuck connect: %v after %v", err, time.Since(start))
			}
		})
	}
	// The server accepts and never answers the TLS / Reality handshake.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var held sync.Map
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held.Store(c, struct{}{})
		}
	}()
	defer held.Range(func(k, _ any) bool { _ = k.(net.Conn).Close(); return true })
	for _, k := range []nodeKind{kindRealityVision, kindTLSVision} {
		t.Run(k.String()+"/handshake", func(t *testing.T) {
			cfg := nodeConfig(e, k)
			cfg.Server, cfg.Port = hostPort(l.Addr().String())
			o := newNode(t, cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := o.DialTCP(ctx, "127.0.0.1", 80)
			if err == nil || time.Since(start) > time.Second {
				t.Fatalf("silent server: %v after %v", err, time.Since(start))
			}
			// With no deadline from the caller the node's own handshake timeout applies.
			cfg.HandshakeTimeout = 300 * time.Millisecond
			o2 := newNode(t, cfg)
			start = time.Now()
			if _, err = o2.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || time.Since(start) > time.Second {
				t.Fatalf("silent server, node timeout: %v after %v", err, time.Since(start))
			}
		})
	}
}

// A refused connection is an immediate error, not a retry loop (Xray's own dialer retries five times with a back-off).
func TestDialFailureIsImmediate(t *testing.T) {
	e := fixture(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	for _, k := range allKinds {
		cfg := nodeConfig(e, k)
		cfg.Server, cfg.Port = hostPort(addr)
		o := newNode(t, cfg)
		start := time.Now()
		if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || time.Since(start) > 500*time.Millisecond {
			t.Fatalf("%v: refused dial gave %v after %v", k, err, time.Since(start))
		}
	}
}

// The context of a dial ends with the dial: the stream it returned goes on, also when the context was cancelled.
func TestStreamOutlivesDialContext(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			o := newNode(t, nodeConfig(e, k))
			ctx, cancel := context.WithCancel(context.Background())
			c, err := o.DialTCP(ctx, "127.0.0.1", uint16(e.Echo))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			cancel()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			roundTrip(t, c, "one")
			time.Sleep(100 * time.Millisecond)
			roundTrip(t, c, "two")
		})
	}
}

// Close wakes a read and a write that are blocked, whatever state the flow is in.
func TestCloseWakesBlockedReadAndWrite(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String()+"/read", func(t *testing.T) {
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Echo)
			roundTrip(t, c, "warm")
			errc := make(chan error, 1)
			go func() { _, err := c.Read(make([]byte, 10)); errc <- err }()
			time.Sleep(100 * time.Millisecond)
			_ = c.Close()
			select {
			case err := <-errc:
				if err == nil {
					t.Fatal("read returned data")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not wake the read")
			}
		})
		t.Run(k.String()+"/read before the first write", func(t *testing.T) {
			// The read is still in its grace period for a first write.
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Echo)
			errc := make(chan error, 1)
			go func() { _, err := c.Read(make([]byte, 10)); errc <- err }()
			time.Sleep(50 * time.Millisecond)
			_ = c.Close()
			select {
			case err := <-errc:
				if err == nil {
					t.Fatal("read returned data")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not wake the read in its grace period")
			}
		})
		t.Run(k.String()+"/write", func(t *testing.T) {
			// Bulk reads nothing after its request: the upload fills every buffer on the way and the write blocks.
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Bulk)
			hdr := make([]byte, 9)
			hdr[0] = 'D' // a download request: the target never reads the upload
			if _, err := c.Write(hdr); err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Time{})
			errc := make(chan error, 1)
			go func() {
				chunk := make([]byte, 1<<20)
				for {
					if _, err := c.Write(chunk); err != nil {
						errc <- err
						return
					}
				}
			}()
			time.Sleep(500 * time.Millisecond)
			_ = c.Close()
			select {
			case <-errc:
			case <-time.After(3 * time.Second):
				t.Fatal("Close did not wake the write")
			}
		})
	}
}

// ResetSession ends the dials in progress; established streams stay. Close ends everything and refuses new dials.
func TestResetAndClose(t *testing.T) {
	e := fixture(t)
	stuck := func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	cfg := nodeConfig(e, kindRealityVision)
	cfg.Dialer = outbound.Dialer{DialTCP: stuck}
	o, _ := New(cfg)
	errc := make(chan error, 1)
	go func() { _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); errc <- err }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	o.ResetSession()
	select {
	case err := <-errc:
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("reset: %v after %v", err, time.Since(start))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ResetSession did not end the dial")
	}
	// The node works after a reset.
	good := newNode(t, nodeConfig(e, kindRealityVision))
	c := dial(t, good, e.Echo)
	roundTrip(t, c, "before")
	good.ResetSession()
	roundTrip(t, c, "an established stream stays")
	roundTrip(t, dial(t, good, e.Echo), "and new ones connect")

	_ = good.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); err == nil {
		if _, err = c.Read(make([]byte, 1)); err == nil {
			t.Fatal("a stream of a closed node still works")
		}
	}
	if _, err := good.DialTCP(context.Background(), "127.0.0.1", uint16(e.Echo)); !errors.Is(err, outbound.ErrClosed) {
		t.Fatalf("dial after Close: %v", err)
	}
	_ = o.Close()
}

// 16 streams at once (run with -race): no stream sees another's bytes, and the Vision bookkeeping is race-free while
// reads and writes overlap.
func TestConcurrentStreams(t *testing.T) {
	e := fixture(t)
	for _, k := range []nodeKind{kindRealityVision, kindTLSVision, kindRealityPlain, kindTCP} {
		t.Run(k.String(), func(t *testing.T) {
			o := newNode(t, nodeConfig(e, k))
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var c net.Conn
					if i%2 == 0 {
						c = dial(t, o, e.Echo)
					} else {
						c = innerTLS(t, dial(t, o, e.EchoTLS))
					}
					msg := bytes.Repeat([]byte(fmt.Sprintf("stream-%02d|", i)), 5000) // 55 kB, larger than one record
					werr := make(chan error, 1)
					go func() { _, err := c.Write(msg); werr <- err }()
					got := make([]byte, len(msg))
					if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
						t.Errorf("stream %d: echo mismatch (%v)", i, err)
					}
					if err := <-werr; err != nil {
						t.Errorf("stream %d: write: %v", i, err)
					}
				}()
			}
			wg.Wait()
		})
	}
}

// ownGoroutines counts the goroutines that run the node's code or the libraries under it. The targets of the fixture
// live in this process too and have a goroutine per connection; those are not counted.
func ownGoroutines() int {
	var b bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&b, 2)
	n := 0
	for _, g := range strings.Split(b.String(), "\n\n") {
		if strings.Contains(g, "xtls/xray-core") || strings.Contains(g, "refraction-networking/utls") ||
			strings.Contains(g, "vless.(*flow)") || strings.Contains(g, "vless.(*node)") {
			n++
		}
	}
	return n
}

// Idle connections cost no goroutine of the node's own, and closing them returns everything.
func TestNoGoroutinesPerConnection(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			o := newNode(t, nodeConfig(e, k))
			roundTrip(t, dial(t, o, e.Echo), "warm")
			time.Sleep(100 * time.Millisecond)
			base := ownGoroutines()
			var conns []net.Conn
			for i := 0; i < 50; i++ {
				c := dial(t, o, e.Echo)
				roundTrip(t, c, "x")
				conns = append(conns, c)
			}
			time.Sleep(100 * time.Millisecond)
			if got := ownGoroutines(); got > base {
				t.Fatalf("%d goroutines with 50 idle connections, %d before", got, base)
			}
			for _, c := range conns {
				_ = c.Close()
			}
			time.Sleep(100 * time.Millisecond)
			if got := ownGoroutines(); got > base {
				t.Fatalf("%d goroutines after closing them, %d before", got, base)
			}
		})
	}
}

// A read deadline ends a blocked read in every state of the flow: before the request, in Vision's padding phase, and
// after the downlink has switched to the socket (where the read no longer goes through the TLS connection).
func TestReadDeadlineInEveryState(t *testing.T) {
	e := fixture(t)
	expect := func(t *testing.T, c net.Conn, what string) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		start := time.Now()
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > 2*time.Second {
			t.Fatalf("%s: read gave %v after %v, want a timeout", what, err, time.Since(start))
		}
	}
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			c := dial(t, newNode(t, nodeConfig(e, k)), e.Echo)
			roundTrip(t, c, "x")
			expect(t, c, "idle after the first round trip")
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			roundTrip(t, c, "still works") // a timeout does not poison the stream
		})
	}
	for _, k := range []nodeKind{kindRealityVision, kindTLSVision} {
		t.Run(k.String()+"/after the switch", func(t *testing.T) {
			for try := 0; ; try++ {
				if try == 10 {
					t.Fatal("the downlink did not switch to the socket in 10 tries")
				}
				c := dial(t, newNode(t, nodeConfig(e, k)), e.EchoTLS)
				f := c.(*flow)
				tc := innerTLS(t, c)
				roundTrip(t, tc, strings.Repeat("p", 20_000))
				if !f.downRaw {
					_ = c.Close()
					continue
				}
				_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				start := time.Now()
				_, err := tc.Read(make([]byte, 1))
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > 2*time.Second {
					t.Fatalf("after the switch: read gave %v after %v, want a timeout", err, time.Since(start))
				}
				return
			}
		})
	}
}
