package dispatch

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

func TestRelayFrameCoversShadowsocksAEADMaxChunk(t *testing.T) {
	const ssAEADMaxNeed = 0x3FFF + 16 // maxChunkAEAD + AEAD tag overhead
	if relayFrame < ssAEADMaxNeed {
		t.Fatalf("relayFrame = %d < %d (Shadowsocks AEAD max chunk + overhead)", relayFrame, ssAEADMaxNeed)
	}
}

type writeRecorderConn struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (w *writeRecorderConn) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, len(p))
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func TestRelayFlushesPeekConnInOneWrite(t *testing.T) {
	appClient, appCore := net.Pipe()
	remCore, remPeer := net.Pipe()
	defer appClient.Close()
	defer remPeer.Close()

	// Pre-buffer 2400 bytes (> relayFirst = 2048, like a post-quantum ML-KEM ClientHello) in peekConn.
	payload := bytes.Repeat([]byte("A"), 2400)
	go func() {
		_, _ = appClient.Write(payload)
		_ = appClient.Close()
	}()
	pc := newPeekConn(appCore)
	if err := pc.fill(len(payload)); err != nil {
		t.Fatalf("fill: %v", err)
	}

	rec := &writeRecorderConn{Conn: remCore}
	gotCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(remPeer)
		gotCh <- b
	}()

	s := &session{app: pc, remote: rec, tr: nopTracker{}}
	s.run()

	got := <-gotCh
	if !bytes.Equal(got, payload) {
		t.Fatalf("received %d bytes, want %d", len(got), len(payload))
	}
	if !pc.drained.Load() {
		t.Fatal("expected peekConn to be marked drained after flush")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.writes) != 1 || rec.writes[0] != len(payload) {
		t.Fatalf("expected 1 write of %d bytes, got writes=%v", len(payload), rec.writes)
	}
}

type deadlineSpyConn struct {
	net.Conn
	readDeadlines atomic.Int32
}

func (c *deadlineSpyConn) SetReadDeadline(t time.Time) error {
	c.readDeadlines.Add(1)
	return c.Conn.SetReadDeadline(t)
}

type rejectExit struct{ fakeExit }

func (*rejectExit) Kind() exit.Kind { return exit.KindReject }

// TestDirectAndRejectSkipBackgroundPeek verifies DIRECT and REJECT flows do not spawn a background peek goroutine
// or invoke SetReadDeadline on the app connection.
func TestDirectAndRejectSkipBackgroundPeek(t *testing.T) {
	for _, tc := range []struct {
		name      string
		exit      Exit
		wantPeeks bool
	}{
		{
			name: "direct",
			exit: &fakeExit{name: "DIRECT", direct: true, dial: func(context.Context, *Dial) (DialResult, error) {
				c1, c2 := net.Pipe()
				go func() {
					_, _ = io.Copy(c2, c2)
					_ = c2.Close()
				}()
				return DialResult{Conn: c1, Chain: []string{"DIRECT"}}, nil
			}},
			wantPeeks: false,
		},
		{
			name: "reject",
			exit: &rejectExit{fakeExit{name: "REJECT", dial: func(context.Context, *Dial) (DialResult, error) {
				return DialResult{}, &DialError{Kind: KindRejected, Final: true}
			}}},
			wantPeeks: false,
		},
		{
			name: "proxy",
			exit: &fakeExit{name: "PROXY", dial: func(context.Context, *Dial) (DialResult, error) {
				c1, c2 := net.Pipe()
				go func() {
					_, _ = io.Copy(c2, c2)
					_ = c2.Close()
				}()
				return DialResult{Conn: c1, Chain: []string{"PROXY"}}, nil
			}},
			wantPeeks: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			src.cfg.Store(&fakeConfig{
				exits: map[string]Exit{tc.exit.Name(): tc.exit},
				rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: tc.exit.Name()}, match: func(*rule.Meta) bool { return true }}},
			})
			d := New(Options{Source: src})
			app, core := net.Pipe()
			spy := &deadlineSpyConn{Conn: core}
			done := make(chan struct{})
			go func() {
				d.Serve(&Flow{Conn: spy, Meta: defaultMeta("example.com", 443)})
				close(done)
			}()
			if tc.name != "reject" {
				_, _ = app.Write([]byte("hi"))
				buf := make([]byte, 2)
				if _, err := io.ReadFull(app, buf); err != nil || string(buf) != "hi" {
					t.Fatalf("echo = %q, %v", buf, err)
				}
			}
			_ = app.Close()
			<-done
			got := spy.readDeadlines.Load()
			if tc.wantPeeks && got == 0 {
				t.Fatalf("proxy flow expected SetReadDeadline from startPeek, got 0")
			}
			if !tc.wantPeeks && got != 0 {
				t.Fatalf("%s flow should not start background peek, got %d SetReadDeadline calls", tc.name, got)
			}
		})
	}
}

func TestUDPAddrNormEquivalence(t *testing.T) {
	v4 := UDPAddr{IP: netip.MustParseAddr("1.2.3.4"), Port: 53}
	mapped := UDPAddr{IP: netip.MustParseAddr("::ffff:1.2.3.4"), Port: 53}
	withHost := UDPAddr{Host: "dns.example", IP: netip.MustParseAddr("1.2.3.4"), Port: 53}
	if v4.norm() != mapped.norm() {
		t.Fatalf("v4 %+v != mapped %+v", v4.norm(), mapped.norm())
	}
	if v4.norm() != withHost.norm() {
		t.Fatalf("v4 %+v != withHost %+v", v4.norm(), withHost.norm())
	}

	z1 := UDPAddr{IP: netip.MustParseAddr("fe80::1"), Zone: "en0", Port: 5353}
	z2 := UDPAddr{IP: netip.MustParseAddr("fe80::1%en0"), Port: 5353}
	if z1.norm() != z2.norm() {
		t.Fatalf("z1 %+v != z2 %+v", z1.norm(), z2.norm())
	}
}

type countingDeadlineUDPConn struct {
	*fakeUDPConn
	dlCalls atomic.Int32
}

func (c *countingDeadlineUDPConn) SetReadDeadline(t time.Time) error {
	c.dlCalls.Add(1)
	return c.fakeUDPConn.SetReadDeadline(t)
}

func TestUDPReadLoopThrottlesSetReadDeadline(t *testing.T) {
	conn := &countingDeadlineUDPConn{fakeUDPConn: newFakeUDPConn()}
	conn.in = make(chan fakeDatagram, 128)
	ex := &fakeUDPExit{name: "DIRECT", kind: LeafDirect, listen: func(context.Context, *Dial) (UDPDialResult, error) {
		return UDPDialResult{Conn: conn, Chain: []string{"DIRECT"}, Direct: true}, nil
	}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{
		exits: map[string]Exit{"DIRECT": ex},
		rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: "DIRECT"}, match: func(*rule.Meta) bool { return true }}},
	})
	d := New(Options{
		Source: src,
		UDP: UDPConfig{Params: func() UDPParams {
			return UDPParams{AssocTimeout: 60 * time.Second, FailedTTL: time.Second, DialTimeout: time.Second, ResolveTimeout: time.Second, QUICPort: 443}
		}},
	})
	var received atomic.Int32
	allDone := make(chan struct{})
	const total = 100
	obs := &udpTestObserver{}
	sess := d.NewUDPSession(UDPSessionOptions{
		Observer: obs,
		Deliver: func(netip.AddrPort, []byte) {
			if received.Add(1) == total {
				close(allDone)
			}
		},
	})
	defer sess.Close()

	dst := UDPAddr{IP: netip.MustParseAddr("8.8.8.8"), Port: 53}
	sess.Send(dst, []byte("q"))
	deadline := time.Now().Add(2 * time.Second)
	for len(conn.sent()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for initial datagram")
		}
		time.Sleep(time.Millisecond)
	}
	from := netip.MustParseAddrPort("8.8.8.8:53")
	for i := 0; i < total; i++ {
		conn.in <- fakeDatagram{data: "ok", from: from}
	}
	select {
	case <-allDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("only received %d/%d replies", received.Load(), total)
	}
	if calls := conn.dlCalls.Load(); calls > 2 {
		t.Fatalf("SetReadDeadline called %d times for %d rapid replies, want <= 2 (throttled)", calls, total)
	}
}

type udpTestObserver struct{}

func (*udpTestObserver) RouteFailed(*Flow, UDPAddr, UDPRouteInfo, string, string) {}
func (*udpTestObserver) QUICBlocked(*Flow, UDPAddr, UDPRouteInfo)                 {}
func (*udpTestObserver) Hijack(*Flow, UDPAddr, UDPRouteInfo, Exit) UDPQueryHandler {
	return nil
}
func (*udpTestObserver) Associated(*Flow, UDPAddr, *UDPAssoc) Tracker { return nopTracker{} }

type benchUDPConn struct {
	closed chan struct{}
}

func (c *benchUDPConn) WriteTo(p []byte, _ netip.AddrPort) (int, error) { return len(p), nil }
func (c *benchUDPConn) ReadFrom() ([]byte, func(), netip.AddrPort, error) {
	<-c.closed
	return nil, nil, netip.AddrPort{}, io.EOF
}
func (c *benchUDPConn) SetReadDeadline(time.Time) error              { return nil }
func (c *benchUDPConn) Resolve(context.Context, *Dest) (netip.AddrPort, error) { return netip.AddrPort{}, nil }
func (c *benchUDPConn) Close() error                                 { close(c.closed); return nil }

func BenchmarkUDPSessionSendHotPath(b *testing.B) {
	ex := &fakeUDPExit{name: "DIRECT", kind: LeafDirect, listen: func(context.Context, *Dial) (UDPDialResult, error) {
		return UDPDialResult{Conn: &benchUDPConn{closed: make(chan struct{})}, Chain: []string{"DIRECT"}, Direct: true}, nil
	}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{
		exits: map[string]Exit{"DIRECT": ex},
		rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: "DIRECT"}, match: func(*rule.Meta) bool { return true }}},
	})
	d := New(Options{Source: src})
	sess := d.NewUDPSession(UDPSessionOptions{
		Observer: &udpTestObserver{},
		Deliver:  func(netip.AddrPort, []byte) {},
	})
	defer sess.Close()

	dst := UDPAddr{IP: netip.MustParseAddr("1.1.1.1"), Port: 53}
	payload := make([]byte, 128)
	sess.Send(dst, payload)
	if ch := sess.PendingWrites(); ch != nil {
		<-ch
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sess.Send(dst, payload)
	}
}

var _ = exit.KindDirect
