package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// holdUDP4Sockets opens n IPv4 wildcard UDP sockets and keeps them until the test ends. On macOS the ephemeral port of a
// dual-stack socket is chosen without looking at the IPv4 sockets, so with these held a dual-stack socket collides with
// one of them about once in eight tries, and the IPv4 replies to its port go to the holder instead.
func holdUDP4Sockets(t *testing.T, n int) {
	t.Helper()
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Skipf("no fd limit: %v", err)
	}
	if want := uint64(n*2 + 512); lim.Cur < want {
		lim.Cur = min(want, lim.Max)
		if lim.Cur < want {
			t.Skipf("fd limit %d too low for %d sockets", lim.Cur, n)
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
			t.Skipf("cannot raise the fd limit: %v", err)
		}
	}
	held := make([]net.PacketConn, 0, n)
	t.Cleanup(func() {
		for _, pc := range held {
			_ = pc.Close()
		}
	})
	for len(held) < n {
		pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, pc)
	}
}

// DIRECT's UDP socket takes the family of its destination. With many IPv4 sockets of other programs around, every
// association still gets its replies (a dual-stack socket lost them whenever its port collided with one of those sockets).
func TestUDPDirectAssociationsSurviveAPortCollidingWithAnIPv4Socket(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	holdUDP4Sockets(t, 2000)
	const flows = 50
	apps := make([]*udpApp, flows)
	for i := range apps {
		apps[i] = openUDPFlow(t, udpApp1, uint16(52400+i), 0)
	}
	var lost []int
	for _, app := range apps {
		app.sendTo(lo(echo.port), []byte("collide"))
	}
	for i, app := range apps {
		if r := app.read(3 * time.Second); r.err != nil || r.closed || string(r.payload) != "collide" {
			lost = append(lost, i)
		}
	}
	if len(lost) > 0 {
		t.Errorf("%d of %d associations got no echo (flows %v)", len(lost), flows, lost)
	}
}

// newUDPEcho6 is newUDPEcho on the IPv6 loopback; the test skips when the machine has none.
func newUDPEcho6(t *testing.T) *udpEchoServer {
	t.Helper()
	pc, err := vlesstest.ListenPacketLow("udp6", "::1")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	s := &udpEchoServer{port: pc.LocalAddr().(*net.UDPAddr).Port}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 70000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.srcs = append(s.srcs, from.(*net.UDPAddr).AddrPort())
			s.mu.Unlock()
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return s
}

// One flow that sends to an IPv4 and an IPv6 destination (a STUN / ICE flow does) gets both replies, each from its own
// server, whichever family its first datagram had.
func TestUDPDirectOneFlowBothFamilies(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo4 := newUDPEcho(t, "127.0.0.1")
	echo6 := newUDPEcho6(t)
	a6 := netip.AddrPortFrom(netip.IPv6Loopback(), uint16(echo6.port))
	for i, first6 := range []bool{false, true} {
		app := openUDPFlow(t, udpApp1, uint16(52500+i), 0)
		order := []netip.AddrPort{lo(echo4.port), a6}
		if first6 {
			order = []netip.AddrPort{a6, lo(echo4.port)}
		}
		for round := 0; round < 3; round++ {
			for _, dst := range order {
				if r := app.expectEcho(dst, []byte("both")); r.src != dst {
					t.Errorf("flow %d: reply from %v, want %v", i, r.src, dst)
				}
			}
		}
		app.send([]byte{udpControl})
	}
}

// The DIRECT packet connection itself: one socket per family, reads from both, the read deadline, LocalAddr and Close.
func TestDirectPacketConnTwoFamilies(t *testing.T) {
	echo6 := newUDPEcho6(t)
	echo4 := newUDPEcho(t, "127.0.0.1")
	x := newDirect("DIRECT", directOptions{socks: plainSockets})
	for _, destIP := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback(), {}} {
		res, err := x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: destIP, Port: 9}})
		if err != nil {
			t.Fatal(err)
		}
		pc := res.Conn
		la, ok := pc.(interface{ LocalAddr() net.Addr })
		if !ok || la.LocalAddr() == nil {
			t.Fatal("no LocalAddr")
		}
		wantNet := "udp4"
		if destIP.Is6() {
			wantNet = "udp6"
		}
		if got := la.LocalAddr().(*net.UDPAddr).IP; (wantNet == "udp4") != (got.To4() != nil) {
			t.Errorf("first socket for %v is bound to %v, want a %s socket", destIP, got, wantNet)
		}
		a6 := netip.AddrPortFrom(netip.IPv6Loopback(), uint16(echo6.port))
		a4 := lo(echo4.port)

		// A reader waits on the first socket while a write opens the second one: it must see both families' replies.
		type got struct{ from netip.AddrPort }
		replies := make(chan got, 8)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				data, done, from, err := pc.ReadFrom()
				if err != nil {
					return
				}
				if done != nil {
					done()
				}
				_ = data
				replies <- got{from}
			}
		}()
		time.Sleep(50 * time.Millisecond) // the reader is blocked in the first socket's read
		for round := 0; round < 3; round++ {
			for _, dst := range []netip.AddrPort{a4, a6} {
				if _, err := pc.WriteTo([]byte("x"), dst); err != nil {
					t.Fatalf("write to %v: %v", dst, err)
				}
				select {
				case g := <-replies:
					if g.from != dst {
						t.Errorf("reply from %v, want %v", g.from, dst)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("no reply from %v (first destination %v, round %d)", dst, destIP, round)
				}
			}
		}
		_ = pc.Close()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ReadFrom did not end after Close")
		}
		if _, err := pc.WriteTo([]byte("x"), a6); err == nil {
			t.Error("write after Close succeeded")
		}
	}
}

// SetReadDeadline works before and after the second socket opens, and a read woken by the switch keeps waiting.
func TestDirectPacketConnReadDeadline(t *testing.T) {
	echo6 := newUDPEcho6(t)
	x := newDirect("DIRECT", directOptions{socks: plainSockets})
	res, err := x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: 9}})
	if err != nil {
		t.Fatal(err)
	}
	pc := res.Conn
	defer pc.Close()
	isTimeout := func(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

	_ = pc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	start := time.Now()
	if _, _, _, err := pc.ReadFrom(); !isTimeout(err) || time.Since(start) < 60*time.Millisecond {
		t.Fatalf("one socket: %v after %v, want a timeout at the deadline", err, time.Since(start))
	}

	// A read with a far deadline is blocked while the write opens the second socket; the reply to that write ends it.
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	type result struct {
		from netip.AddrPort
		err  error
	}
	out := make(chan result, 1)
	go func() {
		_, done, from, err := pc.ReadFrom()
		if done != nil {
			done()
		}
		out <- result{from, err}
	}()
	time.Sleep(50 * time.Millisecond)
	a6 := netip.AddrPortFrom(netip.IPv6Loopback(), uint16(echo6.port))
	if _, err := pc.WriteTo([]byte("x"), a6); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-out:
		if r.err != nil || r.from != a6 {
			t.Fatalf("read %+v, want a reply from %v", r, a6)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the blocked read never saw the second socket's reply")
	}

	// Two sockets now: the deadline applies to the wait for either.
	_ = pc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	start = time.Now()
	if _, _, _, err := pc.ReadFrom(); !isTimeout(err) || time.Since(start) < 60*time.Millisecond {
		t.Fatalf("two sockets: %v after %v, want a timeout at the deadline", err, time.Since(start))
	}
	// A deadline moved later while a read waits is honoured.
	_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	go func() {
		time.Sleep(10 * time.Millisecond)
		_ = pc.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	}()
	start = time.Now()
	if _, _, _, err := pc.ReadFrom(); !isTimeout(err) || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("moved deadline: %v after %v, want a timeout near 260 ms", err, time.Since(start))
	}
}

// A ReadFrom that enters between "the second socket is set up" and "the first socket's blocked read is woken" must not start
// the first socket's reader before the wake-up deadline is set: that reader would get a timeout and end, and the first
// family's replies would be lost for the rest of the association.
func TestDirectPacketConnReadFromDuringTheSwitch(t *testing.T) {
	echo6 := newUDPEcho6(t)
	echo4 := newUDPEcho(t, "127.0.0.1")
	x := newDirect("DIRECT", directOptions{socks: plainSockets})
	res, err := x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: 9}})
	if err != nil {
		t.Fatal(err)
	}
	pc := res.Conn
	defer pc.Close()

	entered, release := make(chan struct{}), make(chan struct{})
	afterMultiSet = func() { close(entered); <-release }
	t.Cleanup(func() { afterMultiSet = func() {} })

	a4, a6 := lo(echo4.port), netip.AddrPortFrom(netip.IPv6Loopback(), uint16(echo6.port))
	go func() { _, _ = pc.WriteTo([]byte("six"), a6) }() // opens the second socket and stops in the hook
	<-entered
	froms := make(chan netip.AddrPort, 8)
	go func() {
		for {
			_, done, from, err := pc.ReadFrom()
			if err != nil {
				return
			}
			if done != nil {
				done()
			}
			froms <- from
		}
	}()
	time.Sleep(100 * time.Millisecond) // the reader is inside ReadFrom, waiting for the switch to finish
	close(release)

	want := map[netip.AddrPort]bool{a6: true}
	deadline := time.After(3 * time.Second)
	// The IPv4 write comes after the switch; its reply comes from the first socket's reader.
	time.Sleep(100 * time.Millisecond)
	if _, err := pc.WriteTo([]byte("four"), a4); err != nil {
		t.Fatal(err)
	}
	want[a4] = true
	for len(want) > 0 {
		select {
		case f := <-froms:
			delete(want, f)
		case <-deadline:
			t.Fatalf("no reply from %v", want)
		}
	}
}
