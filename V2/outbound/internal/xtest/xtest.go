// Package xtest is the test suite the Shadowsocks, Trojan and VMess outbounds share (V2-R8a): the same checks against a
// real Xray server (vlesstest) for every node kind. It is imported by tests only.
package xtest

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// Dial opens a stream to a target on 127.0.0.1 behind the server.
func Dial(t testing.TB, o outbound.Outbound, port int) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := o.DialTCP(ctx, "127.0.0.1", uint16(port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

// HostPort splits "127.0.0.1:port".
func HostPort(addr string) (string, uint16) {
	h, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return h, uint16(n)
}

// TCP runs the stream checks on o against the fixture's targets.
func TCP(t *testing.T, o outbound.Outbound, e *vlesstest.Env) { tcp(t, o, e, true) }

// TCPWithoutHalfClose is TCP for a transport that cannot half-close (WebSocket): there CloseWrite ends the stream, which
// its own test checks.
func TCPWithoutHalfClose(t *testing.T, o outbound.Outbound, e *vlesstest.Env) { tcp(t, o, e, false) }

func tcp(t *testing.T, o outbound.Outbound, e *vlesstest.Env, halfClose bool) {
	t.Run("echo", func(t *testing.T) {
		c := Dial(t, o, e.Echo)
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
			t.Fatalf("echo = %q, %v", got, err)
		}
	})
	t.Run("server speaks first", func(t *testing.T) {
		// No write at all: the read must send the request after its short wait, and the banner must come.
		c := Dial(t, o, e.Banner)
		got := make([]byte, len("banner\n"))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "banner\n" {
			t.Fatalf("banner = %q, %v", got, err)
		}
	})
	if halfClose {
		t.Run("half close", func(t *testing.T) {
			c := Dial(t, o, e.Delayed)
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 5)
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "reply" {
				t.Fatalf("reply = %q, %v", got, err)
			}
		})
	}
	t.Run("first write is large", func(t *testing.T) {
		c := Dial(t, o, e.Echo)
		msg := bytes.Repeat([]byte("0123456789abcdef"), 8192) // 128 KiB in one write
		go func() { _, _ = c.Write(msg) }()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("echo of 128 KiB: %v", err)
		}
	})
	t.Run("download and upload", func(t *testing.T) {
		const size = 8 << 20
		c := Dial(t, o, e.Bulk)
		req := make([]byte, 9)
		req[0] = 'D'
		binary.BigEndian.PutUint64(req[1:], size)
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, c); err != nil || n != size {
			t.Fatalf("download %d bytes, %v", n, err)
		}
		u := Dial(t, o, e.Bulk)
		req[0] = 'U'
		if _, err := u.Write(req); err != nil {
			t.Fatal(err)
		}
		chunk := make([]byte, 64<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := u.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		ack := make([]byte, 1)
		if _, err := io.ReadFull(u, ack); err != nil {
			t.Fatalf("upload not acknowledged: %v", err)
		}
	})
	t.Run("16 streams", func(t *testing.T) {
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				c, err := o.DialTCP(ctx, "127.0.0.1", uint16(e.Echo))
				if err != nil {
					errs <- err
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				msg := []byte(fmt.Sprintf("stream %d", i))
				if _, err := c.Write(msg); err != nil {
					errs <- err
					return
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
					errs <- fmt.Errorf("stream %d echo %q %v", i, got, err)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
	})
	t.Run("domain target", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := o.DialTCP(ctx, "localhost", uint16(e.Echo)) // the server resolves the name
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = c.Write([]byte("by name"))
		got := make([]byte, 7)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "by name" {
			t.Fatalf("echo = %q, %v", got, err)
		}
	})
	t.Run("target refused", func(t *testing.T) {
		// The server cannot reach the target: the stream ends, with an error or an end, and never hangs.
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		c := Dial(t, o, port)
		_, _ = c.Write([]byte("x"))
		_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatalf("read from a stream to a refused target = %v, want an end", err)
		}
	})
}

// CloseWriteEnds checks what a transport without half-close does on CloseWrite: the stream ends (the relay's way of
// ending a connection whose far side cannot be told), and neither side hangs.
func CloseWriteEnds(t *testing.T, o outbound.Outbound, e *vlesstest.Env) {
	t.Helper()
	c := Dial(t, o, e.Echo)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatalf("read after CloseWrite = %v, want the stream to have ended", err)
	}
}

// UDP runs the datagram checks on o.
func UDP(t *testing.T, o outbound.Outbound, e *vlesstest.Env) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := o.ListenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	read := func(b []byte) (int, net.Addr, error) {
		_ = pc.SetReadDeadline(time.Now().Add(8 * time.Second))
		return pc.ReadFrom(b)
	}
	// Several destinations on one association: each reply names its own source.
	for i, port := range []int{e.UDPEcho, e.UDPEcho2, e.UDPEcho, e.UDPEcho2} {
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		msg := fmt.Sprintf("udp %d", i)
		if _, err := pc.WriteTo([]byte(msg), dst); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 64)
		n, from, err := read(b)
		if err != nil || string(b[:n]) != msg || from.(*net.UDPAddr).Port != port {
			t.Fatalf("echo %d = %q from %v, %v; want %q from port %d", i, b[:n], from, err, msg, port)
		}
	}
	// IPv6 and a name.
	if _, err := pc.WriteTo([]byte("six"), &net.UDPAddr{IP: net.IPv6loopback, Port: e.UDPEcho6}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	if n, from, err := read(b); err != nil || string(b[:n]) != "six" || from.(*net.UDPAddr).Port != e.UDPEcho6 {
		t.Fatalf("IPv6 echo = %q from %v, %v", b[:n], from, err)
	}
	if _, err := pc.WriteTo([]byte("named"), &outbound.HostAddr{Host: "localhost", Port: uint16(e.UDPEchoDual)}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := read(b); err != nil || string(b[:n]) != "named" {
		t.Fatalf("echo by name = %q, %v", b[:n], err)
	}
	// A normal-sized datagram (QUIC's 1200 and up) and a burst.
	big := bytes.Repeat([]byte{7}, 1400)
	if _, err := pc.WriteTo(big, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho}); err != nil {
		t.Fatal(err)
	}
	rb := make([]byte, 2000)
	if n, _, err := read(rb); err != nil || !bytes.Equal(rb[:n], big) {
		t.Fatalf("1400-byte echo: n=%d %v", n, err)
	}
	for i := 0; i < 50; i++ {
		_, _ = pc.WriteTo([]byte{byte(i)}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho})
	}
	got := 0
	for got < 50 {
		if _, _, err := read(b); err != nil {
			break
		}
		got++
	}
	if got < 45 { // a loopback burst may lose a few datagrams on the plain UDP path
		t.Errorf("burst: %d of 50 echoed", got)
	}
	// A deadline in the past is a timeout, not an end.
	_ = pc.SetReadDeadline(time.Now().Add(-time.Second))
	if _, _, err := pc.ReadFrom(b); !os.IsTimeout(err) {
		t.Errorf("read with a past deadline = %v, want a timeout", err)
	}
	// The association still works after a timeout.
	if _, err := pc.WriteTo([]byte("after"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: e.UDPEcho}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := read(b); err != nil || string(b[:n]) != "after" {
		t.Fatalf("after a timeout = %q, %v", b[:n], err)
	}
}

// Lifecycle runs the checks of how a node ends things. mk makes a node of the kind under test for a server at addr (the
// fixture's inbounds are reached through o); handshake says the kind has a handshake of its own at dial time (TLS), which
// a server that accepts the connection and never answers keeps waiting.
func Lifecycle(t *testing.T, o outbound.Outbound, e *vlesstest.Env, mk func(addr string) outbound.Outbound, handshake bool) {
	t.Run("close wakes a blocked read", func(t *testing.T) {
		c := Dial(t, o, e.Banner)
		got := make([]byte, 7)
		_, _ = io.ReadFull(c, got)
		_ = c.SetDeadline(time.Time{})
		errc := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 1)); errc <- err }()
		time.Sleep(100 * time.Millisecond)
		start := time.Now()
		_ = c.Close()
		select {
		case err := <-errc:
			if err == nil || time.Since(start) > 2*time.Second {
				t.Fatalf("read after Close = %v after %v", err, time.Since(start))
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Close did not wake the read")
		}
	})
	t.Run("the dial context ends, the stream stays", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c, err := o.DialTCP(ctx, "127.0.0.1", uint16(e.Echo))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cancel()
		time.Sleep(50 * time.Millisecond)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte("later")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "later" {
			t.Fatalf("echo after the dial context ended = %q, %v", got, err)
		}
	})
	t.Run("dial to a dead port fails fast", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := l.Addr().String()
		_ = l.Close()
		n := mk(addr)
		defer n.Close()
		start := time.Now()
		if _, err := n.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || time.Since(start) > 2*time.Second {
			t.Fatalf("dial to a dead port: %v after %v", err, time.Since(start))
		}
	})
	if handshake {
		t.Run("context cancels the handshake", func(t *testing.T) {
			addr := silentServer(t)
			n := mk(addr)
			defer n.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := n.DialTCP(ctx, "127.0.0.1", 80)
			if err == nil || time.Since(start) > 2*time.Second {
				t.Fatalf("dial = %v after %v, want an error near the deadline", err, time.Since(start))
			}
		})
		t.Run("ResetSession ends a dial in progress", func(t *testing.T) {
			addr := silentServer(t)
			n := mk(addr)
			defer n.Close()
			errc := make(chan error, 1)
			go func() { _, err := n.DialTCP(context.Background(), "127.0.0.1", 80); errc <- err }()
			time.Sleep(200 * time.Millisecond)
			start := time.Now()
			n.ResetSession()
			select {
			case err := <-errc:
				if err == nil || time.Since(start) > time.Second {
					t.Fatalf("reset: %v after %v", err, time.Since(start))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("ResetSession did not end the dial")
			}
		})
		t.Run("Close ends a dial in progress and refuses new ones", func(t *testing.T) {
			addr := silentServer(t)
			n := mk(addr)
			errc := make(chan error, 1)
			go func() { _, err := n.DialTCP(context.Background(), "127.0.0.1", 80); errc <- err }()
			time.Sleep(200 * time.Millisecond)
			_ = n.Close()
			select {
			case err := <-errc:
				if err == nil {
					t.Fatal("dial succeeded after Close")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Close did not end the dial")
			}
			if _, err := n.DialTCP(context.Background(), "127.0.0.1", 80); err == nil {
				t.Fatal("a closed node dialed")
			}
		})
	}
}

// silentServer accepts connections and never answers.
func silentServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return l.Addr().String()
}

// NodeClosed checks that Close ends the node's open streams.
func NodeClosed(t *testing.T, mk func() outbound.Outbound, e *vlesstest.Env) {
	n := mk()
	c := Dial(t, n, e.Banner)
	got := make([]byte, 7)
	_, _ = io.ReadFull(c, got)
	_ = c.SetDeadline(time.Time{})
	errc := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); errc <- err }()
	time.Sleep(100 * time.Millisecond)
	_ = n.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("read succeeded after the node closed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("node Close did not end its stream")
	}
}

// Peer is the targets behind a server that is not the fixture's Xray (the owner's sing-box): TCP echo and bulk, UDP echoes.
type Peer struct{ Echo, Bulk, UDPEcho, UDPEcho2 int }

// Smoke is the short check against another implementation of the protocol: an echo, a download and an upload, and UDP to
// two destinations on one association.
func Smoke(t *testing.T, o outbound.Outbound, p Peer) {
	t.Helper()
	c := Dial(t, o, p.Echo)
	msg := bytes.Repeat([]byte("sing-box "), 5000)
	go func() { _, _ = c.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo of %d bytes: %v", len(msg), err)
	}
	const size = 4 << 20
	d := Dial(t, o, p.Bulk)
	req := make([]byte, 9)
	req[0] = 'D'
	binary.BigEndian.PutUint64(req[1:], size)
	if _, err := d.Write(req); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, d); err != nil || n != size {
		t.Fatalf("download %d bytes, %v", n, err)
	}
	u := Dial(t, o, p.Bulk)
	req[0] = 'U'
	if _, err := u.Write(req); err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 64<<10)
	for sent := 0; sent < size; sent += len(chunk) {
		if _, err := u.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.ReadFull(u, make([]byte, 1)); err != nil {
		t.Fatalf("upload not acknowledged: %v", err)
	}
	if !o.SupportsUDP() {
		return
	}
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for i, port := range []int{p.UDPEcho, p.UDPEcho2, p.UDPEcho} {
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		m := fmt.Sprintf("udp %d", i)
		if _, err := pc.WriteTo([]byte(m), dst); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 64)
		_ = pc.SetReadDeadline(time.Now().Add(8 * time.Second))
		n, from, err := pc.ReadFrom(b)
		if err != nil || string(b[:n]) != m || from.(*net.UDPAddr).Port != port {
			t.Fatalf("udp echo %d = %q from %v, %v", i, b[:n], from, err)
		}
	}
}
