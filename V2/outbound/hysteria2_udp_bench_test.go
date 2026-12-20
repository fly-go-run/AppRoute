package outbound

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

type fakeUDPConn struct{ in chan []byte }

func (f *fakeUDPConn) Receive() ([]byte, string, error) {
	b, ok := <-f.in
	if !ok {
		return nil, "", errors.New("closed")
	}
	return b, "127.0.0.1:9", nil
}
func (f *fakeUDPConn) Send([]byte, string) error { return nil }
func (f *fakeUDPConn) Close() error              { return nil }

// ReadFrom with a read deadline set before every call, as the engine's association loop does: no allocation per datagram
// beyond the datagram itself (the address is cached).
func BenchmarkH2PacketsReadFromWithDeadline(b *testing.B) {
	f := &fakeUDPConn{in: make(chan []byte, 64)}
	p := newH2Packets(nil, nil, f)
	defer p.Close()
	payload := make([]byte, 1200)
	go func() {
		for i := 0; i < b.N; i++ {
			f.in <- payload
		}
	}()
	buf := make([]byte, 2048)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.SetReadDeadline(time.Now().Add(time.Minute))
		if _, _, err := p.ReadFrom(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// The reused timer still ends a read at its deadline, repeatedly, and does not fire for a read that was answered.
func TestH2PacketsReadDeadlineWithReusedTimer(t *testing.T) {
	f := &fakeUDPConn{in: make(chan []byte, 4)}
	p := newH2Packets(nil, nil, f)
	defer p.Close()
	buf := make([]byte, 16)
	for i := 0; i < 3; i++ {
		_ = p.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		start := time.Now()
		if _, _, err := p.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatalf("timeout %d: %v after %v", i, err, time.Since(start))
		}
		f.in <- []byte("ok")
		_ = p.SetReadDeadline(time.Now().Add(time.Second))
		if n, from, err := p.ReadFrom(buf); err != nil || string(buf[:n]) != "ok" || from.(*net.UDPAddr).Port != 9 {
			t.Fatalf("answer %d: %q %v %v", i, buf[:n], from, err)
		}
	}
	// A deadline moved while a read waits is honoured.
	_ = p.SetReadDeadline(time.Now().Add(time.Hour))
	done := make(chan error, 1)
	go func() { _, _, err := p.ReadFrom(buf); done <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = p.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("moved deadline: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a moved deadline did not end the read")
	}
}

func TestH2PacketsLazyBuffer(t *testing.T) {
	f := &fakeUDPConn{in: make(chan []byte, 1)}
	p := newH2Packets(nil, nil, f)
	defer p.Close()
	var buf [16]byte
	calls := 0
	acquire := func() []byte { calls++; return buf[:] }
	_ = p.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, _, err := p.ReadFromLazy(acquire); !errors.Is(err, os.ErrDeadlineExceeded) || calls != 0 {
		t.Fatalf("idle: calls=%d err=%v", calls, err)
	}
	f.in <- []byte("ok")
	_ = p.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := p.ReadFromLazy(acquire); err != nil || calls != 1 || string(buf[:n]) != "ok" {
		t.Fatalf("delivery: calls=%d n=%d err=%v", calls, n, err)
	}
}
