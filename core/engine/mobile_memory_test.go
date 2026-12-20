package engine

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Keep real dispatcher associations open across GC. Idle sockets still need to deliver
// another datagram after this measurement, so closing them early isn't a valid saving.
func TestMobileIdleUDPMemory(t *testing.T) {
	t.Run("standard", func(t *testing.T) {
		previous := mobileUDPReads.Swap(false)
		t.Cleanup(func() { mobileUDPReads.Store(previous) })
		measureIdleUDP(t)
	})
	t.Run("mobile", func(t *testing.T) {
		enableMobileUDPReads(t)
		measureIdleUDP(t)
	})
}

func measureIdleUDP(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	dest := lo(newUDPEcho(t, "127.0.0.1").port)
	baseSockets := DirectUDPSocketStats().Active
	type reply struct {
		index int
		data  []byte
	}
	replies := make(chan reply, 128)
	var sessions []*RouterUDPSession
	defer func() {
		for _, s := range sessions {
			s.Close()
		}
	}()
	send := func(i int) {
		payload := bytes.Repeat([]byte{byte(i)}, 1200)
		sessions[i].Send(dest, payload)
		select {
		case r := <-replies:
			if r.index != i || !bytes.Equal(r.data, payload) {
				t.Fatalf("wrong reply for %d", i)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no reply for %d", i)
		}
	}
	open := func(i int) {
		src := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), uint16(30000+i))
		s, err := NewRouterUDPSession(context.Background(), src, dest, Identity{Process: "iOS"}, 0, func(_ netip.AddrPort, b []byte) { replies <- reply{i, bytes.Clone(b)} }, nil)
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, s)
		send(i)
	}
	heap := func() int64 {
		runtime.GC()
		runtime.GC() // release sync.Pool victims
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	open(0)
	before := heap()
	const count = 96
	for i := 1; i <= count; i++ {
		open(i)
	}
	growth := heap() - before
	t.Logf("%d additional idle UDP associations: %.2f MiB heap, %.1f KiB each", count, float64(growth)/(1<<20), float64(growth)/(count*1024))
	if got := DirectUDPSocketStats().Active - baseSockets; got != count+1 {
		t.Fatalf("active=%d", got)
	}
	for i := range sessions {
		send(i)
	}
}

func enableMobileUDPReads(t *testing.T) {
	previous := mobileUDPReads.Swap(true)
	t.Cleanup(func() { mobileUDPReads.Store(previous) })
}

func TestMobileUDPReaders(t *testing.T) {
	enableMobileUDPReads(t)
	t.Run("dualStack", TestDirectPacketConnTwoFamilies)
	t.Run("deadline", TestDirectPacketConnReadDeadline)
	t.Run("switch", TestDirectPacketConnReadFromDuringTheSwitch)
}

func TestMobileUDPDatagrams(t *testing.T) {
	enableMobileUDPReads(t)
	listen := func() *net.UDPConn {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	rx, tx := listen(), listen()
	s := newUDPSlot(rx, true)
	if s.raw == nil {
		t.Fatal("missing pollable UDP socket")
	}
	// Model the first poll attempt on an empty socket. The buffer must
	// already be returned when the callback tells Go to park the reader.
	var state udpReadState
	var ready bool
	if err := s.raw.Control(func(fd uintptr) { ready = state.recv(fd) }); err != nil {
		t.Fatal(err)
	}
	if ready || state.bp != nil {
		t.Fatalf("empty socket: ready=%t retained=%t err=%v", ready, state.bp != nil, state.err)
	}
	if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 8800, 1200} {
		data := bytes.Repeat([]byte{42}, size)
		if _, err := tx.WriteToUDP(data, rx.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		bp, n, from, err := s.readPacket()
		if err != nil {
			t.Fatal(err)
		}
		if from != tx.LocalAddr().(*net.UDPAddr).AddrPort() || !bytes.Equal((*bp)[:n], data) {
			t.Fatalf("size %d: received %d from %v", size, n, from)
		}
		udpBufs.Put(bp)
	}
}

type mobileTestPacket struct {
	net.PacketConn
	read func(func() []byte) (int, net.Addr, error)
}

func (p mobileTestPacket) ReadFromLazy(buffer func() []byte) (int, net.Addr, error) {
	return p.read(buffer)
}

func TestMobileNodePacket(t *testing.T) {
	enableMobileUDPReads(t)
	mock := &mobileTestPacket{}
	p := &nodePacket{PacketConn: mock}
	for _, acquired := range []bool{false, true} {
		mock.read = func(buffer func() []byte) (int, net.Addr, error) {
			if acquired {
				buffer()
			}
			return 0, nil, net.ErrClosed
		}
		if b, done, _, err := p.ReadFrom(); err != net.ErrClosed || done != nil || b != nil {
			t.Fatalf("acquired %t: %v", acquired, err)
		}
	}
	addr := netip.MustParseAddrPort("127.0.0.1:2345")
	mock.read = func(buffer func() []byte) (int, net.Addr, error) {
		return copy(buffer(), "hello"), net.UDPAddrFromAddrPort(addr), nil
	}
	b, done, from, err := p.ReadFrom()
	if err != nil || done == nil || from != addr || string(b) != "hello" {
		t.Fatalf("got %q from %v, err=%v", b, from, err)
	}
	done()
}

func TestMobilePressureReport(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	report := RelieveMobileMemoryPressure()
	runtime.ReadMemStats(&after)
	if after.NumForcedGC != before.NumForcedGC+1 {
		t.Fatalf("forced GC count %d -> %d", before.NumForcedGC, after.NumForcedGC)
	}
	for _, field := range []string{"heapKiB=", "goKiB=", "releasedKiB=", "inUseKiB=", "stacksKiB=", "forced=", "directUDP=", "fakeAnswers="} {
		if !strings.Contains(report, field) {
			t.Fatalf("missing %s in %s", field, report)
		}
	}
	t.Log(report)
}

func BenchmarkMobileUDPRead(b *testing.B) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	s := newUDPSlot(pc, true)
	s.raw, err = pc.SyscallConn()
	if err != nil {
		b.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	data := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := pc.WriteToUDPAddrPort(data, addr); err != nil {
			b.Fatal(err)
		}
		bp, n, from, err := s.readPacket()
		if err != nil || n != len(data) || from != addr {
			b.Fatalf("read %d from %v: %v", n, from, err)
		}
		udpBufs.Put(bp)
	}
}

// Uses the same opt-in APPROUTE_UDP_BENCH workload as the desktop path.
func TestMobileUDPRough(t *testing.T) {
	enableMobileUDPReads(t)
	TestUDPRough(t)
}
