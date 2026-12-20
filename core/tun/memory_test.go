package tun

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/core/engine"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func BenchmarkPackedPacket(b *testing.B) {
	s := &Stack{}
	payload := make([]byte, 1400)
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 64, Payload: buffer.MakeWithData(payload)})
	defer p.DecRef()
	p.NetworkHeader().Push(20)[0] = 0x45
	slab := make([]byte, 0, 2048)
	b.ReportAllocs()
	b.SetBytes(int64(p.Size()))
	b.ResetTimer()
	for b.Loop() {
		slab = s.appendPackedPacket(slab[:0], p.IncRef())
	}
}

func TestTUNPackedPacketViews(t *testing.T) {
	s := &Stack{}
	payload := []byte{1, 2, 3}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 64, Payload: buffer.MakeWithData(payload)})
	defer p.DecRef()
	copy(p.NetworkHeader().Push(2), []byte{0x45, 0x10})
	slab := make([]byte, 0, 256)
	if allocs := testing.AllocsPerRun(100, func() {
		slab = s.appendPackedPacket(slab[:0], p.IncRef())
	}); allocs != 0 {
		t.Fatalf("packed packet allocated %v times", allocs)
	}
	for _, v := range []byte{0x30, 0x60} {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{v, 4})})
		slab = s.appendPackedPacket(slab, p)
	}
	if want := []byte{4, 5, 0, 0, 0, 0x45, 0x10, 1, 2, 3, 6, 2, 0, 0, 0, 0x60, 4}; !bytes.Equal(want, slab) {
		t.Fatalf("packed bytes %x, want %x", slab, want)
	}
}

func startMemoryTestProxy(t *testing.T) {
	t.Helper()
	host, port, _ := net.SplitHostPort(startEchoSocks5(t))
	yaml := "proxies:\n  - name: ProxyNode\n    type: socks5\n    server: " + host + "\n    port: " + port + "\n    udp: true\n"
	_, err := engine.Start(engine.Options{
		HomeDir: t.TempDir(), Profile: `{"version":1,"localSources":[{"id":"ls1","name":"test"}]}`,
		SecretURLs: map[string]string{"ls1": yaml}, Rules: "MATCH,ProxyNode · ls1",
		ControllerPort: freePort(t), ControllerSecret: "tun-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Stop() })
}

// One client socket and a local echo proxy isolate per-destination costs from per-source costs.
func TestTUNIdleUDPDestinations(t *testing.T) {
	startMemoryTestProxy(t)
	s, client := newTestPair(t, netip.MustParseAddr("198.18.0.2"), engine.RouterDNSOptions{})
	c, err := gonet.DialUDP(client.s, nil, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	send := func(i int) {
		dst := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 3478 + i}
		payload := bytes.Repeat([]byte{byte(i)}, 1200)
		if _, err := c.WriteTo(payload, dst); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var buf [1500]byte
		n, from, err := c.ReadFrom(buf[:])
		if err != nil || from.String() != dst.String() || !bytes.Equal(payload, buf[:n]) {
			t.Fatalf("destination %d, received %d from %v: %v", i, n, from, err)
		}
	}
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	send(0)
	before := heap()
	const count = 96
	for i := 1; i <= count; i++ {
		send(i)
	}
	growth := heap() - before
	t.Logf("%d additional idle TUN destinations: %.2f MiB heap", count, float64(growth)/(1<<20))
	if got := s.Stats().ActiveUDP; got != count+1 {
		t.Fatalf("active=%d", got)
	}
	for i := 0; i <= count; i++ {
		send(i)
	}
	s.Close()
	if got := s.Stats().ActiveUDP; got != 0 {
		t.Fatalf("active after Close=%d", got)
	}
}

func TestTUNUDPPayloadViews(t *testing.T) {
	var p udpPayload
	data := bytes.Repeat([]byte{42}, 16384)
	for _, chunk := range [][]byte{data[:200], data[200:]} {
		if n, err := p.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("wrote %d, err=%v", n, err)
		}
	}
	if !bytes.Equal(p.data, data) || cap(*p.base) != tunUDPReadBufSize {
		t.Fatal("packet truncated or pool grew")
	}
	p.release()
	if p.base != nil || p.data != nil {
		t.Fatal("an idle flow retained a packet")
	}
}

// Compare the same open connections before and after a burst. This excludes
// most of the client, local SOCKS echo server and gVisor connection overhead.
func TestTUNIdleTCPAfterBurst(t *testing.T) {
	startMemoryTestProxy(t)
	s, client := newTestPair(t, netip.MustParseAddr("198.18.0.2"), engine.RouterDNSOptions{})
	const count = 48
	conns := make([]*gonet.TCPConn, count)
	data := bytes.Repeat([]byte("abcd"), 8192)
	reply := make([]byte, len(data))
	echo := func(c *gonet.TCPConn, size int) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if n, err := c.Write(data[:size]); err != nil || n != size {
			t.Fatalf("write %d: %v", n, err)
		}
		if _, err := io.ReadFull(c, reply[:size]); err != nil || !bytes.Equal(reply[:size], data[:size]) {
			t.Fatalf("echo %d: %v", size, err)
		}
	}
	for i := range conns {
		c, err := gonet.DialTCP(client.s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 10}), Port: uint16(8000 + i)}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
		echo(c, 100)
	}
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	for _, c := range conns {
		echo(c, len(data))
	}
	growth := heap() - before
	t.Logf("48 open TCP connections, post-burst growth: %.2f MiB heap", float64(growth)/(1<<20))
	if got := s.Stats().ActiveTCP; got != count {
		t.Fatalf("active=%d", got)
	}
	start := time.Now()
	for range 128 {
		echo(conns[0], len(data))
	}
	t.Logf("4 MiB TCP echo: %v", time.Since(start))
	for _, c := range conns {
		echo(c, 100)
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Read(reply); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF, got %d: %v", n, err)
		}
	}
}

// Signal the first readiness check so the setter races the wait itself,
// rather than depending on sleeps or on the host network.
type quietTCPEndpoint struct {
	tcpip.Endpoint
	checked chan struct{}
}

func (e *quietTCPEndpoint) Readiness(waiter.EventMask) waiter.EventMask {
	select {
	case e.checked <- struct{}{}:
	default:
	}
	return 0
}
func (*quietTCPEndpoint) Close() {}

func TestTUNRelayWake(t *testing.T) {
	for _, op := range []string{"close", "readDeadline", "deadline"} {
		t.Run(op, func(t *testing.T) {
			ep := &quietTCPEndpoint{checked: make(chan struct{}, 1)}
			c := &relayTCPConn{TCPConn: gonet.NewTCPConn(&waiter.Queue{}, ep), ep: ep, ready: make(chan struct{}, 1)}
			done := make(chan struct{})
			go func() { c.WaitForRelayRead(); close(done) }()
			select {
			case <-ep.checked:
			case <-time.After(time.Second):
				t.Fatal("not waiting")
			}
			switch op {
			case "close":
				_ = c.Close()
			case "readDeadline":
				_ = c.SetReadDeadline(time.Now())
			case "deadline":
				_ = c.SetDeadline(time.Now())
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("relay failed to wake")
			}
		})
	}
}
