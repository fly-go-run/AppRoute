package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/xudp"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

func listen(t testing.TB, o outbound.Outbound) net.PacketConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := o.ListenUDP(ctx)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	return pc
}

func udpAddr(port int) *net.UDPAddr  { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port} }
func udpAddr6(port int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv6loopback, Port: port} }

// exchange sends msg to dst and reads one reply.
func exchange(t testing.TB, pc net.PacketConn, dst net.Addr, msg []byte) (reply []byte, from net.Addr) {
	t.Helper()
	if n, err := pc.WriteTo(msg, dst); err != nil || n != len(msg) {
		t.Fatalf("WriteTo %v: %d, %v", dst, n, err)
	}
	b := make([]byte, 65535)
	n, from, err := pc.ReadFrom(b)
	if err != nil {
		t.Fatalf("ReadFrom (after a datagram to %v): %v", dst, err)
	}
	return b[:n], from
}

func sameAddr(a, b net.Addr) bool {
	ua, ok1 := a.(*net.UDPAddr)
	ub, ok2 := b.(*net.UDPAddr)
	if ok1 && ok2 {
		return ua.IP.Equal(ub.IP) && ua.Port == ub.Port
	}
	return a != nil && b != nil && a.String() == b.String()
}

// Several destinations on one association, interleaved: every reply carries the destination it came from, for every
// kind of node (Vision's padding phase, then plain framing).
func TestXUDPInterleavedDestinations(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			pc := listen(t, newNode(t, nodeConfig(e, k)))
			dests := []*net.UDPAddr{udpAddr(e.UDPEcho), udpAddr(e.UDPEcho2), udpAddr6(e.UDPEcho6), udpAddr(e.UDPEchoDual), udpAddr6(e.UDPEchoDual)}
			// Lock step: A, B, C, A, ... for enough rounds to leave the padding phase of Vision.
			for i := 0; i < 40; i++ {
				d := dests[i%len(dests)]
				msg := []byte(fmt.Sprintf("round %d to %v", i, d))
				got, from := exchange(t, pc, d, msg)
				if !bytes.Equal(got, msg) || !sameAddr(from, d) {
					t.Fatalf("round %d: %q from %v, want %q from %v", i, got, from, msg, d)
				}
			}
			// A burst written before any reply is read: nothing is lost, mixed up or attributed to another destination.
			want := map[string]net.Addr{}
			for i := 0; i < 60; i++ {
				d := dests[(i*7)%len(dests)]
				msg := fmt.Sprintf("burst %d", i)
				want[msg] = d
				if _, err := pc.WriteTo([]byte(msg), d); err != nil {
					t.Fatal(err)
				}
			}
			b := make([]byte, 2048)
			for range 60 {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					t.Fatalf("burst reply: %v (still missing %d)", err, len(want))
				}
				d, ok := want[string(b[:n])]
				if !ok || !sameAddr(from, d) {
					t.Fatalf("burst reply %q from %v, want from %v (known: %v)", b[:n], from, d, ok)
				}
				delete(want, string(b[:n]))
			}
		})
	}
}

// A destination given by name is resolved by the server, and the reply names the same source the datagram was sent to
// (the server reports the name it was given).
func TestXUDPDomainDestination(t *testing.T) {
	e := fixture(t)
	for _, k := range []nodeKind{kindRealityVision, kindTLSPlain} {
		t.Run(k.String(), func(t *testing.T) {
			pc := listen(t, newNode(t, nodeConfig(e, k)))
			for i := 0; i < 5; i++ {
				msg := []byte(fmt.Sprintf("by name %d", i))
				got, from := exchange(t, pc, &outbound.HostAddr{Host: "localhost", Port: uint16(e.UDPEchoDual)}, msg)
				ha, ok := from.(*outbound.HostAddr)
				if !bytes.Equal(got, msg) || !ok || ha.Host != "localhost" || int(ha.Port) != e.UDPEchoDual {
					t.Fatalf("reply %q from %v (%T)", got, from, from)
				}
			}
		})
	}
}

// An IP literal in a HostAddr is an IP: the reply comes from an address, not a name. (A separate association: an Xray
// server that was first given a name attributes every later reply from that name's IP to the name, whatever the port.)
func TestXUDPHostAddrWithIPLiteral(t *testing.T) {
	e := fixture(t)
	pc := listen(t, newNode(t, nodeConfig(e, kindRealityVision)))
	got, from := exchange(t, pc, &outbound.HostAddr{Host: "127.0.0.1", Port: uint16(e.UDPEcho)}, []byte("literal"))
	if string(got) != "literal" || !sameAddr(from, udpAddr(e.UDPEcho)) {
		t.Fatalf("%q from %v", got, from)
	}
}

// Two associations to one target are two sockets at the server and never see each other's replies; one association
// reaches two targets from one socket (what a STUN-style peer relies on).
func TestXUDPIsolationAndOneSocketPerAssociation(t *testing.T) {
	e := fixture(t)
	o := newNode(t, nodeConfig(e, kindRealityVision))
	a, b := listen(t, o), listen(t, o)
	ga, fa := exchange(t, a, udpAddr(e.UDPWho), []byte("from a"))
	gb, fb := exchange(t, b, udpAddr(e.UDPWho), []byte("from b"))
	if string(ga) == string(gb) {
		t.Fatalf("two associations share the server's socket %s", ga)
	}
	if !sameAddr(fa, udpAddr(e.UDPWho)) || !sameAddr(fb, udpAddr(e.UDPWho)) {
		t.Fatalf("sources %v %v", fa, fb)
	}
	ga2, _ := exchange(t, a, udpAddr(e.UDPWho2), []byte("a again, other target"))
	if string(ga2) != string(ga) {
		t.Errorf("one association reached two targets from two sockets: %s then %s", ga, ga2)
	}
	// Replies stay with the association that asked: a gets only its own echo although b talks to the same echo.
	_ = a.SetReadDeadline(time.Now().Add(time.Second))
	for i := 0; i < 20; i++ {
		if _, err := a.WriteTo([]byte(fmt.Sprintf("a%02d", i)), udpAddr(e.UDPEcho)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.WriteTo([]byte(fmt.Sprintf("b%02d", i)), udpAddr(e.UDPEcho)); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 64)
	for pc, prefix := range map[net.PacketConn]string{a: "a", b: "b"} {
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		for i := 0; i < 20; i++ {
			n, _, err := pc.ReadFrom(buf)
			if err != nil || !strings.HasPrefix(string(buf[:n]), prefix) {
				t.Fatalf("%s got %q, %v", prefix, buf[:n], err)
			}
		}
	}
}

// A STUN-like exchange: a binding request with a transaction id, answered with the mapped address (the sender as the
// responder sees it) and the same id, from two responders; both see one mapping.
func TestXUDPStunLike(t *testing.T) {
	e := fixture(t)
	pc := listen(t, newNode(t, nodeConfig(e, kindRealityVision)))
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req, 0x0001) // binding request
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	var mapped [2]string
	for i, port := range []int{e.UDPWho, e.UDPWho2} {
		copy(req[8:], fmt.Sprintf("txn-%08d", i))
		got, from := exchange(t, pc, udpAddr(port), req)
		// The responder is the "who" server: it answers with the text of the mapped address.
		if !sameAddr(from, udpAddr(port)) {
			t.Fatalf("response from %v, want the responder %d", from, port)
		}
		mapped[i] = string(got)
	}
	if mapped[0] != mapped[1] || mapped[0] == "" {
		t.Fatalf("mappings differ across responders: %q", mapped)
	}
}

// Datagram size limits are errors, never silent drops, and an error leaves the association usable.
func TestXUDPSizeLimits(t *testing.T) {
	e := fixture(t)
	pc := listen(t, newNode(t, nodeConfig(e, kindRealityVision)))
	for _, size := range []int{1, 512, 1452, 4096, MaxDatagram} {
		msg := bytes.Repeat([]byte{byte(size)}, size)
		got, _ := exchange(t, pc, udpAddr(e.UDPEcho), msg)
		if !bytes.Equal(got, msg) {
			t.Fatalf("size %d came back as %d bytes", size, len(got))
		}
	}
	if _, err := pc.WriteTo(make([]byte, MaxDatagram+1), udpAddr(e.UDPEcho)); !errors.Is(err, syscall.EMSGSIZE) {
		t.Errorf("an oversize datagram: %v, want EMSGSIZE", err)
	}
	if _, err := pc.WriteTo(nil, udpAddr(e.UDPEcho)); err == nil {
		t.Error("an empty datagram was accepted")
	}
	for _, bad := range []net.Addr{nil, &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4)}, &outbound.HostAddr{Host: "", Port: 5}, &outbound.HostAddr{Host: strings.Repeat("a", 256), Port: 5}, &net.UDPAddr{Port: 5}} {
		if _, err := pc.WriteTo([]byte("x"), bad); err == nil {
			t.Errorf("destination %v was accepted", bad)
		}
	}
	got, _ := exchange(t, pc, udpAddr(e.UDPEcho), []byte("still fine"))
	if string(got) != "still fine" {
		t.Fatalf("after the errors: %q", got)
	}
}

// A read deadline ends a blocked read without ending the association; Close wakes a blocked read and refuses writes.
func TestXUDPDeadlinesAndClose(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			pc := listen(t, newNode(t, nodeConfig(e, k)))
			// Before anything is written (the stream has not started) and while idle after traffic.
			for _, when := range []string{"before the first datagram", "idle"} {
				if when == "idle" {
					_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
					exchange(t, pc, udpAddr(e.UDPEcho), []byte("x"))
				}
				_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				start := time.Now()
				_, _, err := pc.ReadFrom(make([]byte, 16))
				if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 2*time.Second {
					t.Fatalf("%s: %v after %v", when, err, time.Since(start))
				}
			}
			// The association still works, and a late reply is still delivered.
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, _ := exchange(t, pc, udpAddr(e.UDPEcho), []byte("after the timeouts"))
			if string(got) != "after the timeouts" {
				t.Fatalf("got %q", got)
			}
			// A deadline in the past wakes a read that is already blocked.
			woke := make(chan error, 1)
			_ = pc.SetReadDeadline(time.Time{})
			go func() { _, _, err := pc.ReadFrom(make([]byte, 16)); woke <- err }()
			time.Sleep(100 * time.Millisecond)
			_ = pc.SetReadDeadline(time.Now().Add(-time.Second))
			select {
			case err := <-woke:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("woken by a past deadline: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("a past deadline did not wake the read")
			}
			// Close wakes a blocked read.
			_ = pc.SetReadDeadline(time.Time{})
			go func() { _, _, err := pc.ReadFrom(make([]byte, 16)); woke <- err }()
			time.Sleep(100 * time.Millisecond)
			start := time.Now()
			_ = pc.Close()
			select {
			case err := <-woke:
				if err == nil || errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > time.Second {
					t.Fatalf("read after Close: %v after %v", err, time.Since(start))
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not wake the read")
			}
			if _, err := pc.WriteTo([]byte("x"), udpAddr(e.UDPEcho)); err == nil {
				t.Fatal("write after Close")
			}
			if _, _, err := pc.ReadFrom(make([]byte, 16)); err == nil {
				t.Fatal("read after Close")
			}
			_ = pc.Close() // twice
		})
	}
}

// ResetSession ends a ListenUDP in progress and leaves established associations; node Close ends associations and
// refuses new ones.
func TestXUDPResetAndClose(t *testing.T) {
	e := fixture(t)
	stuck := func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	cfg := nodeConfig(e, kindRealityVision)
	cfg.Dialer = outbound.Dialer{DialTCP: stuck}
	o, _ := New(cfg)
	defer o.Close()
	errc := make(chan error, 1)
	go func() { _, err := o.ListenUDP(context.Background()); errc <- err }()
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

	good := newNode(t, nodeConfig(e, kindRealityVision))
	pc := listen(t, good)
	exchange(t, pc, udpAddr(e.UDPEcho), []byte("before"))
	good.ResetSession()
	got, _ := exchange(t, pc, udpAddr(e.UDPEcho), []byte("an established association stays"))
	if string(got) != "an established association stays" {
		t.Fatalf("got %q", got)
	}
	exchange(t, listen(t, good), udpAddr(e.UDPEcho), []byte("and new ones connect"))

	woke := make(chan error, 1)
	_ = pc.SetReadDeadline(time.Time{})
	go func() { _, _, err := pc.ReadFrom(make([]byte, 16)); woke <- err }()
	time.Sleep(100 * time.Millisecond)
	_ = good.Close()
	select {
	case err := <-woke:
		if err == nil {
			t.Fatal("read of a closed node's association returned data")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("node Close did not wake the association's read")
	}
	if _, err := good.ListenUDP(context.Background()); !errors.Is(err, outbound.ErrClosed) {
		t.Fatalf("ListenUDP after Close: %v", err)
	}
	if !good.SupportsUDP() {
		t.Error("SupportsUDP")
	}
}

// A refused server is an immediate error from ListenUDP, not a hang.
func TestXUDPDialFailureIsImmediate(t *testing.T) {
	e := fixture(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	cfg := nodeConfig(e, kindRealityVision)
	cfg.Server, cfg.Port = hostPort(addr)
	o := newNode(t, cfg)
	start := time.Now()
	if _, err := o.ListenUDP(context.Background()); err == nil || time.Since(start) > time.Second {
		t.Fatalf("refused: %v after %v", err, time.Since(start))
	}
}

// Writers on several goroutines and a reader (run with -race): frames are never interleaved on the stream.
func TestXUDPConcurrentWriters(t *testing.T) {
	e := fixture(t)
	for _, k := range []nodeKind{kindRealityVision, kindTCP} {
		t.Run(k.String(), func(t *testing.T) {
			pc := listen(t, newNode(t, nodeConfig(e, k)))
			const writers, each = 8, 50
			// Keep all writers racing without overflowing the loopback UDP
			// receive queue on small CI runners. Every reply is still checked.
			pending := make(chan struct{}, 64)
			done := make(chan struct{})
			defer close(done)
			var wg sync.WaitGroup
			for w := 0; w < writers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					d := []*net.UDPAddr{udpAddr(e.UDPEcho), udpAddr(e.UDPEcho2), udpAddr6(e.UDPEcho6)}[w%3]
					for i := 0; i < each; i++ {
						select {
						case pending <- struct{}{}:
						case <-done:
							return
						}
						msg := bytes.Repeat([]byte(fmt.Sprintf("w%d-%03d;", w, i)), 1+i%40)
						if _, err := pc.WriteTo(msg, d); err != nil {
							t.Error(err)
							return
						}
					}
				}()
			}
			seen := map[string]int{}
			b := make([]byte, 4096)
			for i := 0; i < writers*each; i++ {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					t.Fatalf("after %d replies: %v", i, err)
				}
				p := string(b[:n])
				var w, k int
				if _, err := fmt.Sscanf(p, "w%d-%03d;", &w, &k); err != nil || p != strings.Repeat(fmt.Sprintf("w%d-%03d;", w, k), 1+k%40) {
					t.Fatalf("a mangled reply %.40q", p)
				}
				d := []*net.UDPAddr{udpAddr(e.UDPEcho), udpAddr(e.UDPEcho2), udpAddr6(e.UDPEcho6)}[w%3]
				if !sameAddr(from, d) {
					t.Fatalf("reply of writer %d from %v, want %v", w, from, d)
				}
				seen[fmt.Sprintf("%d/%d", w, k)]++
				select {
				case <-pending:
				default:
					t.Fatal("reply without an outstanding write")
				}
			}
			wg.Wait()
			if len(seen) != writers*each {
				t.Fatalf("%d distinct replies, want %d", len(seen), writers*each)
			}
		})
	}
}

// --- The framing against Xray's own implementation, without a network ---

// pipeConn is an association over an in-memory stream, for the framing tests.
type pipeStream struct{ net.Conn }

func newPipeAssoc(t *testing.T) (*xudpConn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return newXUDPConn(pipeStream{a}), b
}

// What we write, Xray's reader (the server's decoder of the same format) reads: the New frame with the destination
// and the global id, then Keep frames with the destination of each datagram.
func TestXUDPWireFormatAgainstXray(t *testing.T) {
	c, peer := newPipeAssoc(t)
	dests := []net.Addr{
		udpAddr(53), udpAddr6(5353), &outbound.HostAddr{Host: "example.com", Port: 443},
		&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 65535},
	}
	go func() {
		for i, d := range dests {
			if _, err := c.WriteTo([]byte(fmt.Sprintf("payload %d", i)), d); err != nil {
				t.Error(err)
			}
		}
	}()
	// Frame 1 is a New frame: meta (id, status 1, option 1, network 2, address, global id), then the data.
	read := func(n int) []byte {
		b := make([]byte, n)
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(peer, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	meta := read(2)
	m := read(int(meta[0])<<8 | int(meta[1]))
	if m[2] != 1 || m[3] != 1 || m[4] != 2 {
		t.Fatalf("New frame meta % x", m)
	}
	if want := []byte{0x00, 0x35, 1, 127, 0, 0, 1}; !bytes.Equal(m[5:12], want) {
		t.Fatalf("New frame destination % x, want % x", m[5:12], want)
	}
	if !bytes.Equal(m[12:], c.id[:]) {
		t.Fatalf("global id % x, want % x", m[12:], c.id)
	}
	dl := read(2)
	if data := read(int(dl[0])<<8 | int(dl[1])); string(data) != "payload 0" {
		t.Fatalf("data %q", data)
	}
	// The rest decoded by Xray's own reader (it needs the whole stream from a frame boundary, with the first frame
	// being the New one it has consumed: Keep frames only).
	r := xudp.NewPacketReader(peer)
	for i, d := range dests[1:] {
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("Xray's reader, frame %d: %v", i+1, err)
		}
		b := mb[0]
		if got := string(b.Bytes()); got != fmt.Sprintf("payload %d", i+1) {
			t.Fatalf("payload %q", got)
		}
		if b.UDP == nil || b.UDP.Port.Value() != uint16(portOf(d)) || !strings.Contains(strings.ToLower(b.UDP.Address.String()), strings.ToLower(hostOf(d))) {
			t.Fatalf("frame %d destination %v, want %v", i+1, b.UDP, d)
		}
		buf.ReleaseMulti(mb)
	}
}

func portOf(a net.Addr) int {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.Port
	case *outbound.HostAddr:
		return int(a.Port)
	}
	return 0
}

func hostOf(a net.Addr) string {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.IP.String()
	case *outbound.HostAddr:
		return a.Host
	}
	return ""
}

// What Xray's writer produces (the server's frames), we read: with and without an address, keep-alive frames in
// between, a frame without data, a frame in pieces with read deadlines in the middle of it.
func TestXUDPReadsXrayFrames(t *testing.T) {
	c, peer := newPipeAssoc(t)
	// The destination of the New frame, for an unaddressed reply.
	go func() {
		b := make([]byte, 4096)
		for {
			if _, err := peer.Read(b); err != nil {
				return
			}
		}
	}()
	if _, err := c.WriteTo([]byte("hello"), udpAddr(7)); err != nil {
		t.Fatal(err)
	}

	enc := func(dest *xnet.Destination, payload string) []byte {
		var out bytes.Buffer
		w := xudp.NewPacketWriter(&bufWriter{&out}, xnet.UDPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), 7), [8]byte{})
		w.Dest.Network = xnet.Network_Unknown // a Keep frame, not a New one
		b := buf.New()
		_, _ = b.WriteString(payload)
		b.UDP = dest
		if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	frames := [][]byte{
		enc(&xnet.Destination{Network: xnet.Network_UDP, Address: xnet.IPAddress(net.IPv4(10, 1, 2, 3)), Port: 9}, "v4"),
		enc(&xnet.Destination{Network: xnet.Network_UDP, Address: xnet.IPAddress(net.ParseIP("2001:db8::5")), Port: 10}, "v6"),
		enc(&xnet.Destination{Network: xnet.Network_UDP, Address: xnet.DomainAddress("host.example"), Port: 11}, "name"),
		enc(nil, "no address"),
	}
	keepAlive := []byte{0, 4, 0, 0, 4, 0} // meta: id 0, status 4, option 0
	end := []byte{0, 4, 0, 0, 3, 0}
	go func() {
		// Piecewise, with pauses: the reader sees a frame split anywhere.
		var all []byte
		all = append(all, keepAlive...)
		for _, f := range frames {
			all = append(all, f...)
			all = append(all, keepAlive...)
		}
		all = append(all, end...)
		for i := 0; i < len(all); i += 3 {
			end := min(i+3, len(all))
			_, _ = peer.Write(all[i:end])
			if i%30 == 0 {
				time.Sleep(15 * time.Millisecond)
			}
		}
	}()
	want := []struct {
		data string
		from string
	}{{"v4", "10.1.2.3:9"}, {"v6", "[2001:db8::5]:10"}, {"name", "host.example:11"}, {"no address", "127.0.0.1:7"}}
	b := make([]byte, 100)
	for _, w := range want {
		var n int
		var from net.Addr
		var err error
		for {
			// A deadline that fires in the middle of a frame loses nothing.
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
			n, from, err = c.ReadFrom(b)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			break
		}
		if err != nil || string(b[:n]) != w.data || from.String() != w.from {
			t.Fatalf("got %q from %v (%v), want %q from %s", b[:n], from, err, w.data, w.from)
		}
	}
	// An End frame ends the association.
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := c.ReadFrom(b); !errors.Is(err, io.EOF) {
		t.Fatalf("End frame: %v", err)
	}
	if _, err := c.WriteTo([]byte("x"), udpAddr(7)); err == nil {
		t.Fatal("write after the server ended the association")
	}
}

// A datagram larger than the reader's buffer is truncated, as UDP does, and the stream stays in step.
// A frame with the error option ends the association with an error, not a clean end.
func TestXUDPServerErrorOptionEndsTheAssociation(t *testing.T) {
	c, peer := newPipeAssoc(t)
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	if _, err := c.WriteTo([]byte("x"), udpAddr(7)); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = peer.Write([]byte{0, 4, 0, 0, 3, 2}) }() // End, error
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := c.ReadFrom(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("error frame: %v", err)
	}
}

// A malformed frame ends the association (an unknown status, a meta length out of range, a New frame from the server).
func TestXUDPMalformedFramesEndTheAssociation(t *testing.T) {
	for name, frame := range map[string][]byte{
		"unknown status":     {0, 4, 0, 0, 9, 0},
		"meta too short":     {0, 2, 0, 0},
		"meta too long":      {0xff, 0xff},
		"new from server":    {0, 4, 0, 0, 1, 0},
		"address truncated":  {0, 7, 0, 0, 2, 1, 2, 0, 80, 0, 1, 'x'},
		"bad address type":   {0, 11, 0, 0, 2, 1, 2, 0, 80, 9, 1, 2, 3, 0, 1, 'x'},
		"domain length lies": {0, 11, 0, 0, 2, 1, 2, 0, 80, 2, 200, 'a', 'b', 0, 1, 'x'},
	} {
		t.Run(name, func(t *testing.T) {
			c, peer := newPipeAssoc(t)
			go func() { _, _ = io.Copy(io.Discard, peer) }()
			if _, err := c.WriteTo([]byte("x"), udpAddr(7)); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = peer.Write(frame) }()
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			_, _, err := c.ReadFrom(make([]byte, 16))
			if err == nil {
				t.Fatal("a malformed frame was accepted")
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("not rejected: %v", err)
			}
		})
	}
}

func TestXUDPTruncatesIntoSmallBuffer(t *testing.T) {
	c, peer := newPipeAssoc(t)
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	if _, err := c.WriteTo([]byte("x"), udpAddr(7)); err != nil {
		t.Fatal(err)
	}
	go func() {
		for _, s := range []string{strings.Repeat("A", 3000), "next"} {
			f := []byte{0, 0, 0, 0, 2, 1}
			f[1] = byte(len(f) - 2)
			f = append(f, byte(len(s)>>8), byte(len(s)))
			f = append(f, s...)
			_, _ = peer.Write(f)
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	small := make([]byte, 16)
	if n, _, err := c.ReadFrom(small); err != nil || n != 16 {
		t.Fatalf("truncated read: %d, %v", n, err)
	}
	if n, _, err := c.ReadFrom(small); err != nil || string(small[:n]) != "next" {
		t.Fatalf("after the truncated one: %q, %v", small[:n], err)
	}
}

type bufWriter struct{ w *bytes.Buffer }

func (b *bufWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, x := range mb {
		b.w.Write(x.Bytes())
	}
	buf.ReleaseMulti(mb)
	return nil
}

var _ = vlesstest.UUID
