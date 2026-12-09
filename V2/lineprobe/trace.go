// Package lineprobe tells which line the path from this Mac to a server takes (docs/specs/LR1-node-line.md): an
// unprivileged ICMP traceroute that sends every TTL at once (Trace), and a pure classification of the hops it found against
// a small table of backbone prefixes (Classify). It describes the outbound path from this network only; nothing here knows
// the return path.
//
// The backbone prefixes are public facts about who runs which address range, written down as data; none of them is copied
// from NextTrace, BestTrace or any other tool.
package lineprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const (
	// MaxTTL is how many hops a trace looks at.
	MaxTTL = 24
	// window is how long replies are read when the server never answers.
	window = 3 * time.Second
	// grace is how long the nearer hops are waited for once the server has answered: a hop that has not answered by then
	// (the server's round trip plus this) is not going to.
	grace = 800 * time.Millisecond
)

// ErrUnsupported: the server has no IPv4 address (v1 traces IPv4 only).
var ErrUnsupported = errors.New("lineprobe: IPv4 servers only")

// SocketError: the ICMP socket could not be opened or written to (no network, or the system refuses ICMP datagram sockets).
// Reason is a short phrase for the controller; it holds no address.
type SocketError struct{ Reason string }

func (e *SocketError) Error() string { return "lineprobe: " + e.Reason }

// Hop is one router (or the server) that answered the probe sent with this TTL.
type Hop struct {
	TTL  int
	Addr netip.Addr
	RTT  time.Duration
}

// Path is what a trace found: the hops that answered, in TTL order. When Reached, the last hop is the server itself and
// nothing beyond it is kept; hops that never answered are simply absent.
type Path struct {
	Server  netip.Addr
	Hops    []Hop
	Reached bool
}

// RTT is the round trip to the server (the server hop's), 0 when it never answered.
func (p Path) RTT() time.Duration {
	if !p.Reached || len(p.Hops) == 0 {
		return 0
	}
	return p.Hops[len(p.Hops)-1].RTT
}

// packetConn is the part of the ICMP socket Trace uses; the tests replace it.
type packetConn interface {
	SetTTL(ttl int) error
	WriteTo(b []byte, to net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

type icmpConn struct {
	*icmp.PacketConn
	ip *ipv4.PacketConn
}

func (c icmpConn) SetTTL(ttl int) error { return c.ip.SetTTL(ttl) }

// open is the seam for tests: an unprivileged ICMP datagram socket.
var open = func() (packetConn, error) {
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	return icmpConn{c, c.IPv4PacketConn()}, nil
}

// traces numbers the traces of this process: the sequence number of a probe is trace<<5 | ttl, so a reply that belongs to
// another trace running at the same time is recognised and ignored.
var traces atomic.Uint32

func sequence(trace uint16, ttl int) uint16 { return trace<<5 | uint16(ttl) }

// Trace sends one ICMP echo per TTL (1...MaxTTL) at once and reads the answers until the server has answered and the nearer
// hops had their grace, or 3 s have passed. A hop that does not answer is missing from the path; a trace that finds nothing
// is a path without hops, not an error.
func Trace(ctx context.Context, server netip.Addr) (Path, error) {
	server = server.Unmap()
	if !server.Is4() {
		return Path{}, ErrUnsupported
	}
	c, err := open()
	if err != nil {
		return Path{}, &SocketError{Reason: "the ICMP socket cannot be opened"}
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
	defer stop()

	id := uint16(traces.Add(1)) & 0x7ff
	dst := &net.UDPAddr{IP: server.AsSlice()}
	var sent [MaxTTL + 1]time.Time
	failed := 0
	for ttl := 1; ttl <= MaxTTL; ttl++ {
		if err := c.SetTTL(ttl); err != nil {
			return Path{}, &SocketError{Reason: "the ICMP socket refuses the TTL"}
		}
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: int(id), Seq: int(sequence(id, ttl)), Data: []byte("approute")}}
		b, err := msg.Marshal(nil)
		if err != nil {
			return Path{}, err
		}
		sent[ttl] = time.Now()
		if _, err := c.WriteTo(b, dst); err != nil {
			failed++
		}
	}
	if failed == MaxTTL {
		return Path{}, &SocketError{Reason: "the network is not reachable"}
	}

	deadline := time.Now().Add(window)
	_ = c.SetReadDeadline(deadline)
	answers := map[int]Hop{}
	reached := 0 // the lowest TTL whose probe the server answered
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		now := time.Now()
		ttl, echo, ok := parseReply(buf[:n], id)
		if !ok {
			continue
		}
		addr := addrOf(from)
		if _, dup := answers[ttl]; dup || !addr.IsValid() || (echo && addr != server) {
			continue
		}
		answers[ttl] = Hop{TTL: ttl, Addr: addr, RTT: now.Sub(sent[ttl])}
		if echo && (reached == 0 || ttl < reached) {
			reached = ttl
			if d := now.Add(grace); d.Before(deadline) {
				deadline = d
				_ = c.SetReadDeadline(deadline)
			}
		}
		if reached > 0 && allAnswered(answers, reached) {
			break
		}
	}
	if ctx.Err() != nil {
		return Path{}, ctx.Err()
	}

	path := Path{Server: server, Reached: reached > 0}
	last := MaxTTL
	if reached > 0 {
		last = reached
	}
	for ttl := 1; ttl <= last; ttl++ {
		if h, ok := answers[ttl]; ok {
			path.Hops = append(path.Hops, h)
		}
	}
	return path, nil
}

func allAnswered(answers map[int]Hop, below int) bool {
	for ttl := 1; ttl < below; ttl++ {
		if _, ok := answers[ttl]; !ok {
			return false
		}
	}
	return true
}

func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

// parseReply reads one received ICMP message (the system strips the IP header of a datagram ICMP socket's packets) and returns
// the TTL of the probe it answers: an echo reply carries the probe's sequence number, a Time Exceeded message carries the
// start of the probe (the IP header and the first 8 bytes of the echo) it was sent for. ok is false for anything else and for
// a probe of another trace.
func parseReply(b []byte, trace uint16) (ttl int, echo, ok bool) {
	m, err := icmp.ParseMessage(1, b)
	if err != nil {
		return 0, false, false
	}
	var seq int
	switch body := m.Body.(type) {
	case *icmp.Echo:
		if m.Type != ipv4.ICMPTypeEchoReply {
			return 0, false, false
		}
		seq, echo = body.Seq, true
	case *icmp.TimeExceeded:
		d := body.Data
		if len(d) < 1 {
			return 0, false, false
		}
		ihl := int(d[0]&0x0f) * 4
		if ihl < 20 || len(d) < ihl+8 || d[ihl] != byte(ipv4.ICMPTypeEcho) {
			return 0, false, false
		}
		seq = int(d[ihl+6])<<8 | int(d[ihl+7])
	default:
		return 0, false, false
	}
	if uint16(seq)>>5 != trace {
		return 0, false, false
	}
	ttl = seq & 31
	if ttl < 1 || ttl > MaxTTL {
		return 0, false, false
	}
	return ttl, echo, true
}
