// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package vless

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// XUDP is how VLESS carries UDP: the connection's command is "mux" for the placeholder destination v1.mux.cool:666, and
// the stream is a sequence of frames, one per datagram, in Xray's Mux.cool framing with the extension for UDP that
// names the destination of every datagram:
//
//	frame   = meta length (2) | meta | [data length (2) | data]
//	meta    = session id (2, always 0) | status (1) | option (1) | [network (1) = 2 | port (2) | address] | [global id (8)]
//	status  = 1 New (the first frame: network, destination, global id), 2 Keep (a datagram; the destination is
//	          repeated on every one), 3 End, 4 KeepAlive
//	option  = bit 0: data follows, bit 1: the sender ended the session because of an error
//	address = type (1: IPv4, 2: domain, 3: IPv6) | 4 bytes, length (1) + name, or 16 bytes
//
// The server's frames carry the same, so a reply says where it came from. One connection is one association: it
// carries every destination of the datagrams written to it (a destination the server resolves or reaches itself) and
// is not shared with another association (no pooling). Datagrams ride a reliable stream here, so they arrive in order
// and are never lost in the tunnel; a stalled link shows up as a blocked write, the congestion signal.
//
// The framing and the placeholder come from Xray-core common/xudp and common/mux (reading them for the format only: the
// code below is our own byte-slice implementation, with none of Xray's buffer pool, so a datagram is one allocation-free
// write and the limits are ours to state).
//
// Adapted from Xray-core common/xudp/xudp.go and common/mux/frame.go (MPL-2.0).
const (
	xudpHost = "v1.mux.cool"
	xudpPort = 666

	// MaxDatagram is the largest datagram a frame carries. Xray's own client drops anything over 8192-666 bytes
	// without a word (its buffer size less a reserve), and its server reads a frame into one 8192-byte buffer; this
	// outbound refuses the datagram with EMSGSIZE instead. Normal datagrams (a DNS answer, QUIC at 1200 to 1452 bytes,
	// RTP, STUN) are far below.
	MaxDatagram = 8192 - 666

	xudpNew       = 1
	xudpKeep      = 2
	xudpEnd       = 3
	xudpKeepAlive = 4
	xudpOptData   = 1
	xudpOptError  = 2
	xudpNetUDP    = 2

	addrIPv4   = 1
	addrDomain = 2
	addrIPv6   = 3

	// maxMeta is the longest frame metadata a peer may send (Xray refuses more than 512 bytes).
	maxMeta = 512
	// readChunk is how much free room a read from the stream is given at least: several small frames per read.
	readChunk = 2048
)

var (
	errEmptyDatagram = errors.New("XUDP cannot carry an empty datagram")
	errBadAddress    = errors.New("invalid datagram destination")
	errBadFrame      = errors.New("malformed XUDP frame")
	errServerClosed  = fmt.Errorf("the server ended the association: %w", net.ErrClosed)
)

// ListenUDP opens an association: a connection to the server that carries every datagram written to it, and every
// reply the server sends back, with the address each came from. The dial is the TCP dial (same handshake, same
// context rules, same Reality key-exchange memory); the XUDP frames start with the first datagram.
func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	f, err := n.open(ctx, "", 0, true)
	if err != nil {
		return nil, err
	}
	return newXUDPConn(f), nil
}

// newXUDPConn makes an association over s. The global id lets a server keep the association's UDP socket for a client
// that reconnects with the same id (Xray derives it from the client's source address and a process-wide key). An
// association here is never resumed, so the id is random per association and carries nothing about the client or the
// process; see globalID.
func newXUDPConn(s xudpStream) *xudpConn { return &xudpConn{s: s, id: globalID()} }

// globalID is the 8-byte identifier of a New frame. Xray's client hashes the inbound's source address with a process
// key (XRAY_XUDP_BASEKEY or random) so that a reconnecting client lands on the same server-side UDP socket; AppRoute
// has no such base key: the id is random for each association, so an association is never attached to another's
// server-side socket (not after a reconnect, not by a source port that is used again) and the server forgets the
// socket with the connection.
func globalID() (id [8]byte) {
	_, _ = rand.Read(id[:])
	return id
}

// xudpStream is what an association rides on: the VLESS flow.
type xudpStream interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
}

// xudpConn is one association as a net.PacketConn.
type xudpConn struct {
	s      xudpStream
	closed atomic.Bool
	id     [8]byte

	wmu    sync.Mutex
	opened bool // the New frame is out

	// first is where an unaddressed reply came from: the destination of the New frame.
	first atomic.Pointer[net.Addr]

	rmu      sync.Mutex
	peek     [16]byte // where the wait for the next frame reads to, so an idle association holds no buffer
	rb       []byte   // unread bytes are rb[r:w]; nil when there are none
	rbp      *[]byte  // rb's pool entry, nil for a buffer of its own
	r, w     int
	lastFrom [19]byte // the raw address of the previous reply, for reusing its net.Addr
	lastN    int
	lastAddr net.Addr
}

var readPool = sync.Pool{New: func() any { b := make([]byte, 2*readChunk); return &b }}

var framePool = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// appendAddr writes the destination of a datagram: port, type, address.
func appendAddr(b []byte, addr net.Addr) ([]byte, net.Addr, error) {
	var (
		ip   netip.Addr
		host string
		port uint16
	)
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return b, nil, errBadAddress
		}
		var ok bool
		if ip, ok = netip.AddrFromSlice(a.IP); !ok {
			return b, nil, errBadAddress
		}
		port = uint16(a.Port)
	case *outbound.HostAddr:
		if a == nil {
			return b, nil, errBadAddress
		}
		host, port = a.Host, a.Port
	case nil:
		return b, nil, errBadAddress
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			h, p, err := net.SplitHostPort(addr.String())
			if err != nil {
				return b, nil, errBadAddress
			}
			pn, err := parsePort(p)
			if err != nil {
				return b, nil, errBadAddress
			}
			host, port = h, pn
		} else {
			ip, port = ap.Addr(), ap.Port()
		}
	}
	if port == 0 {
		return b, nil, errBadAddress
	}
	if host != "" {
		if parsed, err := netip.ParseAddr(host); err == nil {
			ip, host = parsed, ""
		}
	}
	b = append(b, byte(port>>8), byte(port))
	switch {
	case host != "":
		if len(host) > 255 {
			return b, nil, errBadAddress
		}
		b = append(b, addrDomain, byte(len(host)))
		b = append(b, host...)
	case ip.Is4() || ip.Is4In6():
		v := ip.Unmap().As4()
		b = append(b, addrIPv4)
		b = append(b, v[:]...)
	case ip.IsValid():
		v := ip.As16()
		b = append(b, addrIPv6)
		b = append(b, v[:]...)
	default:
		return b, nil, errBadAddress
	}
	return b, addr, nil
}

func parsePort(s string) (uint16, error) {
	var n uint32
	if s == "" {
		return 0, errBadAddress
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errBadAddress
		}
		n = n*10 + uint32(c-'0')
		if n > 65535 {
			return 0, errBadAddress
		}
	}
	return uint16(n), nil
}

func (c *xudpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, errEmptyDatagram
	}
	if len(p) > MaxDatagram {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	bp := framePool.Get().(*[]byte)
	defer framePool.Put(bp)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	// meta length (filled in below), session id 0, status, option, network
	b := append((*bp)[:0], 0, 0, 0, 0)
	if !c.opened {
		b = append(b, xudpNew, xudpOptData, xudpNetUDP)
	} else {
		b = append(b, xudpKeep, xudpOptData, xudpNetUDP)
	}
	var canon net.Addr
	var err error
	if b, canon, err = appendAddr(b, addr); err != nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: err}
	}
	if !c.opened {
		b = append(b, c.id[:]...)
	}
	meta := len(b) - 2
	b[0], b[1] = byte(meta>>8), byte(meta)
	b = append(b, byte(len(p)>>8), byte(len(p)))
	b = append(b, p...)
	if !c.opened {
		// Before the write: the reply to the New frame may be read before the write returns.
		c.first.Store(&canon)
	}
	_, err = c.s.Write(b)
	*bp = b
	if err != nil {
		return 0, err
	}
	c.opened = true
	return len(p), nil
}

// fill makes at least n unread bytes available in the buffer. On an error the bytes already read stay: a read that
// timed out in the middle of a frame goes on from there at the next call.
//
// An association that waits for its next datagram holds no read buffer: with nothing buffered the wait is a read into a
// few inline bytes, and only the arrival of data takes a buffer from the pool (it goes back once everything in it has
// been consumed). Idle associations are the usual state of a UDP flow, and a buffer each would be most of their memory.
func (c *xudpConn) fill(n int) error {
	for c.w-c.r < n {
		if c.rb == nil {
			m, err := c.s.Read(c.peek[:])
			if m == 0 {
				if err != nil {
					return err
				}
				continue
			}
			bp := readPool.Get().(*[]byte)
			c.rbp, c.rb = bp, *bp
			c.r, c.w = 0, copy(c.rb, c.peek[:m])
			if err != nil && c.w < n {
				return err
			}
			continue
		}
		if avail := c.w - c.r; len(c.rb)-c.w < readChunk {
			if len(c.rb) >= n && len(c.rb)-avail >= readChunk {
				copy(c.rb, c.rb[c.r:c.w]) // room at the front: move the unread bytes there
				c.r, c.w = 0, avail
			} else {
				size := max(len(c.rb), 2*readChunk)
				for size < n || size-avail < readChunk {
					size *= 2
				}
				nb := make([]byte, size)
				c.w = copy(nb, c.rb[c.r:c.w])
				c.r, c.rb, c.rbp = 0, nb, nil // a buffer that outgrew the pool's is not given back
			}
		}
		m, err := c.s.Read(c.rb[c.w:])
		c.w += m
		if err != nil && c.w-c.r < n {
			return err
		}
	}
	return nil
}

func (c *xudpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.ReadFromLazy(func() []byte { return p })
}

func (c *xudpConn) ReadFromLazy(buffer func() []byte) (int, net.Addr, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		if err := c.fill(2); err != nil {
			return 0, nil, c.readErr(err)
		}
		meta := int(c.rb[c.r])<<8 | int(c.rb[c.r+1])
		if meta < 4 || meta > maxMeta {
			return 0, nil, c.fatal(errBadFrame)
		}
		if err := c.fill(2 + meta); err != nil {
			return 0, nil, c.readErr(err)
		}
		m := c.rb[c.r+2 : c.r+2+meta]
		status, opt := m[2], m[3]
		hasData := opt&xudpOptData != 0
		if opt&xudpOptError != 0 {
			// The server gave up on the association (whatever the status of the frame says).
			return 0, nil, c.fatal(errServerClosed)
		}
		total := 2 + meta
		var dlen int
		if hasData {
			if err := c.fill(total + 2); err != nil {
				return 0, nil, c.readErr(err)
			}
			dlen = int(c.rb[c.r+total])<<8 | int(c.rb[c.r+total+1])
			total += 2
			if err := c.fill(total + dlen); err != nil {
				return 0, nil, c.readErr(err)
			}
			m = c.rb[c.r+2 : c.r+2+meta] // the buffer may have moved
		}
		switch status {
		case xudpKeep:
			if !hasData || dlen == 0 {
				c.consume(total + dlen)
				continue
			}
			from, err := c.source(m[4:])
			if err != nil {
				return 0, nil, c.fatal(err)
			}
			n := copy(buffer(), c.rb[c.r+total:c.r+total+dlen])
			c.consume(total + dlen)
			return n, from, nil
		case xudpKeepAlive:
			c.consume(total + dlen)
		case xudpEnd:
			c.consume(total + dlen)
			return 0, nil, c.fatal(io.EOF)
		default:
			return 0, nil, c.fatal(errBadFrame)
		}
	}
}

// consume drops n bytes of the buffer and gives it back once it is empty.
func (c *xudpConn) consume(n int) {
	c.r += n
	if c.r == c.w {
		if c.rbp != nil {
			readPool.Put(c.rbp)
		}
		c.rb, c.rbp, c.r, c.w = nil, nil, 0, 0
	}
}

// source is where a reply came from: the address in the frame, or the New frame's destination when the frame has none.
func (c *xudpConn) source(tail []byte) (net.Addr, error) {
	if len(tail) == 0 || tail[0] != xudpNetUDP {
		if a := c.first.Load(); a != nil {
			return *a, nil
		}
		return &net.UDPAddr{}, nil
	}
	raw := tail[1:]
	if len(raw) < 3 {
		return nil, errBadFrame
	}
	var need int
	switch raw[2] {
	case addrIPv4:
		need = 2 + 1 + 4
	case addrIPv6:
		need = 2 + 1 + 16
	case addrDomain:
		if len(raw) < 4 {
			return nil, errBadFrame
		}
		need = 2 + 1 + 1 + int(raw[3])
	default:
		return nil, errBadFrame
	}
	if len(raw) < need {
		return nil, errBadFrame
	}
	raw = raw[:need]
	// The answers of one conversation repeat their source.
	if c.lastAddr != nil && c.lastN == need && need <= len(c.lastFrom) && string(c.lastFrom[:need]) == string(raw) {
		return c.lastAddr, nil
	}
	port := uint16(raw[0])<<8 | uint16(raw[1])
	var a net.Addr
	switch raw[2] {
	case addrIPv4:
		a = &net.UDPAddr{IP: net.IPv4(raw[3], raw[4], raw[5], raw[6]), Port: int(port)}
	case addrIPv6:
		ip := make(net.IP, 16)
		copy(ip, raw[3:])
		a = &net.UDPAddr{IP: ip, Port: int(port)}
	default:
		a = &outbound.HostAddr{Host: string(raw[4:]), Port: port}
	}
	if need <= len(c.lastFrom) {
		copy(c.lastFrom[:], raw)
		c.lastN, c.lastAddr = need, a
	}
	return a, nil
}

// readErr reports an error of the stream: a deadline is the caller's to handle, anything else ends the association.
func (c *xudpConn) readErr(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return os.ErrDeadlineExceeded
	}
	return c.fatal(err)
}

func (c *xudpConn) fatal(err error) error {
	_ = c.Close()
	return err
}

func (c *xudpConn) Close() error {
	c.closed.Store(true)
	return c.s.Close()
}

func (c *xudpConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (c *xudpConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *xudpConn) SetReadDeadline(t time.Time) error { return c.s.SetReadDeadline(t) }

// SetWriteDeadline is accepted and ignored: a write on a TLS connection that times out leaves it unusable, and a
// datagram that has to wait for the stream is the congestion signal, not an error.
func (c *xudpConn) SetWriteDeadline(time.Time) error { return nil }
