package anytls

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// uotConn is a datagram association over one stream: UDP over TCP, version 2, in its packet mode. The request (a
// zero byte for "not connected" and a first destination) goes out in front of the first datagram; every datagram is
// then "address, length, data" in both directions, so one association talks to any number of destinations.
type uotConn struct {
	st *stream

	wmu     sync.Mutex
	started bool

	rmu sync.Mutex
	r   *bufio.Reader
}

func newUoT(st *stream) *uotConn {
	return &uotConn{st: st, r: bufio.NewReaderSize(st, 4<<10)}
}

var errTooBig = errors.New("anytls: datagram too large")

func (c *uotConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 0xFFFF {
		return 0, errTooBig
	}
	var (
		ip   netip.Addr
		host string
		port uint16
	)
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return 0, errAddr
		}
		ap := a.AddrPort()
		if !ap.IsValid() {
			return 0, errAddr
		}
		ip, port = ap.Addr().Unmap(), ap.Port()
	case *outbound.HostAddr:
		host, port = a.Host, a.Port
	case nil:
		return 0, errAddr
	default:
		h, ps, err := net.SplitHostPort(addr.String())
		if err != nil {
			return 0, errAddr
		}
		n, err := net.LookupPort("udp", ps)
		if err != nil {
			return 0, errAddr
		}
		host, port = h, uint16(n)
	}
	if !ip.IsValid() {
		if parsed, err := netip.ParseAddr(host); err == nil {
			ip = parsed.Unmap()
		} else if host == "" || len(host) > 255 {
			return 0, errAddr
		}
	}
	var addrLen int
	if ip.IsValid() {
		if ip.Is4() {
			addrLen = 1 + 4 + 2
		} else {
			addrLen = 1 + 16 + 2
		}
	} else {
		addrLen = 1 + 1 + len(host) + 2
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	need := addrLen + 2 + len(p)
	if !c.started {
		need += 1 + addrLen
	}
	bp := getBuf(need)
	b := (*bp)[:0]
	defer putBuf(bp)
	if !c.started {
		b = append(b, 0) // not connected: destinations come with the datagrams
		if ip.IsValid() {
			b = appendSocksIP(b, ip, port)
		} else {
			var err error
			if b, err = appendSocksAddr(b, host, port); err != nil {
				return 0, err
			}
		}
	}
	if ip.IsValid() {
		b = appendUoTIP(b, ip, port)
	} else {
		var err error
		if b, err = appendUoTAddr(b, host, port); err != nil {
			return 0, err
		}
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
	b = append(b, p...)
	if _, err := c.st.Write(b); err != nil {
		return 0, err
	}
	c.started = true
	return len(p), nil
}

func (c *uotConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.ReadFromLazy(func() []byte { return p })
}

func (c *uotConn) ReadFromLazy(buffer func() []byte) (int, net.Addr, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	fam, err := c.r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var addr net.Addr
	var ab [16]byte
	switch fam {
	case uotIPv4, uotIPv6:
		n := 4
		if fam == uotIPv6 {
			n = 16
		}
		if _, err := io.ReadFull(c.r, ab[:n]); err != nil {
			return 0, nil, unexpected(err)
		}
		port, err := c.readUint16()
		if err != nil {
			return 0, nil, err
		}
		ip, _ := netip.AddrFromSlice(ab[:n])
		addr = &net.UDPAddr{IP: ip.Unmap().AsSlice(), Port: int(port)}
	case uotFQDN:
		l, err := c.r.ReadByte()
		if err != nil {
			return 0, nil, unexpected(err)
		}
		name := make([]byte, l)
		if _, err := io.ReadFull(c.r, name); err != nil {
			return 0, nil, unexpected(err)
		}
		port, err := c.readUint16()
		if err != nil {
			return 0, nil, err
		}
		addr = &outbound.HostAddr{Host: string(name), Port: port}
	default:
		return 0, nil, errors.New("anytls: unknown address type in a UDP over TCP packet")
	}
	size, err := c.readUint16()
	if err != nil {
		return 0, nil, err
	}
	p := buffer()
	n := min(int(size), len(p))
	if _, err := io.ReadFull(c.r, p[:n]); err != nil {
		return 0, nil, unexpected(err)
	}
	if rest := int(size) - n; rest > 0 { // a datagram longer than the buffer is cut, as UDP does
		if _, err := c.r.Discard(rest); err != nil {
			return 0, nil, unexpected(err)
		}
	}
	return n, addr, nil
}

func (c *uotConn) readUint16() (uint16, error) {
	var b [2]byte
	if _, err := io.ReadFull(c.r, b[:]); err != nil {
		return 0, unexpected(err)
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// unexpected: the stream ended inside a packet.
func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (c *uotConn) Close() error                       { return c.st.Close() }
func (c *uotConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *uotConn) SetDeadline(t time.Time) error      { return c.st.SetDeadline(t) }
func (c *uotConn) SetReadDeadline(t time.Time) error  { return c.st.SetReadDeadline(t) }
func (c *uotConn) SetWriteDeadline(t time.Time) error { return c.st.SetWriteDeadline(t) }
