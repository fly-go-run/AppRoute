package outbound

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
)

// h2packets is one UDP association over the shared session. The upstream association blocks in Receive with no
// deadline, so one goroutine moves its datagrams into a small channel the deadline-aware ReadFrom waits on; when the
// channel is full the goroutine blocks and the upstream's own queue drops, which is the right place to lose them.
type h2packets struct {
	h *hy2
	s *h2session
	c hyclient.HyUDPConn

	rx   chan h2datagram
	done chan struct{}
	once sync.Once

	sendMu sync.Mutex // the upstream Send shares one buffer, and guards the destination cache
	lastTo netip.AddrPort
	lastTS string

	rdl   atomic.Int64 // read deadline, unix nanoseconds, 0 for none
	wake  chan struct{}
	rmu   sync.Mutex  // one reader at a time; guards timer
	timer *time.Timer // the reader's deadline timer, reused

	cacheMu  sync.Mutex
	lastFrom string
	lastAddr net.Addr
}

type h2datagram struct {
	data []byte
	from string
}

func newH2Packets(h *hy2, s *h2session, c hyclient.HyUDPConn) *h2packets {
	p := &h2packets{h: h, s: s, c: c, rx: make(chan h2datagram, 32), done: make(chan struct{}), wake: make(chan struct{}, 1)}
	go p.pump()
	return p
}

func (p *h2packets) pump() {
	for {
		data, from, err := p.c.Receive()
		if err != nil {
			// The upstream ends the association on its own only when the session is gone.
			select {
			case <-p.done:
			default:
				p.h.drop(p.s)
				p.shut()
			}
			return
		}
		select {
		case p.rx <- h2datagram{data, from}:
		case <-p.done:
			return
		}
	}
}

func (p *h2packets) shut() {
	p.once.Do(func() {
		close(p.done)
		_ = p.c.Close()
		if p.s != nil && p.h != nil {
			p.s.release(p.h)
		}
	})
}

func (p *h2packets) ReadFrom(b []byte) (int, net.Addr, error) {
	return p.ReadFromLazy(func() []byte { return b })
}

func (p *h2packets) ReadFromLazy(buffer func() []byte) (int, net.Addr, error) {
	// One timer per association, reused by every call: the engine sets a deadline before each read, and a timer made
	// per call is an allocation (264 bytes, 4 allocations) per datagram. Readers are serialised, which a packet
	// connection's reads are anyway; Close wakes the one that waits.
	p.rmu.Lock()
	defer p.rmu.Unlock()
	armed := false
	defer func() {
		if armed {
			p.timer.Stop()
		}
	}()
	for {
		var timeout <-chan time.Time
		if dl := p.rdl.Load(); dl != 0 {
			d := time.Until(time.Unix(0, dl))
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			if p.timer == nil {
				p.timer = time.NewTimer(d)
			} else {
				p.timer.Reset(d)
			}
			armed = true
			timeout = p.timer.C
		}
		select {
		case d := <-p.rx:
			return copy(buffer(), d.data), p.parse(d.from), nil
		case <-p.done:
			select { // a datagram that arrived before the close is still delivered
			case d := <-p.rx:
				return copy(buffer(), d.data), p.parse(d.from), nil
			default:
			}
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-p.wake:
		}
	}
}

// parse turns the server's "host:port" into an address; the answers of one conversation repeat, so the last is kept.
func (p *h2packets) parse(from string) net.Addr {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if p.lastAddr != nil && p.lastFrom == from {
		return p.lastAddr
	}
	var a net.Addr
	if ap, err := netip.ParseAddrPort(from); err == nil {
		a = &net.UDPAddr{IP: ap.Addr().Unmap().AsSlice(), Port: int(ap.Port())}
	} else if host, port, err := net.SplitHostPort(from); err == nil {
		a = &HostAddr{Host: host, Port: parsePort(port)}
	} else {
		a = &HostAddr{Host: from}
	}
	p.lastFrom, p.lastAddr = from, a
	return a
}

// maxUpstreamUDPMessage is the upstream client's send buffer; a message is a header, the destination text and the data.
const maxUpstreamUDPMessage = 4096

// udpMessageHeader is the size of the upstream's UDP message header for a destination text: session, packet, fragment
// number and count (8 bytes) and the QUIC variable-length integer holding the text's length, then the text.
func udpMessageHeader(to string) int {
	n := len(to)
	switch {
	case n <= 63:
		return 8 + 1 + n
	case n <= 16383:
		return 8 + 2 + n
	default:
		return 8 + 4 + n
	}
}

func parsePort(s string) uint16 {
	var n uint32
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint32(c-'0')
		if n > 65535 {
			return 0
		}
	}
	return uint16(n)
}

func (p *h2packets) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-p.done:
		return 0, net.ErrClosed
	default:
	}
	p.sendMu.Lock()
	var to string
	switch a := addr.(type) {
	case *net.UDPAddr:
		// A conversation repeats its destination; the text is made once.
		if ap := a.AddrPort(); ap == p.lastTo && p.lastTS != "" {
			to = p.lastTS
		} else {
			to = ap.String()
			p.lastTo, p.lastTS = ap, to
		}
	case *HostAddr:
		to = a.String()
	case nil:
		p.sendMu.Unlock()
		return 0, errors.New("missing destination")
	default:
		to = addr.String()
	}
	// The upstream client serializes into a 4096-byte buffer and drops what does not fit while reporting success; it
	// fragments only datagrams that fit but exceed the QUIC datagram size. The message type is internal to it, so
	// larger datagrams cannot be fragmented here: say so instead of losing them silently.
	if udpMessageHeader(to)+len(b) > maxUpstreamUDPMessage {
		p.sendMu.Unlock()
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
	}
	err := p.c.Send(b, to)
	p.sendMu.Unlock()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	return len(b), nil
}

func (p *h2packets) Close() error {
	p.shut()
	return nil
}

func (p *h2packets) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (p *h2packets) SetDeadline(t time.Time) error {
	return p.SetReadDeadline(t)
}

func (p *h2packets) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		p.rdl.Store(0)
	} else {
		p.rdl.Store(t.UnixNano())
	}
	select { // a read in progress re-reads the deadline
	case p.wake <- struct{}{}:
	default:
	}
	return nil
}

// SetWriteDeadline is accepted and ignored: a datagram is queued, never waited for.
func (p *h2packets) SetWriteDeadline(time.Time) error { return nil }
