package tuic

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	for try := 0; ; try++ {
		s, err := n.acquire(ctx, true)
		if err != nil {
			return nil, err
		}
		a := &assoc{s: s, rx: make(chan datagram, 64), done: make(chan struct{}), wake: make(chan struct{}, 1), quicMode: n.cfg.UDPMode == "quic"}
		if s.addAssoc(a) {
			return a, nil
		}
		n.releaseAssoc(s)
		if try == 0 && ctx.Err() == nil {
			continue // the session ended between the pick and the registration
		}
		return nil, errors.New("session closed")
	}
}

type datagram struct {
	data []byte
	from net.Addr
}

// assoc is one UDP association over the shared session: the identifier its packets carry, a small queue of what the
// server sent for it, and the reassembly of fragmented packets. A queue that is full drops the newest datagram, as a
// socket's buffer would.
type assoc struct {
	s        *session
	id       uint16
	quicMode bool
	pktID    atomic.Uint32

	rx   chan datagram
	done chan struct{}
	once sync.Once

	bmu  sync.Mutex
	bags map[uint16]*bag

	rdl   atomic.Int64 // read deadline, unix nanoseconds, 0 for none
	wake  chan struct{}
	rmu   sync.Mutex  // one reader at a time; guards timer
	timer *time.Timer // the reader's deadline timer, reused

	wmu  sync.Mutex // guards wbuf
	wbuf []byte
}

// bag collects the fragments of one packet.
type bag struct {
	frags [][]byte
	got   int
	addr  address
	first time.Time
}

const (
	maxBags     = 16
	bagLifetime = 10 * time.Second
)

// receive takes a packet the server sent for this association.
func (a *assoc) receive(p packet) {
	if p.total == 1 {
		a.push(p.addr, p.data)
		return
	}
	if p.fragID >= p.total {
		return
	}
	a.bmu.Lock()
	defer a.bmu.Unlock()
	now := time.Now()
	b := a.bags[p.id]
	if b == nil || len(b.frags) != int(p.total) {
		if a.bags == nil {
			a.bags = map[uint16]*bag{}
		}
		for id, old := range a.bags { // the ones that never completed
			if now.Sub(old.first) > bagLifetime {
				delete(a.bags, id)
			}
		}
		if len(a.bags) >= maxBags { // make room for the new packet by dropping the one waiting longest
			var oldest uint16
			var at time.Time
			for id, old := range a.bags {
				if at.IsZero() || old.first.Before(at) {
					oldest, at = id, old.first
				}
			}
			delete(a.bags, oldest)
		}
		b = &bag{frags: make([][]byte, p.total), first: now}
		a.bags[p.id] = b
	}
	if b.frags[p.fragID] != nil {
		return
	}
	b.frags[p.fragID] = append([]byte{}, p.data...)
	if p.fragID == 0 {
		b.addr = p.addr
	}
	if b.got++; b.got < len(b.frags) {
		return
	}
	delete(a.bags, p.id)
	size := 0
	for _, f := range b.frags {
		size += len(f)
	}
	whole := make([]byte, 0, size)
	for _, f := range b.frags {
		whole = append(whole, f...)
	}
	a.push(b.addr, whole)
}

func (a *assoc) push(addr address, data []byte) {
	var from net.Addr
	switch addr.kind {
	case atypIPv4, atypIPv6:
		from = &net.UDPAddr{IP: addr.ip.AsSlice(), Port: int(addr.port)}
	case atypDomain:
		from = &outbound.HostAddr{Host: addr.host, Port: addr.port}
	default:
		return
	}
	select {
	case a.rx <- datagram{data, from}:
	default:
	}
}

func (a *assoc) shut() {
	a.once.Do(func() { close(a.done) })
}

func (a *assoc) Close() error {
	closed := false
	a.once.Do(func() { close(a.done); closed = true })
	if !closed {
		return nil
	}
	a.s.removeAssoc(a.id)
	a.s.n.releaseAssoc(a.s)
	// Tell the server it can forget the association; a session that is gone has nothing to tell.
	// Bound the write with a short deadline so a flow-control-stalled QUIC connection cannot hang Close().
	select {
	case <-a.s.done:
	default:
		if st, err := a.s.conn.OpenUniStream(); err == nil {
			_ = st.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			msg := binary.BigEndian.AppendUint16([]byte{version, cmdDissociate}, a.id)
			_, _ = st.Write(msg)
			_ = st.Close()
		}
	}
	return nil
}

func (a *assoc) ReadFrom(b []byte) (int, net.Addr, error) {
	return a.ReadFromLazy(func() []byte { return b })
}

func (a *assoc) ReadFromLazy(buffer func() []byte) (int, net.Addr, error) {
	// One timer per association, reused by every call (see the Hysteria 2 association); Close wakes the reader.
	a.rmu.Lock()
	defer a.rmu.Unlock()
	armed := false
	defer func() {
		if armed {
			a.timer.Stop()
		}
	}()
	for {
		var timeout <-chan time.Time
		if dl := a.rdl.Load(); dl != 0 {
			d := time.Until(time.Unix(0, dl))
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			if a.timer == nil {
				a.timer = time.NewTimer(d)
			} else {
				a.timer.Reset(d)
			}
			armed = true
			timeout = a.timer.C
		}
		select {
		case d := <-a.rx:
			return copy(buffer(), d.data), d.from, nil
		case <-a.done:
			select { // a datagram that arrived before the close is still delivered
			case d := <-a.rx:
				return copy(buffer(), d.data), d.from, nil
			default:
			}
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-a.wake:
		}
	}
}

func (a *assoc) WriteTo(p []byte, to net.Addr) (int, error) {
	select {
	case <-a.done:
		return 0, net.ErrClosed
	default:
	}
	var dst address
	var err error
	switch t := to.(type) {
	case *net.UDPAddr:
		if t == nil {
			return 0, errors.New("tuic: invalid destination")
		}
		ap := t.AddrPort()
		if !ap.IsValid() {
			return 0, errors.New("tuic: invalid destination")
		}
		dst = newIPAddress(ap.Addr(), ap.Port())
	case *outbound.HostAddr:
		dst, err = newAddress(t.Host, t.Port)
	default:
		return 0, errors.New("tuic: unsupported destination address")
	}
	if err != nil {
		return 0, err
	}
	if len(p) > 0xffff {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
	}
	pkt := packet{assoc: a.id, id: uint16(a.pktID.Add(1)), total: 1, addr: dst, data: p}
	if a.quicMode {
		return len(p), a.writeStream(pkt)
	}
	return len(p), a.writeDatagrams(pkt)
}

// writeStream sends a packet on a unidirectional stream of its own ("quic" relay mode): reliable, in no order.
func (a *assoc) writeStream(pkt packet) error {
	st, err := a.s.conn.OpenUniStream()
	if err != nil {
		var limit *quic.StreamLimitReachedError
		if errors.As(err, &limit) {
			return nil // more packets in flight than the server allows: this one is lost, as on a congested path
		}
		return err
	}
	a.wmu.Lock()
	a.wbuf = pkt.append(a.wbuf[:0])
	_, err = st.Write(a.wbuf)
	a.wmu.Unlock()
	if err != nil {
		st.CancelWrite(0)
		return err
	}
	return st.Close()
}

// writeDatagrams sends a packet in one QUIC datagram, or in fragments when it does not fit. What the connection can
// carry is only known from the library's refusal, which also says how much it can: the packet is then cut to that
// (under a new packet identifier, so the receiver never mixes two cuts), a few times at most as the path may shrink.
func (a *assoc) writeDatagrams(pkt packet) error {
	size := a.s.n.maxPayload // 0: whatever fits
	if size > 0 && len(pkt.data) <= size {
		size = 0
	}
	for try := 0; try < 4; try++ {
		var max int
		if size == 0 {
			a.wmu.Lock()
			a.wbuf = pkt.append(a.wbuf[:0])
			err := a.s.conn.SendDatagram(a.wbuf)
			a.wmu.Unlock()
			var tooLarge *quic.DatagramTooLargeError
			if !errors.As(err, &tooLarge) {
				return err
			}
			max = int(tooLarge.MaxDatagramPayloadSize) - packetHeader - pkt.addr.size()
		} else {
			max = size
		}
		max = min(max, 0xffff)
		if max <= 0 {
			return &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
		}
		tooLarge, err := a.sendFragments(pkt, max)
		if tooLarge == nil {
			return err
		}
		// A fragment did not fit after all: cut smaller, from the start.
		size = min(max, int(tooLarge.MaxDatagramPayloadSize)-packetHeader-pkt.addr.size())
		if size <= 0 {
			return &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
		}
		pkt.id = uint16(a.pktID.Add(1))
	}
	return &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
}

// sendFragments sends pkt cut into pieces of at most max payload bytes. When the library says a piece is too large it
// returns that error as its first result.
func (a *assoc) sendFragments(pkt packet, max int) (*quic.DatagramTooLargeError, error) {
	count := (len(pkt.data) + max - 1) / max
	if count > 255 {
		return nil, &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
	}
	whole := pkt.data
	pkt.total = uint8(count)
	for i := 0; i < count; i++ {
		lo, hi := i*max, min((i+1)*max, len(whole))
		frag := pkt
		frag.fragID, frag.data = uint8(i), whole[lo:hi]
		if i > 0 {
			frag.addr = address{kind: atypNone}
		}
		a.wmu.Lock()
		a.wbuf = frag.append(a.wbuf[:0])
		err := a.s.conn.SendDatagram(a.wbuf)
		a.wmu.Unlock()
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			return tooLarge, err
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (a *assoc) LocalAddr() net.Addr { return a.s.conn.LocalAddr() }

func (a *assoc) SetDeadline(t time.Time) error { return a.SetReadDeadline(t) }

func (a *assoc) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		a.rdl.Store(0)
	} else {
		a.rdl.Store(t.UnixNano())
	}
	select { // a read in progress re-reads the deadline
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}

// SetWriteDeadline is accepted and ignored: a datagram is queued, never waited for.
func (a *assoc) SetWriteDeadline(time.Time) error { return nil }
