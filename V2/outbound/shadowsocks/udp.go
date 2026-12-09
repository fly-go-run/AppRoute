// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Adapted from Xray-core proxy/shadowsocks/protocol.go and proxy/shadowsocks_2022/packet.go (MPL-2.0).

package shadowsocks

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	ss22 "github.com/xtls/xray-core/proxy/shadowsocks_2022"

	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xconn"
)

// MaxDatagram is the largest datagram an association carries: Xray builds a packet in one 8192-byte buffer, with room
// needed for the salt, the address and the tag. A larger one is refused with EMSGSIZE rather than cut.
const MaxDatagram = 7700

// datagramCodec seals and opens one packet.
type datagramCodec interface {
	// seal returns the packet to send; the caller releases it.
	seal(dest xnet.Destination, payload []byte) (*buf.Buffer, error)
	// open returns where the packet came from and copies its data to dst.
	open(packet, dst []byte) (xnet.Destination, int, error)
}

// datagramAEAD: every packet is a salt followed by one chunk holding the address and the data.
type datagramAEAD struct{ n *node }

func (d *datagramAEAD) seal(dest xnet.Destination, payload []byte) (*buf.Buffer, error) {
	return ss.EncodeUDPPacket(&protocol.RequestHeader{Address: dest.Address, Port: dest.Port, User: d.n.user}, payload)
}

func (d *datagramAEAD) open(packet, dst []byte) (xnet.Destination, int, error) {
	b := buf.New()
	defer b.Release()
	if int(b.Available()) < len(packet) {
		return xnet.Destination{}, 0, errors.New("packet too large")
	}
	_, _ = b.Write(packet)
	if err := d.n.acct.Cipher.DecodePacket(d.n.acct.Key, b); err != nil {
		return xnet.Destination{}, 0, err
	}
	dest, n, err := ss22.ParseAddressPort(b.Bytes())
	if err != nil {
		return xnet.Destination{}, 0, err
	}
	return dest, copy(dst, b.Bytes()[n:]), nil
}

// datagram22: SIP022 packets carry a session id and a counter the two sides check.
type datagram22 struct{ sess *ss22.ClientUDPSession }

func (d *datagram22) seal(dest xnet.Destination, payload []byte) (*buf.Buffer, error) {
	return d.sess.EncodePacket(dest, payload)
}

func (d *datagram22) open(packet, dst []byte) (xnet.Destination, int, error) {
	p, err := d.sess.DecodePacket(packet)
	if err != nil {
		return xnet.Destination{}, 0, err
	}
	return p.Destination, copy(dst, p.Payload), nil
}

// packetConn is one association as a net.PacketConn: an unconnected UDP socket to the server.
type packetConn struct {
	pc     net.PacketConn
	node   *node
	server *net.UDPAddr
	codec  datagramCodec

	closed atomic.Bool
	once   sync.Once

	lastMu   sync.Mutex
	lastFrom xnet.Destination
	lastAddr net.Addr
}

var readBufs = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

func (p *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > MaxDatagram {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
	}
	if p.closed.Load() {
		return 0, net.ErrClosed
	}
	dest, err := xconn.UDPDestination(addr)
	if err != nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: err}
	}
	pkt, err := p.codec.seal(dest, b)
	if err != nil {
		return 0, err
	}
	_, err = p.pc.WriteTo(pkt.Bytes(), p.server)
	pkt.Release()
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	bp := readBufs.Get().(*[]byte)
	defer readBufs.Put(bp)
	for {
		n, from, err := p.pc.ReadFrom(*bp)
		if err != nil {
			return 0, nil, err
		}
		// Only the server speaks to this socket; anything else on the port is not ours.
		if ua, ok := from.(*net.UDPAddr); !ok || ua.Port != p.server.Port || !ua.IP.Equal(p.server.IP) {
			continue
		}
		src, m, err := p.codec.open((*bp)[:n], b)
		if err != nil {
			continue // a packet that does not open (damaged, replayed, not from our session) is dropped
		}
		return m, p.addrOf(src), nil
	}
}

// addrOf reuses the address of the previous reply: the answers of one conversation repeat their source.
func (p *packetConn) addrOf(d xnet.Destination) net.Addr {
	p.lastMu.Lock()
	defer p.lastMu.Unlock()
	if p.lastAddr != nil && p.lastFrom == d {
		return p.lastAddr
	}
	a := xconn.AddrOf(d)
	p.lastFrom, p.lastAddr = d, a
	return a
}

func (p *packetConn) Close() error {
	var err error
	p.once.Do(func() {
		p.closed.Store(true)
		p.node.x.Untrack(p)
		err = p.pc.Close()
	})
	return err
}

func (p *packetConn) LocalAddr() net.Addr                { return p.pc.LocalAddr() }
func (p *packetConn) SetDeadline(t time.Time) error      { return p.pc.SetDeadline(t) }
func (p *packetConn) SetReadDeadline(t time.Time) error  { return p.pc.SetReadDeadline(t) }
func (p *packetConn) SetWriteDeadline(t time.Time) error { return p.pc.SetWriteDeadline(t) }
