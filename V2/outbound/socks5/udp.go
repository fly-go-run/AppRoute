package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// ListenUDP opens an association: a TCP connection that runs UDP ASSOCIATE and stays open for as long as the
// association lives (RFC 1928 §6), and the UDP socket that talks to the address the server bound.
func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	if !n.cfg.UDP {
		return nil, outbound.ErrUDPUnsupported
	}
	ctrl, err := n.connect(ctx)
	if err != nil {
		return nil, err
	}
	bound, err := n.handshake(ctx, ctrl, cmdUDP, "0.0.0.0", 0)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("client handshake error: %w", err)
	}
	var ap netip.AddrPort
	switch {
	case bound.port == 0 || (bound.host != "" && !bound.ip.IsValid()):
		_ = ctrl.Close()
		return nil, errors.New("invalid UDP bind address")
	case bound.isUnspecified():
		// The server answers "any address of mine": the one we reached it at. The control connection says which of the
		// server's addresses answered; behind a chain entry it names the entry instead, which is not among them, and the
		// first address is used.
		ips, err := n.cfg.Dialer.Lookup(ctx, n.cfg.Server)
		if err != nil || len(ips) == 0 {
			_ = ctrl.Close()
			return nil, fmt.Errorf("resolve server: %v", err)
		}
		ip := ips[0]
		if r, ok := remoteIP(ctrl); ok && slices.Contains(ips, r) {
			ip = r
		}
		ap = netip.AddrPortFrom(ip, bound.port)
	default:
		ap = netip.AddrPortFrom(bound.ip.Unmap(), bound.port)
	}
	pc, err := n.cfg.Dialer.Listen(ctx, ap)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	u := &udpConn{PacketConn: pc, relay: net.UDPAddrFromAddrPort(ap), ctrl: ctrl}
	go func() {
		// The association ends with the connection it was requested on.
		_, _ = io.Copy(io.Discard, ctrl)
		_ = u.Close()
	}()
	return u, nil
}

// remoteIP is the address a connection is connected to, when it has one (a stream made by a chain entry may report none).
func remoteIP(c net.Conn) (netip.Addr, bool) {
	ra := c.RemoteAddr()
	if ra == nil {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(ra.String())
	if err != nil || ap.Addr().IsUnspecified() {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

type udpConn struct {
	net.PacketConn
	relay *net.UDPAddr
	ctrl  net.Conn
	once  sync.Once
	wbuf  sync.Pool
}

func (u *udpConn) WriteTo(b []byte, to net.Addr) (int, error) {
	var host string
	var port uint16
	switch a := to.(type) {
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return 0, errors.New("socks5: invalid destination")
		}
		host, port = ip.Unmap().String(), uint16(a.Port)
	case *outbound.HostAddr:
		host, port = a.Host, a.Port
	default:
		return 0, errors.New("socks5: unsupported destination address")
	}
	bp, _ := u.wbuf.Get().(*[]byte)
	if bp == nil {
		bp = new([]byte)
	}
	pkt, err := appendAddr(append((*bp)[:0], 0, 0, 0), host, port)
	if err != nil {
		return 0, err
	}
	pkt = append(pkt, b...)
	_, err = u.PacketConn.WriteTo(pkt, u.relay)
	*bp = pkt
	u.wbuf.Put(bp)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *udpConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, _, err := u.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		pkt := b[:n]
		// RSV(2) FRAG(1) ATYP: a fragment is not reassembled (the RFC lets an implementation drop them).
		if len(pkt) < 4 || pkt[2] != 0 {
			continue
		}
		var from net.Addr
		var off int
		switch pkt[3] {
		case atypIPv4:
			off = 4 + 4 + 2
			if len(pkt) < off {
				continue
			}
			from = &net.UDPAddr{IP: net.IP(append([]byte(nil), pkt[4:8]...)), Port: int(pkt[8])<<8 | int(pkt[9])}
		case atypIPv6:
			off = 4 + 16 + 2
			if len(pkt) < off {
				continue
			}
			from = &net.UDPAddr{IP: net.IP(append([]byte(nil), pkt[4:20]...)), Port: int(pkt[20])<<8 | int(pkt[21])}
		case atypDomain:
			if len(pkt) < 5 {
				continue
			}
			l := int(pkt[4])
			off = 5 + l + 2
			if len(pkt) < off {
				continue
			}
			from = &outbound.HostAddr{Host: string(pkt[5 : 5+l]), Port: uint16(pkt[5+l])<<8 | uint16(pkt[6+l])}
		default:
			continue
		}
		return copy(b, pkt[off:]), from, nil
	}
}

func (u *udpConn) Close() error {
	var err error
	u.once.Do(func() {
		_ = u.ctrl.Close()
		err = u.PacketConn.Close()
	})
	return err
}

func (u *udpConn) SetDeadline(t time.Time) error      { return u.PacketConn.SetDeadline(t) }
func (u *udpConn) SetReadDeadline(t time.Time) error  { return u.PacketConn.SetReadDeadline(t) }
func (u *udpConn) SetWriteDeadline(t time.Time) error { return u.PacketConn.SetWriteDeadline(t) }
