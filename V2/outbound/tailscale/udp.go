package tailscale

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/tsnet"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// ListenUDP opens a datagram association on the node's user-space stack. WriteTo takes any tailnet destination (an
// address, or a name of the tailnet): one association reaches several devices, IPv4 and IPv6 alike.
//
// tsnet binds a UDP socket to one concrete address, so an association is up to two sockets, one per address family.
// The first (the node's IPv4 address, else IPv6) exists from the start and is read directly, as a plain socket; the
// other is made by the first datagram to a destination of the other family, and from then on both deliver through one
// queue.
func (n *Node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	if err := n.requireRunning(ctx); err != nil {
		return nil, err
	}
	srv := n.srv.Load()
	if srv == nil {
		return nil, outbound.ErrClosed
	}
	v4, v6 := ownAddrs(srv)
	first := 0
	own := v4
	if !v4.IsValid() {
		first, own = 1, v6
	}
	if !own.IsValid() {
		return nil, ErrNotRunning
	}
	pc, err := listenPacket(srv, own)
	if err != nil {
		return nil, err
	}
	c := &udpConn{n: n, srv: srv, primary: first, in: make(chan datagram, 64), done: make(chan struct{}), rdlWake: make(chan struct{})}
	c.socks[first], c.first = pc, pc
	c.ctx, c.cancel = context.WithCancel(n.ctx)
	return c, nil
}

type datagram struct {
	b    []byte
	from net.Addr
}

// udpConn is the association: it refuses destinations outside the tailnet and resolves names the node's own way.
type udpConn struct {
	n      *Node
	srv    *tsnet.Server
	ctx    context.Context // ends with Close, so a name lookup for a datagram is cancelled with the association
	cancel context.CancelFunc

	first  net.PacketConn // the socket made by ListenUDP; never changes
	pumped atomic.Bool    // both sockets exist: their datagrams arrive through in
	direct atomic.Int32   // ReadFrom calls blocked in the first socket itself
	shut   atomic.Bool    // closed, readable without the lock

	mu      sync.Mutex
	socks   [2]net.PacketConn // by family: 0 IPv4, 1 IPv6; the second is nil until a datagram needs it
	primary int               // the family of the first socket
	pumping bool              // the first socket's pump runs
	in      chan datagram
	done    chan struct{}
	closed  bool
	rdl     time.Time     // the caller's read deadline
	rdlWake chan struct{} // closed and replaced when rdl changes, to wake a read waiting on the queue
	wdl     time.Time
}

func familyOf(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// socketFor returns the socket that carries destinations of dst's family, making it when it does not exist yet.
func (c *udpConn) socketFor(dst netip.Addr) (net.PacketConn, error) {
	fam := familyOf(dst)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if s := c.socks[fam]; s != nil {
		return s, nil
	}
	v4, v6 := ownAddrs(c.srv)
	own := v4
	if fam == 1 {
		own = v6
	}
	if !own.IsValid() {
		return nil, ErrNoPeer // this device has no address of that family on the tailnet
	}
	pc, err := listenPacket(c.srv, own)
	if err != nil {
		return nil, err
	}
	if !c.wdl.IsZero() {
		_ = pc.SetWriteDeadline(c.wdl)
	}
	c.socks[fam] = pc
	go c.pump(pc)
	// pumped before direct is read, and a reader raises direct before it reads pumped: one of the two sees the other.
	c.pumped.Store(true)
	if c.direct.Load() > 0 {
		// A read is blocked in the first socket and would never see the new one's datagrams: wake it. The deadline
		// stays in the past until the last of those reads has left (leaveDirect), so one that has not yet blocked is
		// woken as well.
		_ = c.first.SetReadDeadline(time.Now().Add(-time.Second))
	} else {
		c.startPrimaryPumpLocked()
	}
	return pc, nil
}

func (c *udpConn) startPrimaryPumpLocked() {
	if c.pumping {
		return
	}
	c.pumping = true
	_ = c.first.SetReadDeadline(time.Time{})
	go c.pump(c.first)
}

// pump moves one socket's datagrams into the queue until the socket is closed.
func (c *udpConn) pump(pc net.PacketConn) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-c.done:
				return
			default:
			}
			if os.IsTimeout(err) {
				continue
			}
			return
		}
		select {
		case c.in <- datagram{b: append([]byte(nil), buf[:n]...), from: unmapAddr(from)}:
		case <-c.done:
			return
		}
	}
}

func unmapAddr(a net.Addr) net.Addr {
	if ua, ok := a.(*net.UDPAddr); ok {
		if len(ua.IP) == net.IPv4len || ua.IP.To4() == nil {
			return a // already plain
		}
		if ip, ok := netip.AddrFromSlice(ua.IP); ok {
			return &net.UDPAddr{IP: net.IP(ip.Unmap().AsSlice()), Port: ua.Port, Zone: ua.Zone}
		}
	}
	return a
}

func (c *udpConn) WriteTo(p []byte, to net.Addr) (int, error) {
	var ap netip.AddrPort
	switch a := to.(type) {
	case *net.UDPAddr:
		ap = a.AddrPort()
	case *outbound.HostAddr:
		ctx, cancel := context.WithTimeout(c.ctx, nameTimeout)
		ip, err := c.n.target(ctx, a.Host)
		cancel()
		if err != nil {
			return 0, err
		}
		ap = netip.AddrPortFrom(ip, a.Port)
	default:
		return 0, ErrNotTailnet
	}
	ip := ap.Addr().Unmap()
	if !inTailnet(ip) {
		return 0, ErrNotTailnet
	}
	if err := c.n.knownPeer(ip); err != nil {
		return 0, err
	}
	pc, err := c.socketFor(ip)
	if err != nil {
		return 0, err
	}
	if ua, ok := to.(*net.UDPAddr); ok && ua.Zone == "" && (len(ua.IP) == net.IPv4len || ua.IP.To4() == nil) {
		return pc.WriteTo(p, ua) // already plain: no copy
	}
	return pc.WriteTo(p, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, ap.Port())))
}

func (c *udpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.shut.Load() {
		return 0, nil, net.ErrClosed
	}
	if !c.pumped.Load() {
		c.direct.Add(1)
		if !c.pumped.Load() {
			n, from, err := c.first.ReadFrom(p)
			woken := c.leaveDirect() && err != nil && os.IsTimeout(err) && !c.shut.Load() && c.deadlineOpen()
			if !woken {
				return n, unmapAddr(from), err
			}
			// Woken only to switch over to the queue.
		} else {
			c.leaveDirect()
		}
	}
	return c.readQueued(p)
}

// leaveDirect ends a direct read; the last one out of a conn that has switched to its queue starts the first socket's
// pump. It reports whether the conn has switched.
func (c *udpConn) leaveDirect() (pumped bool) {
	if c.direct.Add(-1) == 0 && c.pumped.Load() {
		c.mu.Lock()
		c.startPrimaryPumpLocked()
		c.mu.Unlock()
	}
	return c.pumped.Load()
}

// deadlineOpen: the caller's read deadline has not passed (so a timeout was our wake-up, not theirs).
func (c *udpConn) deadlineOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rdl.IsZero() || time.Now().Before(c.rdl)
}

func (c *udpConn) readQueued(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		dl, wake, closed := c.rdl, c.rdlWake, c.closed
		c.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		var timeout <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timeout = t.C
		}
		select {
		case d := <-c.in:
			return copy(p, d.b), d.from, nil
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
		case <-c.done:
			return 0, nil, net.ErrClosed
		}
	}
}

func (c *udpConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.shut.Store(true)
	close(c.done)
	c.cancel()
	socks := c.socks
	c.mu.Unlock()
	var err error
	for _, s := range socks {
		if s != nil {
			if e := s.Close(); e != nil && err == nil {
				err = e
			}
		}
	}
	return err
}

func (c *udpConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.socks[c.primary].LocalAddr()
}

func (c *udpConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}

func (c *udpConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rdl = t
	close(c.rdlWake)
	c.rdlWake = make(chan struct{})
	if !c.pumped.Load() {
		return c.first.SetReadDeadline(t)
	}
	return nil
}

func (c *udpConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wdl = t
	for _, s := range c.socks {
		if s != nil {
			_ = s.SetWriteDeadline(t)
		}
	}
	return nil
}
