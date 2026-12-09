package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// resolverFromFunc makes a *net.Resolver whose queries are answered by fn (host -> addresses). Upstream tsnet has no
// lookup hook; what it does is read dnscache.Get().Forward for every name it looks up (control, DERP, STUN), and the Go
// resolver talks to whatever its Dial returns.
func resolverFromFunc(fn func(ctx context.Context, host string) ([]netip.Addr, error)) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		c := &fnConn{fn: fn, replies: make(chan []byte, 8), done: make(chan struct{})}
		c.ctx, c.cancel = context.WithCancel(context.Background())
		return c, nil
	}}
}

// fnConn is a datagram-shaped net.Conn: one Write is one query, one Read is one reply. The Go resolver frames a query
// as a datagram only when the conn is a net.PacketConn, otherwise it adds the TCP length prefix, so it is one.
type fnConn struct {
	fn      func(ctx context.Context, host string) ([]netip.Addr, error)
	replies chan []byte
	done    chan struct{}
	once    sync.Once
	ctx     context.Context // ends with Close, so a lookup nobody waits for any more is cancelled
	cancel  context.CancelFunc

	mu       sync.Mutex
	deadline time.Time
}

func (c *fnConn) Write(b []byte) (int, error) {
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil || len(m.Questions) == 0 {
		return 0, errors.New("bad query")
	}
	q := m.Questions[0]
	go func() {
		resp := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true}, Questions: m.Questions}
		// Only address queries are answered; any other type gets an empty answer, which the resolver treats as "none".
		if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA {
			ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
			defer cancel()
			name := q.Name.String()
			ips, err := c.fn(ctx, name[:len(name)-1])
			if err != nil {
				resp.Header.RCode = dnsmessage.RCodeNameError
			}
			for _, ip := range ips {
				ip = ip.Unmap()
				rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 30}
				switch {
				case ip.Is4() && q.Type == dnsmessage.TypeA:
					resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AResource{A: ip.As4()}})
				case ip.Is6() && q.Type == dnsmessage.TypeAAAA:
					resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AAAAResource{AAAA: ip.As16()}})
				}
			}
		}
		out, err := resp.Pack()
		if err != nil {
			return
		}
		select {
		case c.replies <- out:
		case <-c.done:
		}
	}()
	return len(b), nil
}

func (c *fnConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case r := <-c.replies:
		return copy(b, r), nil
	case <-c.done:
		return 0, net.ErrClosed
	case <-timeout:
		return 0, timeoutErr{}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (c *fnConn) Close() error {
	c.once.Do(func() { close(c.done); c.cancel() })
	return nil
}
func (c *fnConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *fnConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *fnConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *fnConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fnConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *fnConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }
func (c *fnConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}
