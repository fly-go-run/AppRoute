package transport

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

// LazyConn is a connection whose dial waits for the first write, so that the write can travel in the dial (WebSocket
// early data). A read that comes first waits for that write; the stream above sends an empty one after its short wait,
// which dials without early data.
type LazyConn struct {
	max  int
	dial func(ctx context.Context, early []byte) (net.Conn, error)

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex // serialises the first write; held while the dial runs
	conn   net.Conn
	err    error
	dialed chan struct{}
	rdl    time.Time
	wdl    time.Time
}

// NewLazy makes a lazy connection. dial is called at the first write with that write's bytes when they are at most max
// (the bytes are then sent by the dial itself) and with nil otherwise; ctx ends the connection and the dial, it should
// not end with the call that made the connection (the dial happens later).
func NewLazy(ctx context.Context, max int, dial func(ctx context.Context, early []byte) (net.Conn, error)) *LazyConn {
	c := &LazyConn{max: max, dial: dial, dialed: make(chan struct{})}
	c.ctx, c.cancel = context.WithCancel(ctx)
	return c
}

type lazyAddr struct{}

func (lazyAddr) Network() string { return "tcp" }
func (lazyAddr) String() string  { return "lazy" }

func (c *LazyConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.conn == nil && c.err == nil {
		var early []byte
		if len(b) > 0 && len(b) <= c.max {
			early = b
		}
		conn, err := c.dial(c.ctx, early)
		if err == nil && c.ctx.Err() != nil { // closed while dialing
			_ = conn.Close()
			err = c.ctx.Err()
		}
		if err != nil {
			c.err = err
		} else {
			c.conn = conn
			_ = conn.SetReadDeadline(c.rdl)
			_ = conn.SetWriteDeadline(c.wdl)
		}
		close(c.dialed)
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		if early != nil || len(b) == 0 {
			return len(b), nil
		}
		return conn.Write(b)
	}
	conn, err := c.conn, c.err
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return conn.Write(b)
}

func (c *LazyConn) Read(b []byte) (int, error) {
	select {
	case <-c.dialed:
	case <-c.ctx.Done():
		return 0, io.ErrClosedPipe
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.conn.Read(b)
}

// Dialed says whether the dial has happened.
func (c *LazyConn) Dialed() bool {
	select {
	case <-c.dialed:
		return true
	default:
		return false
	}
}

func (c *LazyConn) Close() error {
	c.cancel()
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

// CloseWrite passes a half-close on when the dialed connection has one; the WebSocket one has not.
func (c *LazyConn) CloseWrite() error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (c *LazyConn) LocalAddr() net.Addr {
	if c.Dialed() && c.conn != nil {
		return c.conn.LocalAddr()
	}
	return lazyAddr{}
}

func (c *LazyConn) RemoteAddr() net.Addr {
	if c.Dialed() && c.conn != nil {
		return c.conn.RemoteAddr()
	}
	return lazyAddr{}
}

func (c *LazyConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *LazyConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *LazyConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdl = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}
