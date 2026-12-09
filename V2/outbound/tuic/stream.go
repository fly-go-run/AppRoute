package tuic

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
)

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	dst, err := newAddress(host, port)
	if err != nil {
		return nil, err
	}
	hdr := dst.append([]byte{version, cmdConnect})
	for try := 0; ; try++ {
		s, err := n.acquire(ctx, false)
		if err != nil {
			return nil, err
		}
		st, err := s.conn.OpenStreamSync(ctx)
		if err == nil {
			return &tcpConn{st: st, s: s, hdr: hdr}, nil
		}
		n.release(s)
		if ctx.Err() == nil && s.conn.Context().Err() != nil && try == 0 {
			// The session died under us (idle timeout, server gone). Nothing was sent for this stream yet, so one
			// fresh session is a safe retry.
			s.close(err)
			continue
		}
		return nil, err
	}
}

// tcpConn is a TUIC TCP stream. The Connect command goes out with the first data (or the first read, for a server
// that speaks first) so that a request and its header travel in one packet; the far side answers nothing to it, a
// refusal shows as the stream ending.
type tcpConn struct {
	st *quic.Stream
	s  *session

	hmu     sync.Mutex // held while the header is written
	hdr     []byte
	hdrSent atomic.Bool

	closeOnce sync.Once
}

// maxCombined is the largest first write that is joined with the header; a bigger one may block on flow control, and
// a read must not wait behind it.
const maxCombined = 8 << 10

func (c *tcpConn) sendHeader(first []byte) (consumed int, done bool, err error) {
	if c.hdrSent.Load() {
		return 0, false, nil
	}
	c.hmu.Lock()
	defer c.hmu.Unlock()
	if c.hdrSent.Load() {
		return 0, false, nil
	}
	if len(first) > 0 && len(first) <= maxCombined {
		buf := make([]byte, 0, len(c.hdr)+len(first))
		buf = append(append(buf, c.hdr...), first...)
		n, err := c.st.Write(buf)
		c.hdrSent.Store(true)
		return max(n-len(c.hdr), 0), true, err
	}
	_, err = c.st.Write(c.hdr)
	if err == nil {
		c.hdrSent.Store(true)
	}
	return 0, false, err
}

func (c *tcpConn) Write(p []byte) (int, error) {
	n, done, err := c.sendHeader(p)
	if done || err != nil {
		return n, err
	}
	return c.st.Write(p)
}

func (c *tcpConn) Read(p []byte) (int, error) {
	if !c.hdrSent.Load() {
		if _, _, err := c.sendHeader(nil); err != nil {
			return 0, err
		}
	}
	return c.st.Read(p)
}

// Close ends the stream both ways. A write blocked on flow control is woken first: the library's Close must not run
// beside a Write, and the writer would otherwise keep its buffer for as long as the shared session lives.
func (c *tcpConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.st.SetWriteDeadline(time.Now())
		c.hmu.Lock() // a header write in progress ends first
		c.hmu.Unlock()
		c.st.CancelRead(0)
		err = c.st.Close()
		c.s.n.release(c.s)
	})
	return err
}

func (c *tcpConn) LocalAddr() net.Addr                { return c.s.conn.LocalAddr() }
func (c *tcpConn) RemoteAddr() net.Addr               { return c.s.conn.RemoteAddr() }
func (c *tcpConn) SetDeadline(t time.Time) error      { return c.st.SetDeadline(t) }
func (c *tcpConn) SetReadDeadline(t time.Time) error  { return c.st.SetReadDeadline(t) }
func (c *tcpConn) SetWriteDeadline(t time.Time) error { return c.st.SetWriteDeadline(t) }
