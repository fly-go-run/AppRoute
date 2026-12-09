package dispatch

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// peekSize is the buffer a flow starts with: it holds a ClientHello with post-quantum key shares (about 2 KiB) with
// room to spare. A sniff that needs more allocates a larger one for that flow only.
const peekSize = 4 << 10

var peekPool = sync.Pool{New: func() any { b := make([]byte, 0, peekSize); return &b }}

// maxSniffBuffer bounds the read-ahead of one flow: a length read from the stream never makes it hold more.
const maxSniffBuffer = 64 << 10

// peekConn is the app side of a flow. The first bytes of the stream are read into a buffer and stay there until
// somebody consumes them: the sniffer looks at them, a first-packet write copies them, and only the bytes an exit
// really wrote are discarded. Whatever is left is served to the relay before the connection itself is read again.
type peekConn struct {
	net.Conn

	mu      sync.Mutex
	buf     []byte // the buffered bytes are buf[off:]
	off     int
	pbuf    *[]byte     // buf's pool entry, while buf is the pooled one
	drained atomic.Bool // no buffered byte will be served again: Read goes straight to the connection
}

func newPeekConn(c net.Conn) *peekConn { return &peekConn{Conn: c} }

// Read serves the buffered bytes first, then the connection.
func (c *peekConn) Read(p []byte) (int, error) {
	if !c.drained.Load() {
		c.mu.Lock()
		if c.off < len(c.buf) {
			n := copy(p, c.buf[c.off:])
			c.off += n
			if c.off == len(c.buf) {
				c.dropLocked()
			}
			c.mu.Unlock()
			return n, nil
		}
		c.dropLocked()
		c.mu.Unlock()
	}
	return c.Conn.Read(p)
}

// dropLocked gives the buffer back; from now on Read does not look at it.
func (c *peekConn) dropLocked() {
	c.returnPooledLocked()
	c.buf, c.off = nil, 0
	c.drained.Store(true)
}

func (c *peekConn) returnPooledLocked() {
	if c.pbuf != nil {
		*c.pbuf = (*c.pbuf)[:0]
		peekPool.Put(c.pbuf)
		c.pbuf = nil
	}
}

// release frees the buffer when the flow is over.
func (c *peekConn) release() {
	c.mu.Lock()
	c.dropLocked()
	c.mu.Unlock()
}

// buffered is a view of the bytes read ahead and not yet consumed. It is valid until the next fill or discard.
func (c *peekConn) buffered() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf[c.off:]
}

// copyBuffered is buffered, copied: the copy stays valid whatever happens to the flow.
func (c *peekConn) copyBuffered() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.off >= len(c.buf) {
		return nil
	}
	return append([]byte(nil), c.buf[c.off:]...)
}

// discard consumes n bytes of the buffer: the exit wrote them.
func (c *peekConn) discard(n int) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	c.off += n
	if c.off >= len(c.buf) {
		c.dropLocked()
	}
	c.mu.Unlock()
}

// fill reads until at least want bytes are buffered (counting the ones already there), the connection fails, or the
// deadline passes; the connection's own read deadline is the caller's to set. Only one goroutine fills at a time.
func (c *peekConn) fill(want int) error {
	for {
		c.mu.Lock()
		if c.drained.Load() {
			// A flow that has started relaying has no read-ahead to extend.
			c.mu.Unlock()
			return nil
		}
		if len(c.buf)-c.off >= want {
			c.mu.Unlock()
			return nil
		}
		c.growLocked(want)
		tail := c.buf[len(c.buf):cap(c.buf)]
		c.mu.Unlock()
		if len(tail) == 0 {
			return io.ErrShortBuffer // the read-ahead is at its bound
		}

		n, err := c.Conn.Read(tail)
		if n > 0 {
			c.mu.Lock()
			c.buf = c.buf[:len(c.buf)+n]
			c.mu.Unlock()
		}
		if err != nil {
			return err
		}
	}
}

// growLocked makes room for at least want bytes in total, and for one more read.
func (c *peekConn) growLocked(want int) {
	if c.buf == nil {
		c.pbuf = peekPool.Get().(*[]byte)
		c.buf = (*c.pbuf)[:0]
	}
	need := c.off + want
	if need <= cap(c.buf) && len(c.buf) < cap(c.buf) {
		return
	}
	size := 2 * cap(c.buf)
	if size < need {
		size = need
	}
	if size > maxSniffBuffer {
		size = maxSniffBuffer
	}
	if size <= len(c.buf) {
		return
	}
	nb := make([]byte, len(c.buf), size)
	copy(nb, c.buf)
	c.returnPooledLocked()
	c.buf = nb
}

// FirstPacket is the start of the app's stream as an exit sees it while it dials. The dispatcher reads it in the
// background from the moment the exit is known (a client that speaks first has usually written by the time the dial is
// ready), and an exit that writes it together with its handshake waits for that read, at most the peek window.
type FirstPacket struct {
	c    *peekConn
	done chan struct{} // closed when the background read ended; nil: nothing is being read

	stopped bool // stopPeek ran (only the dispatcher's goroutine touches it)
}

// peekWindow is how long the background read waits for the app's first bytes before the dial goes on without them.
const peekWindow = 200 * time.Millisecond

var closedChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// startPeek begins the background read, unless bytes are already buffered (the sniffer read them).
func (c *peekConn) startPeek(fp *FirstPacket) {
	fp.c = c
	if len(c.buffered()) > 0 {
		fp.done = closedChan
		return
	}
	done := make(chan struct{})
	fp.done = done
	// Armed before the goroutine exists: if stopPeek ran first and the goroutine set the window afterwards, it would
	// overwrite stopPeek's immediate deadline and the flow would wait out the whole window.
	_ = c.Conn.SetReadDeadline(time.Now().Add(peekWindow))
	go func() {
		defer close(done)
		_ = c.fill(1)
		_ = c.Conn.SetReadDeadline(time.Time{})
	}()
}

// stopPeek ends the background read (waking it if it still waits) and leaves the connection without a deadline.
func (c *peekConn) stopPeek(fp *FirstPacket) {
	if fp == nil || fp.stopped || fp.done == nil || fp.done == closedChan {
		return
	}
	fp.stopped = true
	select {
	case <-fp.done:
	default:
		_ = c.Conn.SetReadDeadline(time.Now())
		<-fp.done
	}
	_ = c.Conn.SetReadDeadline(time.Time{})
}

func (fp *FirstPacket) wait() {
	if fp.done != nil {
		<-fp.done
	}
}

// Bytes waits for the background read and returns a copy of what the app has sent so far. Every candidate of a race
// takes its own: a candidate that lost may still be writing its copy when the relay has moved on.
func (fp *FirstPacket) Bytes() []byte {
	if fp == nil || fp.c == nil {
		return nil
	}
	fp.wait()
	return fp.c.copyBuffered()
}

// View is Bytes without the copy, for the one attempt that runs on the dispatcher's own goroutine: nothing else
// touches the buffer until it returns.
func (fp *FirstPacket) View() []byte {
	if fp == nil || fp.c == nil {
		return nil
	}
	fp.wait()
	return fp.c.buffered()
}
