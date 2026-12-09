// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"sync"
	"time"
)

// chunk is a piece of the response body, or the error that ended it.
type chunk struct {
	buf *[]byte
	n   int
	err error
}

var chunkBufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// uploader is the request side of a stream.
type uploader interface {
	Write(p []byte) (int, error)
	CloseWrite() error
	abort()
}

// xhttpConn is a net.Conn over the requests of an XHTTP stream: Read gets the response body, Write feeds the request
// body (one request, or a series of them in packet-up). A goroutine reads the body into a few buffers so that Read can
// honour a deadline, and a deadline set from another goroutine can end a blocked Read, which a relay does when one
// direction is over.
//
// Adapted from Xray-core transport/internet/splithttp/dialer.go Dial (splitConn) (MPL-2.0).
type xhttpConn struct {
	client *XHTTPClient
	cancel context.CancelFunc
	down   *respHandle
	up     uploader
	chunks chan chunk
	closed chan struct{}
	once   sync.Once

	rmu  sync.Mutex // serialises reads
	cur  chunk      // the chunk being read from
	off  int
	rerr error

	dmu  sync.Mutex
	rdl  time.Time
	wake chan struct{}

	// Write deadline: wmu guards the rest. A deadline that passes while a Write is blocked ends this stream (its
	// requests only; a shared HTTP/2 connection and the other streams on it stay) and the Write returns a timeout.
	wmu       sync.Mutex
	wdl       time.Time
	wtimer    *time.Timer
	writing   int
	wtimedOut bool

	remote, local net.Addr
}

func (c *xhttpConn) pump() {
	select {
	case <-c.down.ready:
	case <-c.closed:
		return
	}
	if c.down.err != nil {
		c.send(chunk{err: c.down.err})
		return
	}
	body := c.down.body
	for {
		bp := chunkBufs.Get().(*[]byte)
		n, err := body.Read(*bp)
		if n == 0 && err == nil {
			chunkBufs.Put(bp)
			continue
		}
		if !c.send(chunk{buf: bp, n: n, err: err}) {
			chunkBufs.Put(bp)
			return
		}
		if err != nil {
			return
		}
	}
}

func (c *xhttpConn) send(ch chunk) bool {
	select {
	case c.chunks <- ch:
		return true
	case <-c.closed:
		return false
	}
}

func (c *xhttpConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		if c.cur.buf != nil {
			n := copy(p, (*c.cur.buf)[c.off:c.cur.n])
			c.off += n
			if c.off >= c.cur.n {
				chunkBufs.Put(c.cur.buf)
				c.cur.buf = nil
				if c.cur.err != nil {
					c.rerr = c.cur.err
				}
			}
			return n, nil
		}
		if c.rerr != nil {
			return 0, c.rerr
		}
		c.dmu.Lock()
		dl := c.rdl
		c.dmu.Unlock()
		var expire <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			expire = timer.C
		}
		select {
		case ch := <-c.chunks:
			if timer != nil {
				timer.Stop()
			}
			c.cur, c.off = ch, 0
			if ch.n == 0 { // only an error (or nothing)
				if ch.buf != nil {
					chunkBufs.Put(ch.buf)
				}
				c.cur = chunk{}
				c.rerr = ch.err
			}
		case <-expire:
			return 0, os.ErrDeadlineExceeded
		case <-c.wake:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		}
	}
}

func (c *xhttpConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		c.wmu.Lock()
		to := c.wtimedOut
		c.wmu.Unlock()
		if to {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, net.ErrClosed
	default:
	}
	c.wmu.Lock()
	if !c.wdl.IsZero() && !time.Now().Before(c.wdl) {
		c.wmu.Unlock()
		return 0, os.ErrDeadlineExceeded // nothing was written, the stream is whole
	}
	c.writing++
	c.wmu.Unlock()
	n, err := c.up.Write(p)
	c.wmu.Lock()
	c.writing--
	to := c.wtimedOut
	c.wmu.Unlock()
	if err != nil && to {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}

// CloseWrite ends the request body; the response goes on. In packet-up the pending data is sent and the series ends.
func (c *xhttpConn) CloseWrite() error { return c.up.CloseWrite() }

func (c *xhttpConn) Close() error {
	c.once.Do(func() {
		c.wmu.Lock()
		if c.wtimer != nil {
			c.wtimer.Stop()
		}
		c.wmu.Unlock()
		close(c.closed)
		c.up.abort()
		c.cancel()
		select {
		case <-c.down.ready:
			if c.down.body != nil {
				_ = c.down.body.Close()
			}
		default:
		}
		c.client.mu.Lock()
		delete(c.client.live, c)
		c.client.mu.Unlock()
	})
	return nil
}

func (c *xhttpConn) LocalAddr() net.Addr  { return c.local }
func (c *xhttpConn) RemoteAddr() net.Addr { return c.remote }

func (c *xhttpConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *xhttpConn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	c.rdl = t
	c.dmu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}

// SetWriteDeadline sets the time after which a blocked Write gives up. A request body cannot be taken back half-way, so
// a Write that is still blocked at the deadline ends the stream: its requests are cancelled (HTTP/2 resets that one
// stream, HTTP/1.1 closes its own connection) and the Write returns a timeout. A deadline that passes while no Write is
// blocked changes nothing; the next Write returns the timeout at once without touching the stream. The engine's dial
// budget (writeBeforeDeadline) relies on this to end a first write the server never reads.
func (c *xhttpConn) SetWriteDeadline(t time.Time) error {
	c.wmu.Lock()
	c.wdl = t
	if c.wtimer != nil {
		c.wtimer.Stop()
		c.wtimer = nil
	}
	expire := false
	if !t.IsZero() {
		if d := time.Until(t); d > 0 {
			c.wtimer = time.AfterFunc(d, c.writeDeadlinePassed)
		} else {
			expire = c.writing > 0 && !c.wtimedOut
			c.wtimedOut = c.wtimedOut || expire
		}
	}
	c.wmu.Unlock()
	if expire {
		_ = c.Close()
	}
	return nil
}

func (c *xhttpConn) writeDeadlinePassed() {
	c.wmu.Lock()
	expire := c.writing > 0 && !c.wtimedOut && !c.wdl.IsZero() && !time.Now().Before(c.wdl)
	c.wtimedOut = c.wtimedOut || expire
	c.wmu.Unlock()
	if expire {
		_ = c.Close()
	}
}

// pipeUpload feeds one request body (stream-one, stream-up).
type pipeUpload struct {
	pw *io.PipeWriter
	pr *io.PipeReader
}

func (u *pipeUpload) Write(p []byte) (int, error) { return u.pw.Write(p) }
func (u *pipeUpload) CloseWrite() error           { return u.pw.Close() }
func (u *pipeUpload) abort() {
	_ = u.pw.CloseWithError(net.ErrClosed)
	_ = u.pr.CloseWithError(net.ErrClosed)
}

// packetWindow is how many packet-up requests of one stream may be unanswered at once. A slot is free again when the
// response is in, so a slow target or a congested path holds the writer back (mihomo sends one at a time; Xray waits only
// for the request to be written, which lets requests, and with HTTP/1.1 connections, pile up). Four keeps the pipe full
// over a path of a few hundred milliseconds at the default 30 ms pacing and 1 MB requests, and stays far below the 30
// posts a server buffers out of order.
const packetWindow = 4

var errBadRequest = errors.New("xhttp: invalid request")

// packetUpload sends the written bytes as a series of requests, each with its sequence number: what is written while a
// request goes out is collected into the next one, at most the size one request may carry.
//
// Adapted from Xray-core transport/internet/splithttp/dialer.go Dial (the packet-up upload loop) (MPL-2.0).
type packetUpload struct {
	c         *XHTTPClient
	hc        *http.Client
	ctx       context.Context
	sessionID string
	conn      *xhttpConn

	slots chan struct{} // the window: one slot per request that has not been answered

	mu      sync.Mutex
	cond    *sync.Cond
	buf     *[]byte
	started bool
	closing bool
	err     error
}

func newPacketUpload(c *XHTTPClient, hc *http.Client, ctx context.Context, sessionID string, conn *xhttpConn) *packetUpload {
	u := &packetUpload{c: c, hc: hc, ctx: ctx, sessionID: sessionID, conn: conn, slots: make(chan struct{}, packetWindow)}
	u.cond = sync.NewCond(&u.mu)
	return u
}

func (u *packetUpload) Write(p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for len(p) > 0 {
		for u.err == nil && !u.closing && u.buf != nil && len(*u.buf) >= u.c.maxPost {
			u.cond.Wait()
		}
		if u.err != nil {
			return n, u.err
		}
		if u.closing {
			return n, net.ErrClosed
		}
		if u.buf == nil {
			u.buf = packetBufs.Get().(*[]byte)
		}
		k := min(len(p), u.c.maxPost-len(*u.buf))
		*u.buf = append(*u.buf, p[:k]...)
		p = p[k:]
		n += k
		if !u.started {
			u.started = true
			go u.run()
		}
		u.cond.Broadcast()
	}
	return n, nil
}

func (u *packetUpload) CloseWrite() error {
	u.mu.Lock()
	u.closing = true
	u.cond.Broadcast()
	u.mu.Unlock()
	return nil
}

func (u *packetUpload) abort() {
	u.mu.Lock()
	if u.err == nil {
		u.err = net.ErrClosed
	}
	u.cond.Broadcast()
	u.mu.Unlock()
}

func putPacketBuf(b *[]byte) {
	if cap(*b) <= 256<<10 {
		*b = (*b)[:0]
		packetBufs.Put(b)
	}
}

func (u *packetUpload) fail(err error) {
	u.mu.Lock()
	if u.err == nil {
		u.err = err
	}
	u.cond.Broadcast()
	u.mu.Unlock()
	u.conn.cancel() // the response cannot be trusted to go on without its uploads
}

// run sends the pending bytes, one request after the other as the connection takes them, until the stream ends.
func (u *packetUpload) run() {
	var seq int64
	var last time.Time
	for {
		u.mu.Lock()
		for u.err == nil && (u.buf == nil || len(*u.buf) == 0) && !u.closing {
			u.cond.Wait()
		}
		if u.err != nil || u.buf == nil || len(*u.buf) == 0 {
			if u.buf != nil {
				putPacketBuf(u.buf)
				u.buf = nil
			}
			u.mu.Unlock()
			return
		}
		u.mu.Unlock()

		// A slot of the window: taken before the data is, so that what the writer adds meanwhile goes into this request
		// and a full window holds the writer back instead of piling requests up.
		select {
		case u.slots <- struct{}{}:
		case <-u.ctx.Done():
			return
		}
		u.mu.Lock()
		if u.err != nil || u.buf == nil || len(*u.buf) == 0 {
			u.mu.Unlock()
			<-u.slots
			return
		}
		data := u.buf
		u.buf = nil
		u.cond.Broadcast()
		u.mu.Unlock()

		if wait := u.c.minDelay - time.Since(last); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-u.ctx.Done():
				t.Stop()
				putPacketBuf(data)
				<-u.slots
				return
			}
		}
		last = time.Now()
		seqStr := strconv.FormatInt(seq, 10)
		seq++

		wrote := make(chan struct{})
		var once sync.Once
		trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { once.Do(func() { close(wrote) }) }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(u.ctx, trace), u.c.cfg.GetNormalizedUplinkHTTPMethod(), u.c.url, nil)
		if err != nil {
			putPacketBuf(data)
			<-u.slots
			u.fail(errBadRequest)
			return
		}
		err = u.c.cfg.FillPacketRequest(req, u.sessionID, seqStr, multiBuffer(*data)) // copies the payload
		putPacketBuf(data)
		if err != nil {
			<-u.slots
			u.fail(errBadRequest)
			return
		}
		go func() {
			defer func() { <-u.slots }()
			defer once.Do(func() { close(wrote) })
			resp, err := u.hc.Do(req)
			if err != nil {
				if u.ctx.Err() == nil {
					u.fail(bare(err))
				}
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				u.fail(&statusError{resp.Status})
			}
		}()
		select {
		case <-wrote:
		case <-u.ctx.Done():
			return
		}
	}
}

type statusError struct{ status string }

func (e *statusError) Error() string { return "xhttp: unexpected status " + e.status }
