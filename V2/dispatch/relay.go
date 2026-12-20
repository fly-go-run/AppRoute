package dispatch

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Half-close idle timeouts (Xray-style uplinkOnly / downlinkOnly): once one direction sees EOF
// and half-closes the other side, the surviving direction is reaped if it receives no further data
// within this window (prevents frozen iOS apps or silent remotes from leaking goroutines/sockets).
var (
	halfCloseAppIdle    = 15 * time.Second // remote sent FIN, waiting for app FIN
	halfCloseRemoteIdle = 30 * time.Second // app sent FIN, waiting for remote response/FIN
)

// The copy buffers (see pump for who holds which and when).
const (
	relayBuf   = 32 << 10    // a socket's read (rawRead), borrowed for the moment of the read only
	relayFrame = 16<<10 + 64 // a stream's, held while it bursts (>= Shadowsocks AEAD max chunk 16383 + 16 tag)
	relayFirst = 2 << 10     // what a stream waits with; a read that fills it moves to the large buffer
)

var (
	bigPool   = sync.Pool{New: func() any { b := make([]byte, relayBuf); return &b }}
	framePool = sync.Pool{New: func() any { b := make([]byte, relayFrame); return &b }}
	smallPool = sync.Pool{New: func() any { b := make([]byte, relayFirst); return &b }}
)

type relayReadWaiter interface{ WaitForRelayRead() }

type closeWriter interface{ CloseWrite() error }

// session is one established connection: the app side, the destination, and the tracker counting between them.
type session struct {
	app        *peekConn
	remote     net.Conn
	tr         Tracker
	halfClosed atomic.Bool
	once       sync.Once
}

// kill closes both sides, which wakes both directions of the relay. It is the only way a connection is torn down, from
// the relay itself after an error as well as from outside (a network change, a node removed, a group switched).
func (s *session) kill() {
	s.once.Do(func() {
		_ = s.app.Conn.Close()
		_ = s.remote.Close()
	})
}

// run copies both ways until both are done. The caller's goroutine copies one direction and one extra goroutine the
// other. An EOF is a half-close: the far side's write end is closed (or, for a stream that cannot half-close, the
// stream), and the other direction goes on until it ends too. Any other error ends the connection at once.
func (s *session) run() {
	done := make(chan struct{})
	go func() {
		s.pump(s.app.Conn, s.remote, false)
		close(done)
	}()
	s.pump(s.remote, s.app, true)
	<-done
	s.kill()
	s.tr.Close()
}

// pump copies src to dst (up: the app's bytes towards the destination), reporting each chunk moved. An idle direction must
// hold no buffer: a connection that moved a burst and then waits (a browser's keep-alive pool) would otherwise keep one
// per direction for as long as it lives, about 60 KiB, which is what the proxy engine this replaces avoids by reading
// only when data is ready.
//
//   - A direction whose source is a plain socket (the app's socket pair, a DIRECT connection) waits for readability
//     through the runtime's poller and takes its buffer inside that callback, only when there is data (rawRead).
//   - A TUN stream can signal readiness without a file descriptor. It borrows a frame for each transfer.
//   - Any other source (a protocol's stream) cannot be waited on without a buffer. It waits with a small one (2 KiB); a read
//     that fills it says the stream is bursting, and from then on it keeps a 16 KiB one until the connection ends: what
//     such a stream returns is one record or frame at a time (16 KiB at most), so a bigger buffer buys nothing. Giving the
//     buffer back after a short read, which every record is, was measured: 20 to 40 percent more CPU per GB on VLESS and
//     a loss of throughput, for the extra read and write it adds to every record.
func (s *session) pump(dst net.Conn, src io.Reader, up bool) {
	count := func(w int) {
		if up {
			s.tr.AddUp(int64(w))
		} else {
			s.tr.AddDown(int64(w))
		}
	}
	// end handles the end of a read; true: the direction is over.
	end := func(rerr error) bool {
		if rerr == nil {
			return false
		}
		if rerr == io.EOF {
			halfClose(dst)
			// Bound the surviving direction so a frozen iOS app or stalled remote cannot leak forever.
			s.halfClosed.Store(true)
			if up {
				if halfCloseRemoteIdle > 0 {
					_ = s.remote.SetReadDeadline(time.Now().Add(halfCloseRemoteIdle))
				}
			} else {
				if halfCloseAppIdle > 0 {
					_ = s.app.Conn.SetReadDeadline(time.Now().Add(halfCloseAppIdle))
				}
			}
		} else {
			s.kill()
		}
		return true
	}
	refreshHalfClose := func() {
		if !s.halfClosed.Load() {
			return
		}
		if up {
			if halfCloseAppIdle > 0 {
				_ = s.app.Conn.SetReadDeadline(time.Now().Add(halfCloseAppIdle))
			}
		} else {
			if halfCloseRemoteIdle > 0 {
				_ = s.remote.SetReadDeadline(time.Now().Add(halfCloseRemoteIdle))
			}
		}
	}
	if pc, ok := src.(*peekConn); ok && !pc.drained.Load() {
		// Flush any read-ahead bytes in a single write (e.g. a ~2.2 KiB ML-KEM ClientHello) instead of splitting
		// them through the 2 KiB smallPool buffer, and mark the peekConn drained so the uplink enters rawReader
		// directly with zero resident buffer.
		if b := pc.buffered(); len(b) > 0 {
			w, werr := dst.Write(b)
			if w > 0 {
				count(w)
				pc.discard(w)
			}
			if werr != nil {
				s.kill()
				return
			}
		} else {
			pc.release()
		}
	}
	for {
		if rc := rawOf(src); rc != nil {
			// The socket path: no buffer is held while waiting.
			rr := newRawReader(rc)
			for {
				data, rerr := rr.read()
				if len(data) > 0 {
					refreshHalfClose()
					w, werr := dst.Write(data)
					rr.done()
					if w > 0 {
						count(w)
					}
					if werr != nil {
						rr.release()
						s.kill()
						return
					}
				}
				if end(rerr) {
					rr.release()
					return
				}
			}
		}
		if !s.pumpBuffered(dst, src, count, end, refreshHalfClose) {
			return
		}
		// The app side's read-ahead is spent and it is a socket: wait for it without a buffer from here on.
	}
}

// pumpBuffered is pump for a source that cannot be waited on without a buffer. It returns true when the source became one
// that can (the app side, once its read-ahead is served) and the caller should go on without buffers; false when the
// direction is over.
func (s *session) pumpBuffered(dst net.Conn, src io.Reader, count func(int), end func(error) bool, refreshHalfClose func()) bool {
	pc, _ := src.(*peekConn)
	// Only the drained app connection can advertise readiness. Never wait
	// on the underlying transport while the peek buffer still has data.
	var ready relayReadWaiter
	if pc != nil && pc.drained.Load() {
		ready, _ = pc.Conn.(relayReadWaiter)
	}
	var sp, bp *[]byte
	if ready == nil {
		sp = smallPool.Get().(*[]byte)
	}
	defer func() {
		if sp != nil {
			smallPool.Put(sp)
		}
		if bp != nil {
			framePool.Put(bp)
		}
	}()
	for {
		if ready != nil {
			ready.WaitForRelayRead()
			bp = framePool.Get().(*[]byte)
		}
		var buf []byte
		if bp != nil {
			buf = *bp
		} else {
			buf = *sp
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			refreshHalfClose()
			w, werr := dst.Write(buf[:n])
			if w > 0 {
				count(w)
			}
			if werr != nil {
				s.kill()
				return false
			}
		}
		if end(rerr) {
			return false
		}
		if ready != nil {
			framePool.Put(bp)
			bp = nil
			continue
		}
		if pc != nil && pc.drained.Load() {
			if rawOf(src) != nil {
				return true
			}
			pc = nil
		}
		if bp == nil && n == len(buf) {
			bp = framePool.Get().(*[]byte) // a full small read: this stream has data to move
			smallPool.Put(sp)
			sp = nil
		}
	}
}

// halfClose ends the write side of dst. A stream that cannot do that is closed whole, as the relay of the proxy engine
// this replaces does.
func halfClose(dst net.Conn) {
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = dst.Close()
}

// rawOf is the runtime's view of the socket a direction reads from, when the direction can wait for readability without a
// buffer: the source is a socket itself, or the app side of a flow whose read-ahead is spent. nil otherwise.
func rawOf(src io.Reader) syscall.RawConn {
	var c any = src
	if pc, ok := src.(*peekConn); ok {
		if !pc.drained.Load() {
			return nil
		}
		c = pc.Conn
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil
	}
	return rc
}

// rawReader reads a socket without holding a buffer while it waits. The buffer is borrowed inside the poller's callback, when
// the socket is readable, and given back when the wait begins again; one that was filled completely (the stream is
// bursting) is kept for the next read instead of going through the pool at every chunk.
type rawReader struct {
	rc   syscall.RawConn
	fn   func(fd uintptr) bool // read, made once
	bp   *[]byte
	n    int
	rerr error
}

func newRawReader(rc syscall.RawConn) *rawReader {
	r := &rawReader{rc: rc}
	r.fn = func(fd uintptr) bool {
		if r.bp == nil {
			r.bp = bigPool.Get().(*[]byte)
		}
		for {
			r.n, r.rerr = syscall.Read(int(fd), *r.bp)
			if r.rerr != syscall.EINTR {
				break
			}
		}
		if r.rerr == syscall.EAGAIN {
			r.release() // not ready: nothing to hold while the poller waits
			return false
		}
		return true
	}
	return r
}

// read waits until the socket is readable and returns what is there (valid until done). A read of nothing is the end of the
// stream, io.EOF.
func (r *rawReader) read() ([]byte, error) {
	r.n, r.rerr = 0, nil
	if err := r.rc.Read(r.fn); err != nil {
		return nil, err
	}
	switch {
	case r.rerr != nil:
		return nil, r.rerr
	case r.n == 0:
		return nil, io.EOF
	}
	return (*r.bp)[:r.n], nil
}

// done is called when the data of the last read has been written: a full chunk keeps the buffer, anything shorter gives it back.
func (r *rawReader) done() {
	if r.bp != nil && r.n < len(*r.bp) {
		r.release()
	}
}

func (r *rawReader) release() {
	if r.bp != nil {
		bigPool.Put(r.bp)
		r.bp = nil
	}
}
