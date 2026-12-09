package anytls

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// maxQueue is how much a stream holds that its reader has not taken. The protocol has no flow control: past this the
// session's read loop waits for the reader, which is the TCP window doing its work. A session carries one stream at a
// time, so only that stream is held up.
const maxQueue = 1 << 20

type chunk struct {
	buf *[]byte // as taken from the pool
	p   []byte  // what is left to read
}

// remoteError is the server refusing a stream (the data of its acknowledgement).
type remoteError string

func (e remoteError) Error() string { return "anytls: remote: " + string(e) }

// stream is one proxied connection; it implements net.Conn. The data of the server arrives as frames the session's
// read loop pushes; the writes go out as frames directly.
type stream struct {
	s  *session
	id uint32

	mu     sync.Mutex
	q      []chunk
	head   int
	queued int
	fin    bool  // the server closed the stream: what is queued is the rest
	err    error // the stream failed: the session died, or the server refused it
	closed bool  // closed here

	rdy  chan struct{} // a reader waits for data or an end
	spc  chan struct{} // the read loop waits for room
	gone chan struct{} // closed with the stream, here
	rd   *deadline

	wdl     atomic.Int64 // write deadline, unix nanoseconds
	writing atomic.Bool  // a write is in progress (it may be blocked in the connection)

	acked    atomic.Bool // the server answered the opening
	ackMu    sync.Mutex
	ackTimer *time.Timer
	endOnce  sync.Once
}

func newStream(s *session, id uint32) *stream {
	return &stream{s: s, id: id, rdy: make(chan struct{}, 1), spc: make(chan struct{}, 1), gone: make(chan struct{}), rd: newDeadline()}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// push queues the data of a frame (the buffer is the stream's from here on); it waits while the queue is full.
func (st *stream) push(bp *[]byte) {
	b := *bp
	for {
		st.mu.Lock()
		if st.closed || st.fin || st.err != nil {
			st.mu.Unlock()
			putBuf(bp)
			return
		}
		if st.queued < maxQueue {
			// Compact the consumed prefix before growing: a queue that is never empty would otherwise keep a slot for
			// every chunk of the whole transfer.
			if st.head > 0 && st.head >= len(st.q)/2 {
				n := copy(st.q, st.q[st.head:])
				clear(st.q[n:])
				st.q, st.head = st.q[:n], 0
			}
			st.q = append(st.q, chunk{buf: bp, p: b})
			st.queued += len(b)
			st.mu.Unlock()
			signal(st.rdy)
			return
		}
		st.mu.Unlock()
		select {
		case <-st.spc:
		case <-st.gone:
		case <-st.s.done:
		}
	}
}

func (st *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		st.mu.Lock()
		if st.closed {
			st.mu.Unlock()
			return 0, net.ErrClosed
		}
		if st.queued > 0 {
			n := 0
			for n < len(p) && st.head < len(st.q) {
				c := &st.q[st.head]
				k := copy(p[n:], c.p)
				n += k
				c.p = c.p[k:]
				if len(c.p) == 0 {
					putBuf(c.buf)
					*c = chunk{}
					st.head++
				}
			}
			if st.head == len(st.q) {
				st.q, st.head = st.q[:0], 0
			}
			st.queued -= n
			st.mu.Unlock()
			signal(st.spc)
			return n, nil
		}
		if st.err != nil {
			err := st.err
			st.mu.Unlock()
			return 0, err
		}
		if st.fin {
			st.mu.Unlock()
			return 0, io.EOF
		}
		st.mu.Unlock()
		select {
		case <-st.rdy:
		case <-st.rd.wait():
			return 0, os.ErrDeadlineExceeded
		case <-st.gone:
		}
	}
}

func (st *stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return st.s.writeData(st, p)
}

// state says why the stream cannot be written to any more; nil if it can.
func (st *stream) writeErr() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	switch {
	case st.closed:
		return net.ErrClosed
	case st.err != nil:
		return st.err
	case st.fin:
		return io.ErrClosedPipe // the server ended the stream; nobody reads what we send
	}
	return nil
}

// remoteFin is the server closing the stream (no answer is due).
func (st *stream) remoteFin() {
	st.mu.Lock()
	st.fin = true
	st.mu.Unlock()
	signal(st.rdy)
	st.end()
}

// fail ends the stream with err; reads give what is queued first.
func (st *stream) fail(err error) {
	st.mu.Lock()
	if st.err == nil && !st.fin && !st.closed {
		st.err = err
	}
	st.mu.Unlock()
	st.stopAck()
	signal(st.rdy)
}

func (st *stream) Close() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	fin := st.fin
	for i := st.head; i < len(st.q); i++ {
		putBuf(st.q[i].buf)
	}
	st.q, st.head, st.queued = nil, 0, 0
	st.mu.Unlock()
	close(st.gone)
	st.rd.stop()
	st.stopAck()
	s := st.s
	if s.isClosed() {
		return nil
	}
	if !fin {
		if st.writing.Load() {
			// A frame may be half written: the session cannot carry another stream.
			s.closeWith(errAborted)
			return nil
		}
		if s.sendControl(cmdFIN, st.id) != nil {
			return nil
		}
	}
	st.end()
	return nil
}

// end hands the session back once the stream is over, from either side.
func (st *stream) end() {
	st.endOnce.Do(func() {
		st.stopAck()
		if st.s.cur.CompareAndSwap(st, nil) {
			st.s.n.release(st.s)
		}
	})
}

func (st *stream) SetReadDeadline(t time.Time) error {
	st.rd.set(t)
	return nil
}

func (st *stream) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		st.wdl.Store(0)
	} else {
		st.wdl.Store(t.UnixNano())
	}
	if st.writing.Load() {
		// A write blocked in the connection is woken by the connection's own deadline. The session is not reusable after
		// a write that timed out half way, and it is closed then.
		st.s.setConnWriteDeadline(t)
	}
	return nil
}

func (st *stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *stream) writeDeadline() time.Time {
	if n := st.wdl.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

func (st *stream) LocalAddr() net.Addr  { return st.s.conn.LocalAddr() }
func (st *stream) RemoteAddr() net.Addr { return st.s.conn.RemoteAddr() }

// The server answers a stream that it opened it (version 2). With no answer for ackWait the stream may be stuck on a
// connection that is gone without a reset: ask the session whether the server is there at all, and close it if
// nothing comes back. A slow target is not a stuck session: the server answers the heartbeat at once.
func (st *stream) armAck() {
	st.ackMu.Lock()
	defer st.ackMu.Unlock()
	if st.acked.Load() {
		return
	}
	st.ackTimer = time.AfterFunc(st.s.n.ackWait, st.ackExpired)
}

func (st *stream) stopAck() {
	st.ackMu.Lock()
	if st.ackTimer != nil {
		st.ackTimer.Stop()
		st.ackTimer = nil
	}
	st.ackMu.Unlock()
}

func (st *stream) ackExpired() {
	s := st.s
	if st.acked.Load() || s.peerVersion.Load() < 2 || s.isClosed() || s.cur.Load() != st {
		return
	}
	mark := s.frames.Load()
	if s.sendControl(cmdHeartRequest, 0) != nil {
		return
	}
	time.AfterFunc(s.n.ackWait, func() {
		if !st.acked.Load() && s.cur.Load() == st && s.frames.Load() == mark {
			s.closeWith(errStuck)
		}
	})
}

var (
	errAborted = errors.New("anytls: session aborted")
	errStuck   = errors.New("anytls: server does not answer")
)
