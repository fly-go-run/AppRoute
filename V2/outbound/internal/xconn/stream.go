// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package xconn

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// Codec is the protocol of a stream: how the request goes out with the first bytes, and what the server sends before
// the data.
type Codec interface {
	// Open writes the request and the first payload (possibly empty) to w and returns the writer for the rest of the
	// uplink. Everything written to w during Open leaves in one write to the connection.
	Open(w io.Writer, first []byte) (Uplink, error)
	// Response reads what precedes the downlink (a response header) from r and returns the reader of the data.
	Response(r io.Reader) (io.Reader, error)
}

// Uplink is the writer for the bytes after the first. One that has to end the stream in the protocol (VMess's last
// chunk) also has Terminate.
type Uplink interface{ io.Writer }

// Terminator is an Uplink that ends the stream in the protocol.
type Terminator interface{ Terminate() error }

// firstWriteWait is how long a read that comes first waits for the application's first write before the request goes
// out empty (Xray waits 500 ms for the same reason: the header should travel with the data, and a server that speaks
// first, like SSH or SMTP, is answered only after the request is out).
const firstWriteWait = 500 * time.Millisecond

// Stream is one proxied stream over a secured connection. The request goes out with the first write; a read that comes
// first waits briefly for that write. It replaces what Xray's outbound handlers do around pipes and goroutines.
//
// Adapted from Xray-core proxy/shadowsocks/client.go, proxy/trojan/client.go and proxy/vmess/outbound/outbound.go
// Process (MPL-2.0).
type Stream struct {
	net.Conn // the secured connection; deadlines and the local and remote addresses are its

	codec Codec
	done  func() // takes the stream off its node

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	started   chan struct{} // closed once the request is out

	wmu       sync.Mutex // serialises writes; held while the request goes out
	isStarted bool
	up        Uplink

	rmu  sync.Mutex // serialises reads
	rd   io.Reader
	rerr error // why the downlink could not be opened
}

// NewStream makes the stream; done is called once when it closes.
func NewStream(conn net.Conn, codec Codec, done func()) *Stream {
	return &Stream{Conn: conn, codec: codec, done: done, closed: make(chan struct{}), started: make(chan struct{})}
}

// lateWriter collects what the request writes and sends it as one write; after that it passes writes through.
type lateWriter struct {
	dst  io.Writer
	buf  []byte
	sent bool
}

func (w *lateWriter) Write(p []byte) (int, error) {
	if w.sent {
		return w.dst.Write(p)
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

// WriteMultiBuffer is what Xray's chunk writers look for (buf.NewWriter): they seal an application write into chunks of
// 8 KiB at most and hand them over together. Written one by one they would be a system call (or a TLS record) each; the
// connection gets them as one write.
func (w *lateWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	if !w.sent {
		for _, b := range mb {
			w.buf = append(w.buf, b.Bytes()...)
		}
		return nil
	}
	if len(mb) == 1 {
		_, err := w.dst.Write(mb[0].Bytes())
		return err
	}
	bp := mergePool.Get().(*[]byte)
	out := (*bp)[:0]
	for _, b := range mb {
		out = append(out, b.Bytes()...)
	}
	_, err := w.dst.Write(out)
	*bp = out[:0]
	mergePool.Put(bp)
	return err
}

var mergePool = sync.Pool{New: func() any { b := make([]byte, 0, 72<<10); return &b }}

func (w *lateWriter) flush() error {
	w.sent = true
	if len(w.buf) == 0 {
		return nil
	}
	_, err := w.dst.Write(w.buf)
	w.buf = nil
	return err
}

// start sends the request with first (which may be empty). Called with wmu held.
func (s *Stream) start(first []byte) error {
	lw := &lateWriter{dst: s.Conn}
	up, err := s.codec.Open(lw, first)
	if err == nil {
		err = lw.flush()
	}
	if err != nil {
		return err
	}
	s.up = up
	s.isStarted = true
	close(s.started)
	return nil
}

// Done is closed when the stream closes.
func (s *Stream) Done() <-chan struct{} { return s.closed }

// NeedHandshake says the request has not gone out and whoever dials the stream should give it its first write: the
// proxy engine's groups and tunnel look for this (mihomo's EarlyConn) to write the application's first bytes at once,
// which reports a dead server on the dial and lets racing candidates be told apart.
func (s *Stream) NeedHandshake() bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return !s.isStarted
}

// Write sends p. The first write carries the request; an empty first write sends the request alone.
func (s *Stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if !s.isStarted {
		if err := s.start(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if len(p) == 0 {
		return 0, nil
	}
	return s.up.Write(p)
}

func (s *Stream) openReader() error {
	select {
	case <-s.started:
	default:
		t := time.NewTimer(firstWriteWait)
		select {
		case <-s.started:
			t.Stop()
		case <-s.closed:
			t.Stop()
			return net.ErrClosed
		case <-t.C:
			s.wmu.Lock()
			var err error
			if !s.isStarted {
				err = s.start(nil)
			}
			s.wmu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	rd, err := s.codec.Response(s.Conn)
	if err != nil {
		return err
	}
	s.rd = rd
	return nil
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if s.rd == nil {
		if s.rerr != nil {
			return 0, s.rerr
		}
		if err := s.openReader(); err != nil {
			if !isTimeout(err) {
				s.rerr = err // a lasting failure comes again; a deadline is the caller's to retry
			}
			return 0, err
		}
	}
	return s.rd.Read(p)
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// CloseWrite ends the uplink and leaves the downlink open. The request goes out first if it has not (the server
// answers only a request it has seen).
func (s *Stream) CloseWrite() error {
	s.wmu.Lock()
	if !s.isStarted {
		if err := s.start(nil); err != nil {
			s.wmu.Unlock()
			return err
		}
	}
	if t, ok := s.up.(Terminator); ok {
		if err := t.Terminate(); err != nil {
			s.wmu.Unlock()
			return err
		}
	}
	cw, ok := s.Conn.(interface{ CloseWrite() error })
	s.wmu.Unlock()
	if ok {
		return cw.CloseWrite()
	}
	// A connection that cannot half-close (a chain entry's stream) ends the stream, which is what a relay does for a
	// connection without CloseWrite; reporting an error instead leaves the stream open for nobody to close.
	return s.Close()
}

// Close ends the stream, wakes a read or write blocked on it, and takes it off the node.
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.done != nil {
			s.done()
		}
		s.closeErr = s.Conn.Close()
	})
	return s.closeErr
}

// BufWriter writes through an Xray buffer writer (the AEAD chunk writers).
type BufWriter struct{ W buf.Writer }

func (b BufWriter) Write(p []byte) (int, error) {
	if err := b.W.WriteMultiBuffer(buf.MergeBytes(nil, p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// BufReader reads through an Xray buffer reader.
type BufReader struct {
	R     buf.Reader
	pend  buf.MultiBuffer
	rderr error // an error that came with data
}

func (b *BufReader) Read(p []byte) (int, error) {
	for {
		if !b.pend.IsEmpty() {
			var n int
			b.pend, n = buf.SplitBytes(b.pend, p)
			return n, nil
		}
		if b.rderr != nil {
			return 0, b.rderr
		}
		mb, err := b.R.ReadMultiBuffer()
		b.pend = mb
		if err != nil {
			if mb.IsEmpty() {
				return 0, err
			}
			b.rderr = err // arrived with data: reported once the data has been read
		}
	}
}

var _ io.ReadWriteCloser = (*Stream)(nil)
