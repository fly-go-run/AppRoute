package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var zeroTime time.Time

// wsReadBuffer is the size of the read buffer: enough for a header and a short message; a payload that is larger than
// it is read straight into the caller's buffer.
const wsReadBuffer = 4096

// wsMaxFrame is the largest payload one frame of ours carries; a larger write is sent as several frames in a row.
const wsMaxFrame = 64 << 10

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

var errWSProtocol = errors.New("websocket: protocol error")

// wsConn is a net.Conn over a WebSocket connection: the bytes written go out as binary messages, the payloads of the
// data messages that arrive are the bytes read. Unlike a gorilla connection a read that hits its deadline leaves the
// stream intact (the caller can read again), which UDP associations rely on; the frame parser keeps its place in the
// buffered reader.
type wsConn struct {
	net.Conn
	br  *bufio.Reader
	tls bool // the connection under is TLS: large frames are sent in pieces of a record

	wmu    sync.Mutex // serialises frames on the wire
	closed atomic.Bool

	// A pong the reader could not send because a data write held the wire: the writer sends it after its current frame.
	pongMu   sync.Mutex
	pong     []byte
	havePong bool

	// The write deadline the caller set, which a control frame's own short deadline must not replace.
	dlMu sync.Mutex
	wdl  time.Time

	// Read state: the payload bytes of the current data frame that have not been read yet. Only the reader touches it.
	remain  int64
	readErr error // a lasting error (close frame, protocol error)
}

func newWSConn(c net.Conn, br *bufio.Reader) *wsConn {
	// TLS connections (the standard library's and uTLS) have a HandshakeContext; a plain TCP one does not.
	_, isTLS := c.(interface{ HandshakeContext(context.Context) error })
	return &wsConn{Conn: c, br: br, tls: isTLS}
}

// wsPiece is what one write to the connection carries: a TLS record (16 KiB) at most. A frame of up to 64 KiB is masked
// into a buffer of this size and sent piece by piece, so the masked copy stays in the cache the TLS layer reads it from;
// masking a whole frame into a 64 KiB buffer first was about a tenth slower on single-stream uploads than mihomo's
// masking in place, and masking the caller's buffer in place is not ours to do. A TLS connection splits a larger write
// into records, each its own system call, so the pieces cost nothing there.
const wsPiece = 16 << 10

// A connection that is not TLS has no records to line up with and every write is a system call, so there a frame goes
// out in one write: its buffer holds a whole frame.
const wsWholeFrame = wsMaxFrame + 14

var (
	piecePool = sync.Pool{New: func() any { b := make([]byte, wsPiece); return &b }}
	framePool = sync.Pool{New: func() any { b := make([]byte, wsWholeFrame); return &b }}
)

func (c *wsConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.flushPong() // after the wire is let go (deferred first, so it runs last)
	defer c.wmu.Unlock()
	pool, piece := &piecePool, wsPiece
	if !c.tls {
		pool, piece = &framePool, wsWholeFrame
	}
	bp := pool.Get().(*[]byte)
	defer pool.Put(bp)
	buf := *bp
	sent := 0
	for len(p) > 0 {
		n := min(len(p), wsMaxFrame)
		var hdr [14]byte
		h := putClientHeader(hdr[:], opBinary, n)
		key := hdr[h-4 : h]
		start, off := 0, 0 // where the next piece's payload goes in buf, and how far into the frame's payload it is
		if h+n <= piece {
			copy(buf, hdr[:h]) // a small frame goes out in one write
			start = h
		} else if _, err := c.Conn.Write(hdr[:h]); err != nil {
			// A large one has its header as a write of its own: the payload then starts on a record of its own, which
			// the server reads about a tenth faster than a header that shares the first record (measured against Xray).
			return sent, err
		}
		for off < n {
			m := min(n-off, piece-start)
			// The key repeats every four bytes; a piece that starts off a multiple of four starts at a later key byte.
			rk := [4]byte{key[off&3], key[(off+1)&3], key[(off+2)&3], key[(off+3)&3]}
			mask(buf[start:start+m], p[off:off+m], rk[:])
			if _, err := c.Conn.Write(buf[:start+m]); err != nil {
				return sent, err
			}
			sent += m
			off += m
			start = 0
		}
		p = p[n:]
		c.pongMu.Lock()
		pending, pp := c.havePong, c.pong
		c.havePong, c.pong = false, nil
		c.pongMu.Unlock()
		if pending { // at the frame boundary, with the wire in hand
			c.sendControlLocked(opPong, pp)
		}
	}
	return sent, nil
}

// putClientHeader writes a final frame's header with a fresh masking key at its end and returns its length.
func putClientHeader(b []byte, op byte, n int) int {
	b[0] = 0x80 | op
	h := 2
	switch {
	case n < 126:
		b[1] = 0x80 | byte(n)
	case n <= 0xFFFF:
		b[1] = 0x80 | 126
		binary.BigEndian.PutUint16(b[2:], uint16(n))
		h = 4
	default:
		b[1] = 0x80 | 127
		binary.BigEndian.PutUint64(b[2:], uint64(n))
		h = 10
	}
	binary.LittleEndian.PutUint32(b[h:], rand.Uint32()) // ChaCha8, seeded by the system: unpredictable
	return h + 4
}

// mask writes src xor key (repeated) to dst. Eight bytes at a time; the key repeats every four, so the word key is the
// same at every aligned position.
func mask(dst, src, key []byte) {
	k := uint64(binary.LittleEndian.Uint32(key))
	k |= k << 32
	i := 0
	for ; i+8 <= len(src); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(src[i:])^k)
	}
	for ; i < len(src); i++ {
		dst[i] = src[i] ^ key[i&3]
	}
}

// writeControl sends a close frame if the wire is free right now; one that has to wait for a stuck writer is not worth
// waiting for.
func (c *wsConn) writeControl(op byte, payload []byte) {
	if !c.wmu.TryLock() {
		return
	}
	defer c.wmu.Unlock()
	c.sendControlLocked(op, payload)
}

// sendControlLocked writes a control frame with wmu held, under a deadline of a second unless the caller's own is
// sooner, and puts the caller's deadline back.
func (c *wsConn) sendControlLocked(op byte, payload []byte) {
	var b [14 + 125]byte
	h := putClientHeader(b[:], op, len(payload))
	mask(b[h:h+len(payload)], payload, b[h-4:h])
	own := time.Now().Add(time.Second)
	c.dlMu.Lock()
	if !c.wdl.IsZero() && c.wdl.Before(own) {
		own = c.wdl
	}
	_ = c.Conn.SetWriteDeadline(own)
	c.dlMu.Unlock()
	_, _ = c.Conn.Write(b[:h+len(payload)])
	c.dlMu.Lock()
	_ = c.Conn.SetWriteDeadline(c.wdl)
	c.dlMu.Unlock()
}

func (c *wsConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.wdl = t
	return c.Conn.SetWriteDeadline(t)
}

func (c *wsConn) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.wdl = t
	c.dlMu.Unlock()
	return c.Conn.SetDeadline(t)
}

// sendPong answers a ping: at once when the wire is free, otherwise it is kept (the latest only) and the writer sends it
// when its frame is out. A peer or a CDN that wants pongs must not lose them to a long upload.
func (c *wsConn) sendPong(payload []byte) {
	c.pongMu.Lock()
	c.pong, c.havePong = payload, true
	c.pongMu.Unlock()
	c.flushPong()
}

// flushPong sends the kept pong if the wire is free. Called by whoever might have left one behind: after storing it, and
// by a writer after it let go of the wire (a pong stored while it held the wire is seen there).
func (c *wsConn) flushPong() {
	for {
		c.pongMu.Lock()
		have := c.havePong
		c.pongMu.Unlock()
		if !have || !c.wmu.TryLock() {
			return
		}
		c.pongMu.Lock()
		p, have := c.pong, c.havePong
		c.pong, c.havePong = nil, false
		c.pongMu.Unlock()
		if have {
			c.sendControlLocked(opPong, p)
		}
		c.wmu.Unlock()
	}
}

func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if c.remain > 0 {
			n := int64(len(p))
			if n > c.remain {
				n = c.remain
			}
			m, err := c.br.Read(p[:n])
			c.remain -= int64(m)
			if m > 0 && err != nil && !isTimeoutErr(err) {
				c.readErr = err
				err = nil // the data first; the error comes on the next read
			}
			return m, err
		}
		if c.readErr != nil {
			return 0, c.readErr
		}
		if err := c.nextFrame(); err != nil {
			if !isTimeoutErr(err) {
				c.readErr = err
			}
			return 0, err
		}
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// nextFrame reads the next frame header: a data frame sets remain, a control frame is handled. Safe to call again
// after a timeout: nothing is consumed until the whole header (and, for a control frame, its payload) is buffered.
func (c *wsConn) nextFrame() error {
	b, err := c.br.Peek(2)
	if err != nil {
		return err
	}
	op := b[0] & 0x0F
	if b[0]&0x70 != 0 || b[1]&0x80 != 0 { // reserved bits (no extension is negotiated); servers do not mask
		return errWSProtocol
	}
	n := int64(b[1] & 0x7F)
	hdr := 2
	switch n {
	case 126:
		hdr = 4
	case 127:
		hdr = 10
	}
	if hdr > 2 {
		if b, err = c.br.Peek(hdr); err != nil {
			return err
		}
		if hdr == 4 {
			n = int64(binary.BigEndian.Uint16(b[2:]))
		} else {
			u := binary.BigEndian.Uint64(b[2:])
			if u > 1<<62 {
				return errWSProtocol
			}
			n = int64(u)
		}
	}
	if op >= opClose {
		if n > 125 || b[0]&0x80 == 0 {
			return errWSProtocol
		}
		b, err = c.br.Peek(hdr + int(n))
		if err != nil {
			return err
		}
		payload := append([]byte(nil), b[hdr:]...)
		_, _ = c.br.Discard(hdr + int(n))
		switch op {
		case opPing:
			c.sendPong(payload)
		case opClose:
			if len(payload) >= 2 {
				c.writeControl(opClose, payload[:2]) // echo the code
			} else {
				c.writeControl(opClose, nil)
			}
			return io.EOF
		}
		return nil
	}
	if op > opBinary {
		return errWSProtocol
	}
	_, _ = c.br.Discard(hdr)
	c.remain = n
	return nil
}

// Close sends a close frame if it can without waiting, then closes the connection; a blocked read or write returns.
func (c *wsConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.writeControl(opClose, []byte{0x03, 0xE8}) // 1000, normal closure
	return c.Conn.Close()
}
