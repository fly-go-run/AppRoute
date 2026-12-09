package anytls

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// session is one TLS connection to the server with the protocol's frames on it. It carries one stream at a time (the
// client's pool hands a session to a stream when it is idle), so a stream's slow reader holds up nobody else.
type session struct {
	n    *node
	conn net.Conn
	seq  uint64

	// Writes. wmu orders them; the padding counter and the deadline last applied to the connection belong to it.
	wmu      sync.Mutex
	pkt      uint32 // TLS writes so far (the authentication is packet 0)
	padOn    bool
	connDL   time.Time
	dlDirty  atomic.Bool // a stream set the connection's deadline behind wmu's back
	settings bool        // the settings frame has gone out

	mu      sync.Mutex
	nextSID uint32
	err     error

	cur         atomic.Pointer[stream]
	retired     atomic.Bool // not to be reused: the network it was made on is gone
	peerVersion atomic.Int32
	frames      atomic.Uint64 // frames received, a sign of life
	idleSince   time.Time     // guarded by the node's lock
	done        chan struct{}
	closed      atomic.Bool
}

func newSession(n *node, conn net.Conn) *session {
	return &session{n: n, conn: conn, pkt: 1, padOn: true, done: make(chan struct{})}
}

func (s *session) isClosed() bool { return s.closed.Load() }

// closeWith ends the session: the connection closes, the stream (if any) fails with err. err nil is a plain close.
func (s *session) closeWith(err error) {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return
	}
	if err == nil {
		err = io.ErrClosedPipe
	}
	s.err = err
	s.closed.Store(true)
	close(s.done)
	s.mu.Unlock()
	_ = s.conn.Close()
	s.n.forget(s)
	if st := s.cur.Swap(nil); st != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		st.fail(err)
	}
}

func (s *session) setConnWriteDeadline(t time.Time) {
	s.dlDirty.Store(true)
	_ = s.conn.SetWriteDeadline(t)
}

// write sends b as one TLS write (the unit the padding scheme counts).
func (s *session) write(b []byte, dl time.Time) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.writeLocked(b, dl)
}

func (s *session) writeLocked(b []byte, dl time.Time) error {
	if s.isClosed() {
		return io.ErrClosedPipe
	}
	if s.dlDirty.Swap(false) || !dl.Equal(s.connDL) {
		_ = s.conn.SetWriteDeadline(dl)
		s.connDL = dl
	}
	var err error
	if s.padOn {
		pkt := s.pkt
		s.pkt++
		if sch := s.n.padding.Load(); pkt < sch.stop {
			err = s.writePadded(b, sch.sizes(pkt))
		} else {
			s.padOn = false
			_, err = s.conn.Write(b)
		}
	} else {
		_, err = s.conn.Write(b)
	}
	if err != nil {
		s.closeWith(err)
	}
	return err
}

// writePadded cuts b into the sizes the scheme gives for this packet; the last piece is filled up with a padding
// frame, and when b is used up before the sizes are, the rest is padding alone.
func (s *session) writePadded(b []byte, sizes []int) error {
	for _, l := range sizes {
		if l == checkMark {
			if len(b) == 0 {
				return nil
			}
			continue
		}
		switch {
		case len(b) > l:
			if _, err := s.conn.Write(b[:l]); err != nil {
				return err
			}
			b = b[l:]
		case len(b) > 0:
			if pad := l - len(b) - hdrLen; pad > 0 {
				out := make([]byte, 0, l)
				out = append(out, b...)
				out = putHeader(out, cmdWaste, 0, pad)
				out = out[:l]
				b = out
			}
			if _, err := s.conn.Write(b); err != nil {
				return err
			}
			b = nil // the sizes that follow are padding alone, up to a check
		default:
			n := max(l-hdrLen, 0)
			out := putHeader(make([]byte, 0, hdrLen+n), cmdWaste, 0, n)
			out = out[:hdrLen+n]
			if _, err := s.conn.Write(out); err != nil {
				return err
			}
		}
	}
	if len(b) > 0 {
		_, err := s.conn.Write(b)
		return err
	}
	return nil
}

// sendControl sends a frame without data, with a deadline of its own.
func (s *session) sendControl(cmd byte, sid uint32) error {
	var b [hdrLen]byte
	return s.write(putHeader(b[:0], cmd, sid, 0), time.Now().Add(5*time.Second))
}

// writeData sends p on the stream, as data frames.
func (s *session) writeData(st *stream, p []byte) (int, error) {
	if err := st.writeErr(); err != nil {
		return 0, err
	}
	dl := st.writeDeadline()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	st.writing.Store(true)
	defer st.writing.Store(false)
	n := 0
	for n < len(p) {
		// One TLS write per run of frames (up to maxGroup bytes of data); a run is cut into frames of equal size, so a
		// 64 KiB write is two frames of 32 KiB and not one of 65535 bytes and one of a single byte.
		group := min(len(p)-n, maxGroup)
		frames := (group + maxFrame - 1) / maxFrame
		per := (group + frames - 1) / frames
		bp := getBuf(group + frames*hdrLen)
		buf := (*bp)[:0]
		for off := 0; off < group; off += per {
			k := min(per, group-off)
			buf = putHeader(buf, cmdPSH, st.id, k)
			buf = append(buf, p[n+off:n+off+k]...)
		}
		s.wmu.Lock()
		err := st.writeErr() // closed while this write waited its turn
		if err == nil {
			err = s.writeLocked(buf, st.writeDeadline())
		}
		s.wmu.Unlock()
		putBuf(bp)
		if err != nil {
			return n, err
		}
		n += group
	}
	return n, nil
}

// open starts a stream to req (the SOCKS-form destination). The first stream of a session carries the settings in
// the same TLS write, as the protocol document has it: packet 1 is the settings, the opening and the destination.
func (s *session) open(req []byte, dl time.Time) (*stream, error) {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	s.nextSID++
	sid := s.nextSID
	s.mu.Unlock()
	st := newStream(s, sid)

	b := make([]byte, 0, 3*hdrLen+len(req)+96)
	s.wmu.Lock()
	if !s.settings {
		s.settings = true
		sch := s.n.padding.Load()
		data := "v=2\nclient=" + s.n.cfg.ClientName + "\npadding-md5=" + sch.md5
		b = appendFrame(b, cmdSettings, 0, []byte(data))
	}
	b = putHeader(b, cmdSYN, sid, 0)
	b = appendFrame(b, cmdPSH, sid, req)
	s.cur.Store(st)
	err := s.writeLocked(b, dl)
	s.wmu.Unlock()
	if err != nil {
		s.cur.CompareAndSwap(st, nil)
		return nil, err
	}
	st.armAck()
	return st, nil
}

func (s *session) authenticate(password string, dl time.Time) error {
	sum := sha256.Sum256([]byte(password))
	pad := 0
	if sizes := s.n.padding.Load().sizes(0); len(sizes) > 0 && sizes[0] > 0 {
		pad = sizes[0]
	}
	b := make([]byte, 0, len(sum)+2+pad)
	b = append(b, sum[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(pad))
	b = append(b, make([]byte, pad)...)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(dl)
	s.connDL = dl
	if _, err := s.conn.Write(b); err != nil {
		return err
	}
	return nil
}

// readLoop reads the frames the server sends until the connection ends.
func (s *session) readLoop() {
	// A frame no server should send must not take the extension down with it.
	defer func() {
		if recover() != nil {
			s.closeWith(errors.New("anytls: internal error"))
		}
	}()
	var hdr [hdrLen]byte
	for {
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			s.closeWith(err)
			return
		}
		s.frames.Add(1)
		cmd, sid, n := hdr[0], binary.BigEndian.Uint32(hdr[1:]), int(binary.BigEndian.Uint16(hdr[5:]))
		switch cmd {
		case cmdPSH:
			if n == 0 {
				continue
			}
			bp := getBuf(n)
			if _, err := io.ReadFull(s.conn, *bp); err != nil {
				putBuf(bp)
				s.closeWith(err)
				return
			}
			if st := s.cur.Load(); st != nil && st.id == sid {
				st.push(bp)
			} else {
				putBuf(bp) // a stream we closed already
			}
		case cmdFIN:
			if st := s.cur.Load(); st != nil && st.id == sid {
				st.remoteFin()
			}
		case cmdSYNACK:
			data, err := s.readData(n)
			if err != nil {
				s.closeWith(err)
				return
			}
			if st := s.cur.Load(); st != nil && st.id == sid {
				st.acked.Store(true)
				st.stopAck()
				if len(data) > 0 {
					st.fail(remoteError(printable(data)))
				}
			}
		case cmdHeartRequest:
			if err := s.discardData(n); err != nil {
				s.closeWith(err)
				return
			}
			// Not from here: if a write is stuck, a loop that waits for it could not read the answer that frees it.
			go func() { _ = s.sendControl(cmdHeartResponse, sid) }()
		case cmdServerSettings:
			data, err := s.readData(n)
			if err != nil {
				s.closeWith(err)
				return
			}
			if v, err := strconv.Atoi(settingValue(data, "v")); err == nil {
				s.peerVersion.Store(int32(v))
			}
		case cmdUpdatePaddingScheme:
			data, err := s.readData(n)
			if err != nil {
				s.closeWith(err)
				return
			}
			if sch, ok := parseScheme(data); ok {
				s.n.padding.Store(sch)
				s.n.logf("padding scheme updated by the server")
			}
		case cmdAlert:
			data, err := s.readData(n)
			if err != nil {
				s.closeWith(err)
				return
			}
			text := printable(data)
			s.n.logf("server alert: " + text)
			s.closeWith(errors.New("anytls: server alert: " + text))
			return
		default: // waste, heartbeat answers, settings, whatever a newer server adds: the data is skipped
			if err := s.discardData(n); err != nil {
				s.closeWith(err)
				return
			}
		}
	}
}

// discardData skips the n data bytes of a frame without allocating.
func (s *session) discardData(n int) error {
	if n == 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, s.conn, int64(n))
	return err
}

// readData reads the n data bytes of a frame. Control data is short.
func (s *session) readData(n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, n)
	_, err := io.ReadFull(s.conn, b)
	return b, err
}

func settingValue(data []byte, key string) string {
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// printable cuts text from the server to something a log line can hold.
func printable(b []byte) string {
	if len(b) > 120 {
		b = b[:120]
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else {
			out = append(out, '?')
		}
	}
	return string(out)
}
