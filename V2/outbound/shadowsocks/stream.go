package shadowsocks

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	ss22 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"golang.org/x/crypto/hkdf"

	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xconn"
)

// The TCP stream framing of both Shadowsocks generations, written from the protocol documents (SIP004 / the AEAD page of
// shadowsocks.org, and SIP022) rather than driven through Xray's stream reader and writer: those keep a 64 KiB buffer in
// each direction for the life of a connection and cut every write into 8 KiB pieces. What comes from Xray (MPL-2.0, used
// as published, not copied) is the key derivation (the password to key conversion, the BLAKE3 contexts) and the ciphers.
//
// After the first chunks the two generations share one framing: a stream of chunks, each a 2-byte big-endian payload
// length sealed on its own, then the payload sealed, with a nonce that counts up (little-endian) by one per seal.
//
//	AEAD:  request  = salt | chunk(address | data) | chunk | ...        response = salt | chunk | ...
//	       payload at most 0x3FFF; salt as long as the key; subkey = HKDF-SHA1(key, salt, "ss-subkey")
//	2022:  request  = salt | [identity headers] | seal(type 0 | time | n) | seal(address | padding | data, n bytes) | chunk...
//	       response = salt | seal(type 1 | time | request salt | m) | seal(first data, m bytes) | chunk...
//	       payload at most 0xFFFF; session key = BLAKE3 derive_key(context, key | salt)

const (
	maxChunkAEAD = 0x3FFF
	maxChunk2022 = 0xFFFF
	// batchPayload is how much of a write goes out in one call to the connection; a bigger write goes in several.
	batchPayload = 128 << 10
	// bufSize holds a batch and the framing of every chunk in it (32 bytes at most per chunk, 9 chunks at the AEAD size).
	bufSize = batchPayload + 512

	// maxEarly is how much of the first write goes into the request's first chunk (the 2022 header's length field is 16
	// bits, and the address and padding share it); the rest follows as ordinary chunks.
	maxEarly = 16 << 10

	headerTypeClient  = 0
	headerTypeServer  = 1
	maxPadding        = 900
	timestampSlack    = 30 * time.Second
	fixedRequestLen   = 1 + 8 + 2
	saltPoolKeep      = 2 * timestampSlack
	saltPoolSoftLimit = 512
)

// now is the clock of the timestamp checks (tests move it).
var now = time.Now

// bufs hands out the buffers a write builds its chunks in and a read opens one in; they are borrowed for one call (or,
// for a read that the caller takes in pieces, until the chunk is used up), so a connection that is idle holds none.
var bufs = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

func incNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

// chunkWriter writes the chunks after the handshake.
type chunkWriter struct {
	w     io.Writer
	aead  cipher.AEAD
	nonce [24]byte
	max   int
}

func newChunkWriter(w io.Writer, a cipher.AEAD, nonce []byte, max int) *chunkWriter {
	cw := &chunkWriter{w: w, aead: a, max: max}
	copy(cw.nonce[:], nonce)
	return cw
}

// seal appends one sealed block of plain to out (which has room) and counts the nonce.
func (c *chunkWriter) seal(out, plain []byte) []byte {
	out = c.aead.Seal(out, c.nonce[:c.aead.NonceSize()], plain, nil)
	incNonce(c.nonce[:c.aead.NonceSize()])
	return out
}

// Write sends p as chunks. Chunks of one call that fit a batch leave in one write to the connection. Calls are serialised
// by the stream (the nonce is a counter).
func (c *chunkWriter) Write(p []byte) (int, error) {
	bp := bufs.Get().(*[]byte)
	defer bufs.Put(bp)
	total := 0
	for len(p) > 0 {
		take := min(len(p), batchPayload)
		out := (*bp)[:0]
		for rest := p[:take]; len(rest) > 0; {
			n := min(len(rest), c.max)
			var l [2]byte
			binary.BigEndian.PutUint16(l[:], uint16(n))
			out = c.seal(out, l[:])
			out = c.seal(out, rest[:n])
			rest = rest[n:]
		}
		if _, err := c.w.Write(out); err != nil {
			return total, err
		}
		total += take
		p = p[take:]
	}
	return total, nil
}

var errChunkAuth = errors.New("shadowsocks: a chunk failed authentication")

// chunkReader reads the chunks after the handshake. A chunk the caller takes in pieces is kept in a borrowed buffer
// until it is used up.
type chunkReader struct {
	r     io.Reader
	aead  cipher.AEAD
	nonce [24]byte
	max   int

	hdr  [2 + 16]byte
	pend []byte  // plaintext of the current chunk not yet handed out
	held *[]byte // the pooled buffer pend points into
	err  error
}

func newChunkReader(r io.Reader, a cipher.AEAD, nonce []byte, max int) *chunkReader {
	cr := &chunkReader{r: r, aead: a, max: max}
	copy(cr.nonce[:], nonce)
	return cr
}

func (c *chunkReader) open(dst []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	pt, err := c.aead.Open(dst[:0], c.nonce[:ns], dst, nil)
	if err != nil {
		return nil, errChunkAuth
	}
	incNonce(c.nonce[:ns])
	return pt, nil
}

func (c *chunkReader) release() {
	if c.held != nil {
		bufs.Put(c.held)
		c.held = nil
	}
	c.pend = nil
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pend) > 0 {
		n := copy(p, c.pend)
		c.pend = c.pend[n:]
		if len(c.pend) == 0 {
			c.release()
		}
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	ov := c.aead.Overhead()
	for {
		if n, err := io.ReadFull(c.r, c.hdr[:2+ov]); err != nil {
			// A read deadline that passes while waiting for the next chunk has consumed nothing: the caller may extend it
			// and read again. Anything else, the stream ending between chunks or a failure in the middle of one, is final.
			if n == 0 && isTimeout(err) {
				return 0, err
			}
			c.err = err
			return 0, err
		}
		l, err := c.open(c.hdr[:2+ov])
		if err != nil {
			c.err = err
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(l))
		if size > c.max {
			c.err = errors.New("shadowsocks: a chunk is longer than the protocol allows")
			return 0, c.err
		}
		need := size + ov
		var buf []byte
		var held *[]byte
		if len(p) >= need {
			buf = p[:need] // opened in place, no copy
		} else {
			held = bufs.Get().(*[]byte)
			buf = (*held)[:need]
		}
		if _, err := io.ReadFull(c.r, buf); err != nil {
			if held != nil {
				bufs.Put(held)
			}
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			c.err = err
			return 0, err
		}
		pt, err := c.open(buf)
		if err != nil {
			if held != nil {
				bufs.Put(held)
			}
			c.err = err
			return 0, err
		}
		if size == 0 {
			if held != nil {
				bufs.Put(held)
			}
			continue
		}
		if held == nil {
			return size, nil
		}
		n := copy(p, pt)
		if n < len(pt) {
			c.held, c.pend = held, pt[n:]
		} else {
			bufs.Put(held)
		}
		return n, nil
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// appendAddr writes a target address in the form both generations use: a type byte (1 IPv4, 3 name, 4 IPv6), the address,
// the port.
func appendAddr(b []byte, d xnet.Destination) []byte {
	switch d.Address.Family() {
	case xnet.AddressFamilyIPv4:
		b = append(b, 1)
		b = append(b, d.Address.IP()...)
	case xnet.AddressFamilyIPv6:
		b = append(b, 4)
		b = append(b, d.Address.IP()...)
	default:
		name := d.Address.Domain()
		b = append(b, 3, byte(len(name)))
		b = append(b, name...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(d.Port))
}

// --- the original AEAD protocol -------------------------------------------------------------------------------------

func (n *node) aeadFor(salt []byte) (cipher.AEAD, error) {
	c := n.acct.Cipher.(*ss.AEADCipher)
	sub := make([]byte, c.KeyBytes)
	if _, err := io.ReadFull(hkdf.New(sha1.New, n.acct.Key, salt, []byte("ss-subkey")), sub); err != nil {
		return nil, err
	}
	return c.AEADAuthCreator(sub), nil
}

// codecAEAD: a salt, then the address and the first data as chunks. The server answers with its own salt and chunks;
// there is no response header.
type codecAEAD struct {
	n    *node
	dest xnet.Destination
}

func (c *codecAEAD) Open(w io.Writer, first []byte) (xconn.Uplink, error) {
	salt := make([]byte, c.n.acct.Cipher.IVSize())
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	a, err := c.n.aeadFor(salt)
	if err != nil {
		return nil, err
	}
	hdr := appendAddr(make([]byte, 0, 300), c.dest)
	room := maxChunkAEAD - len(hdr)
	early, rest := first, []byte(nil)
	if len(early) > room {
		early, rest = first[:room], first[room:]
	}
	// The address and the first data are one chunk; with the salt they leave in one write.
	out := make([]byte, 0, len(salt)+len(hdr)+len(early)+2*(2+a.Overhead()))
	out = append(out, salt...)
	cw := newChunkWriter(nil, a, make([]byte, a.NonceSize()), maxChunkAEAD)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(hdr)+len(early)))
	out = cw.seal(out, l[:])
	out = cw.seal(out, append(hdr, early...))
	if _, err := w.Write(out); err != nil {
		return nil, err
	}
	cw.w = w
	if len(rest) > 0 {
		if _, err := cw.Write(rest); err != nil {
			return nil, err
		}
	}
	return cw, nil
}

func (c *codecAEAD) Response(r io.Reader) (io.Reader, error) {
	salt := make([]byte, c.n.acct.Cipher.IVSize())
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, err
	}
	a, err := c.n.aeadFor(salt)
	if err != nil {
		return nil, err
	}
	return newChunkReader(r, a, make([]byte, a.NonceSize()), maxChunkAEAD), nil
}

// --- SIP022 ---------------------------------------------------------------------------------------------------------

// codec22: the first data travels in the request's variable-length header; the server answers with a header that echoes
// our salt.
type codec22 struct {
	n    *node
	dest xnet.Destination
	salt [32]byte
}

func (c *codec22) Open(w io.Writer, first []byte) (xconn.Uplink, error) {
	m, psk := c.n.s.method22, c.n.s.psk
	klen := m.KeySaltLength
	salt := c.salt[:klen]
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	a, err := m.NewAEAD(ss22.DeriveSessionSubKey(psk[len(psk)-1], salt, klen))
	if err != nil {
		return nil, err
	}
	early, rest := first, []byte(nil)
	if len(early) > maxEarly {
		early, rest = first[:maxEarly], first[maxEarly:]
	}
	padding := 0
	if len(early) < maxPadding {
		padding = mrand.IntN(maxPadding) + 1
	}
	vh := appendAddr(make([]byte, 0, 300+padding+len(early)), c.dest)
	vh = binary.BigEndian.AppendUint16(vh, uint16(padding))
	vh = append(vh, make([]byte, padding)...)
	vh = append(vh, early...)

	bp := bufs.Get().(*[]byte)
	defer bufs.Put(bp)
	out := append((*bp)[:0], salt...)
	// One identity header for every key above the user's: the next key's hash, sealed under a key from this one.
	for i := 0; i < len(psk)-1; i++ {
		blk, err := m.NewBlock(ss22.DeriveIdentitySubKey(psk[i], salt, klen))
		if err != nil {
			return nil, err
		}
		h := ss22.DeriveUserPSKHash(psk[i+1])
		var enc [16]byte
		blk.Encrypt(enc[:], h[:])
		out = append(out, enc[:]...)
	}
	cw := newChunkWriter(nil, a, make([]byte, a.NonceSize()), maxChunk2022)
	var fixed [fixedRequestLen]byte
	fixed[0] = headerTypeClient
	binary.BigEndian.PutUint64(fixed[1:], uint64(now().Unix()))
	binary.BigEndian.PutUint16(fixed[9:], uint16(len(vh)))
	out = cw.seal(out, fixed[:])
	out = cw.seal(out, vh)
	if _, err := w.Write(out); err != nil {
		return nil, err
	}
	cw.w = w
	if len(rest) > 0 {
		if _, err := cw.Write(rest); err != nil {
			return nil, err
		}
	}
	return cw, nil
}

var (
	errBadResponse = errors.New("shadowsocks: the server's response header is wrong")
	errStale       = errors.New("shadowsocks: the server's response is too old or too new")
	errReplay      = errors.New("shadowsocks: the server's salt was used before")
)

func (c *codec22) Response(r io.Reader) (io.Reader, error) {
	m, psk := c.n.s.method22, c.n.s.psk
	klen := m.KeySaltLength
	var head [32 + 1 + 8 + 32 + 2 + 16]byte
	salt := head[:klen]
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, err
	}
	fixedLen := 1 + 8 + klen + 2
	fixed := head[klen : klen+fixedLen+16]
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, err
	}
	a, err := m.NewAEAD(ss22.DeriveSessionSubKey(psk[len(psk)-1], salt, klen))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	pt, err := a.Open(fixed[:0], nonce, fixed, nil)
	if err != nil {
		return nil, errChunkAuth
	}
	incNonce(nonce)
	if pt[0] != headerTypeServer {
		return nil, errBadResponse
	}
	if d := now().Sub(time.Unix(int64(binary.BigEndian.Uint64(pt[1:9])), 0)); d > timestampSlack || d < -timestampSlack {
		return nil, errStale
	}
	// A response made for another request (a recording of an earlier one, replayed) names that request's salt.
	if string(pt[9:9+klen]) != string(c.salt[:klen]) {
		return nil, errBadResponse
	}
	if !c.n.salts.fresh(salt, now()) {
		return nil, errReplay
	}
	cr := newChunkReader(r, a, nonce, maxChunk2022)
	// The first data of the response is a chunk of the announced length right after the header, without a length chunk of
	// its own.
	if first := int(binary.BigEndian.Uint16(pt[9+klen:])); first > 0 {
		held := bufs.Get().(*[]byte)
		buf := (*held)[:first+a.Overhead()]
		if _, err := io.ReadFull(r, buf); err != nil {
			bufs.Put(held)
			return nil, err
		}
		data, err := cr.open(buf)
		if err != nil {
			bufs.Put(held)
			return nil, err
		}
		cr.held, cr.pend = held, data
	}
	return cr, nil
}

// saltPool remembers the salts servers answered with in the last minute, so that a response is not accepted twice.
type saltPool struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// fresh records salt and reports whether it is new.
func (p *saltPool) fresh(salt []byte, at time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[string]time.Time{}
	}
	if len(p.seen) > saltPoolSoftLimit {
		for k, t := range p.seen {
			if at.Sub(t) > saltPoolKeep {
				delete(p.seen, k)
			}
		}
		if len(p.seen) > 8*saltPoolSoftLimit { // a flood of distinct salts: forget the oldest half-minute at least
			clear(p.seen)
		}
	}
	if t, ok := p.seen[string(salt)]; ok && at.Sub(t) <= saltPoolKeep {
		return false
	}
	p.seen[string(salt)] = at
	return true
}
