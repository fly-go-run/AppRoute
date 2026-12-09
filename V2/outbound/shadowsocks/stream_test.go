package shadowsocks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xtest"
	ss22 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"golang.org/x/crypto/chacha20poly1305"
)

// The stream framing against nothing but the protocol documents: chunks are taken apart here with the cipher alone, and a
// small SIP022 server written from the document checks the request and sends the responses a client must reject.

func testAEAD(t *testing.T, chacha bool) cipher.AEAD {
	t.Helper()
	key := bytes.Repeat([]byte{7}, 32)
	if chacha {
		a, err := chacha20poly1305.New(key)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	b, _ := aes.NewCipher(key)
	a, _ := cipher.NewGCM(b)
	return a
}

type countingWriter struct {
	bytes.Buffer
	calls int
}

func (c *countingWriter) Write(p []byte) (int, error) { c.calls++; return c.Buffer.Write(p) }

// splitChunks opens a chunk stream with the cipher alone and returns the payload sizes.
func splitChunks(t *testing.T, a cipher.AEAD, wire []byte) (sizes []int, data []byte) {
	t.Helper()
	nonce := make([]byte, a.NonceSize())
	ov := a.Overhead()
	for len(wire) > 0 {
		l, err := a.Open(nil, nonce, wire[:2+ov], nil)
		if err != nil {
			t.Fatalf("length block: %v", err)
		}
		incNonce(nonce)
		n := int(binary.BigEndian.Uint16(l))
		pt, err := a.Open(nil, nonce, wire[2+ov:2+ov+n+ov], nil)
		if err != nil {
			t.Fatalf("payload block: %v", err)
		}
		incNonce(nonce)
		sizes = append(sizes, n)
		data = append(data, pt...)
		wire = wire[2+ov+n+ov:]
	}
	return sizes, data
}

func TestChunkBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		max    int
		chacha bool
	}{{"aead", maxChunkAEAD, false}, {"2022", maxChunk2022, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a := testAEAD(t, tc.chacha)
			for _, size := range []int{1, 100, tc.max - 1, tc.max, tc.max + 1, 2 * tc.max, 100000, batchPayload, batchPayload + 1, 3*batchPayload + 5} {
				var out countingWriter
				w := newChunkWriter(&out, a, make([]byte, a.NonceSize()), tc.max)
				msg := make([]byte, size)
				_, _ = rand.Read(msg)
				if n, err := w.Write(msg); err != nil || n != size {
					t.Fatalf("write %d = %d, %v", size, n, err)
				}
				sizes, data := splitChunks(t, a, out.Bytes())
				if !bytes.Equal(data, msg) {
					t.Fatalf("%d bytes: the chunks do not carry the data", size)
				}
				want := 0 // a batch is cut into chunks on its own
				for rest := size; rest > 0; rest -= min(rest, batchPayload) {
					want += (min(rest, batchPayload) + tc.max - 1) / tc.max
				}
				if len(sizes) != want {
					t.Errorf("%d bytes: %d chunks, want %d", size, len(sizes), want)
				}
				for i, n := range sizes {
					if n > tc.max || n == 0 {
						t.Errorf("%d bytes: chunk %d holds %d", size, i, n)
					}
				}
				if want := (size + batchPayload - 1) / batchPayload; out.calls != want {
					t.Errorf("%d bytes: %d writes to the connection, want %d", size, out.calls, want)
				}
				// Read back with reads of every shape: a byte at a time, small, exactly a chunk, bigger than all.
				for _, p := range []int{1, 7, tc.max, 70000, 400000} {
					r := newChunkReader(iotest.OneByteReader(bytes.NewReader(out.Bytes())), a, make([]byte, a.NonceSize()), tc.max)
					if size > 50000 && p == 1 {
						continue // a byte at a time over a long message only repeats the same code
					}
					got, err := io.ReadAll(&limitedReads{r: r, n: p})
					if err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("%d bytes read %d at a time: %v, equal %v", size, p, err, bytes.Equal(got, msg))
					}
					r2 := newChunkReader(bytes.NewReader(out.Bytes()), a, make([]byte, a.NonceSize()), tc.max)
					got, err = io.ReadAll(&limitedReads{r: r2, n: p})
					if err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("%d bytes read %d at a time, whole input: %v", size, p, err)
					}
				}
			}
		})
	}
}

// limitedReads gives the reader a buffer of n bytes per call.
type limitedReads struct {
	r io.Reader
	n int
}

func (l *limitedReads) Read(p []byte) (int, error) {
	if len(p) > l.n {
		p = p[:l.n]
	}
	return l.r.Read(p)
}

func TestChunkReaderRejects(t *testing.T) {
	a := testAEAD(t, false)
	nonce := func() []byte { return make([]byte, a.NonceSize()) }
	frame := func(declared int, payload []byte) []byte {
		n := nonce()
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(declared))
		out := a.Seal(nil, n, l[:], nil)
		incNonce(n)
		return a.Seal(out, n, payload, nil)
	}
	read := func(wire []byte, max int) error {
		_, err := io.ReadAll(newChunkReader(bytes.NewReader(wire), a, nonce(), max))
		return err
	}
	if err := read(frame(5, []byte("hello")), maxChunkAEAD); err != nil {
		t.Fatalf("a good chunk: %v", err)
	}
	if err := read(nil, maxChunkAEAD); err != nil {
		t.Errorf("an empty stream = %v, want a clean end", err)
	}
	if err := read(frame(maxChunkAEAD+1, make([]byte, maxChunkAEAD+1)), maxChunkAEAD); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("a chunk over the AEAD limit = %v", err)
	}
	if err := read(frame(maxChunkAEAD+1, make([]byte, maxChunkAEAD+1)), maxChunk2022); err != nil {
		t.Errorf("the same chunk where 2022 allows it: %v", err)
	}
	good := frame(5, []byte("hello"))
	for _, at := range []int{0, 1, 2 + 16, 2 + 16 + 3, len(good) - 1} {
		bad := bytes.Clone(good)
		bad[at] ^= 1
		if err := read(bad, maxChunkAEAD); !errors.Is(err, errChunkAuth) {
			t.Errorf("flipped byte %d = %v, want an authentication failure", at, err)
		}
	}
	if err := read(good[:len(good)-3], maxChunkAEAD); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a stream cut inside a chunk = %v", err)
	}
	if err := read(good[:7], maxChunkAEAD); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a stream cut inside a length block = %v", err)
	}
	// A failure is final: the reader does not go on after a bad chunk.
	r := newChunkReader(bytes.NewReader(append(bytes.Clone(good[:len(good)-1]), good[len(good)-1]^1)), a, nonce(), maxChunkAEAD)
	if _, err := r.Read(make([]byte, 10)); err == nil {
		t.Fatal("a corrupt chunk read")
	}
	if _, err := r.Read(make([]byte, 10)); err == nil {
		t.Error("a reader went on after an authentication failure")
	}
	// An empty chunk carries nothing and is skipped.
	n := nonce()
	var wire []byte
	for _, payload := range [][]byte{{}, []byte("data")} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(payload)))
		wire = a.Seal(wire, n, l[:], nil)
		incNonce(n)
		wire = a.Seal(wire, n, payload, nil)
		incNonce(n)
	}
	got, err := io.ReadAll(newChunkReader(bytes.NewReader(wire), a, nonce(), maxChunkAEAD))
	if err != nil || string(got) != "data" {
		t.Errorf("empty chunk then data = %q, %v", got, err)
	}
}

// --- a SIP022 server, written from the document --------------------------------------------------------------------

type request22 struct {
	salt      []byte
	dest      string
	padding   int
	payload   []byte
	timestamp time.Time
	identity  [][]byte // the identity headers as sent
}

type server22 struct {
	t      *testing.T
	method *ss22.CipherMethod
	psk    [][]byte
	ln     net.Listener
}

func startServer22(t *testing.T, method string, keys []string, serve func(s *server22, c net.Conn, r *request22)) (*server22, Config) {
	t.Helper()
	m, err := ss22.GetCipherMethod(method)
	if err != nil {
		t.Fatal(err)
	}
	psk, err := ss22.ParsePSKList(strings.Join(keys, ":"), m.KeySaltLength)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &server22{t: t, method: m, psk: psk, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				r, err := s.readRequest(c)
				if err != nil {
					t.Errorf("the server cannot read the client's request: %v", err)
					return
				}
				serve(s, c, r)
			}()
		}
	}()
	h, p := xtest.HostPort(ln.Addr().String())
	return s, Config{Server: h, Port: p, Method: method, Password: strings.Join(keys, ":")}
}

func (s *server22) readRequest(c net.Conn) (*request22, error) {
	klen := s.method.KeySaltLength
	r := &request22{salt: make([]byte, klen)}
	if _, err := io.ReadFull(c, r.salt); err != nil {
		return nil, err
	}
	for i := 0; i < len(s.psk)-1; i++ {
		h := make([]byte, 16)
		if _, err := io.ReadFull(c, h); err != nil {
			return nil, err
		}
		r.identity = append(r.identity, h)
		// The header is the next key's hash under a key from this one.
		blk, _ := s.method.NewBlock(ss22.DeriveIdentitySubKey(s.psk[i], r.salt, klen))
		var dec [16]byte
		blk.Decrypt(dec[:], h)
		if want := ss22.DeriveUserPSKHash(s.psk[i+1]); dec != want {
			return nil, errors.New("identity header does not name the user key")
		}
	}
	a, _ := s.method.NewAEAD(ss22.DeriveSessionSubKey(s.psk[len(s.psk)-1], r.salt, klen))
	nonce := make([]byte, a.NonceSize())
	fixed := make([]byte, 11+16)
	if _, err := io.ReadFull(c, fixed); err != nil {
		return nil, err
	}
	pt, err := a.Open(nil, nonce, fixed, nil)
	if err != nil {
		return nil, err
	}
	incNonce(nonce)
	if pt[0] != 0 {
		return nil, errors.New("not a client header")
	}
	r.timestamp = time.Unix(int64(binary.BigEndian.Uint64(pt[1:9])), 0)
	vh := make([]byte, int(binary.BigEndian.Uint16(pt[9:]))+16)
	if _, err := io.ReadFull(c, vh); err != nil {
		return nil, err
	}
	pt, err = a.Open(nil, nonce, vh, nil)
	if err != nil {
		return nil, err
	}
	dest, n, err := ss22.ParseAddressPort(pt)
	if err != nil {
		return nil, err
	}
	r.dest = dest.NetAddr()
	pad := int(binary.BigEndian.Uint16(pt[n:]))
	r.padding = pad
	r.payload = pt[n+2+pad:]
	return r, nil
}

// respond sends the response the document describes, with the faults in o.
type response22 struct {
	keys     [][]byte // the key the response is sealed under (default: the server's user key)
	salt     []byte   // default: random
	echo     []byte   // default: the request's salt
	client   bool     // a client header instead of a server's
	age      time.Duration
	data     []byte
	followed []byte // a regular chunk after the first data
}

func (s *server22) respond(c net.Conn, r *request22, o response22) {
	klen := s.method.KeySaltLength
	key := s.psk[len(s.psk)-1]
	if o.keys != nil {
		key = o.keys[len(o.keys)-1]
	}
	salt := o.salt
	if salt == nil {
		salt = make([]byte, klen)
		_, _ = rand.Read(salt)
	}
	echo := o.echo
	if echo == nil {
		echo = r.salt
	}
	a, _ := s.method.NewAEAD(ss22.DeriveSessionSubKey(key, salt, klen))
	nonce := make([]byte, a.NonceSize())
	fixed := []byte{1}
	if o.client {
		fixed[0] = 0
	}
	fixed = binary.BigEndian.AppendUint64(fixed, uint64(time.Now().Add(-o.age).Unix()))
	fixed = append(fixed, echo...)
	fixed = binary.BigEndian.AppendUint16(fixed, uint16(len(o.data)))
	out := append([]byte(nil), salt...)
	out = a.Seal(out, nonce, fixed, nil)
	incNonce(nonce)
	if len(o.data) > 0 {
		out = a.Seal(out, nonce, o.data, nil)
		incNonce(nonce)
	}
	if len(o.followed) > 0 {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(o.followed)))
		out = a.Seal(out, nonce, l[:], nil)
		incNonce(nonce)
		out = a.Seal(out, nonce, o.followed, nil)
	}
	_, _ = c.Write(out)
}

func key16(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }

func get22(t *testing.T, cfg Config) ([]byte, error) {
	t.Helper()
	o, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := o.DialTCP(ctx, "example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, err := io.ReadAtLeast(c, b, 1)
	return b[:n], err
}

// The request is what the document says (one key, and a key list with identity headers), and a good response is read.
func TestSIP022RequestAndResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		method string
		keys   []string
	}{
		"aes-128":          {"2022-blake3-aes-128-gcm", []string{key16(1)}},
		"aes-128 two keys": {"2022-blake3-aes-128-gcm", []string{key16(1), key16(2)}},
		"aes-128 3 keys":   {"2022-blake3-aes-128-gcm", []string{key16(1), key16(2), key16(3)}},
		"aes-256":          {"2022-blake3-aes-256-gcm", []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))}},
		"chacha":           {"2022-blake3-chacha20-poly1305", []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))}},
	} {
		t.Run(name, func(t *testing.T) {
			seen := make(chan *request22, 1)
			_, cfg := startServer22(t, tc.method, tc.keys, func(s *server22, c net.Conn, r *request22) {
				seen <- r
				s.respond(c, r, response22{data: []byte("first"), followed: []byte("second")})
			})
			got, err := get22(t, cfg)
			if err != nil || string(got) != "first" {
				t.Fatalf("response = %q, %v", got, err)
			}
			r := <-seen
			if r.dest != "example.com:443" || string(r.payload) != "hello" {
				t.Errorf("request: dest %q payload %q", r.dest, r.payload)
			}
			if r.padding > maxPadding {
				t.Errorf("padding %d, the document allows 900", r.padding)
			}
			if d := time.Since(r.timestamp); d > 5*time.Second || d < -5*time.Second {
				t.Errorf("timestamp off by %v", d)
			}
			if len(r.identity) != len(tc.keys)-1 {
				t.Errorf("%d identity headers for %d keys", len(r.identity), len(tc.keys))
			}
		})
	}
	// With nothing to send the request is padded, and a server that speaks first is answered.
	_, cfg := startServer22(t, "2022-blake3-aes-128-gcm", []string{key16(1)}, func(s *server22, c net.Conn, r *request22) {
		if r.padding < 1 || r.padding > maxPadding || len(r.payload) != 0 {
			t.Errorf("empty request: padding %d payload %d", r.padding, len(r.payload))
		}
		s.respond(c, r, response22{data: []byte("banner")})
	})
	o, _ := New(cfg)
	defer o.Close()
	c, err := o.DialTCP(context.Background(), "127.0.0.1", 22)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 6)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "banner" {
		t.Fatalf("banner = %q, %v", b, err)
	}
}

// A client rejects a response sealed under another key, of the wrong type, too old or too new, made for another request
// (a recording replayed), or reusing a salt a server used before.
func TestSIP022ResponseRejections(t *testing.T) {
	wrongKey := [][]byte{bytes.Repeat([]byte{99}, 16)}
	var recorded []byte
	cases := map[string]struct {
		o    func(r *request22) response22
		want error
	}{
		"wrong key":     {func(*request22) response22 { return response22{keys: wrongKey, data: []byte("x")} }, errChunkAuth},
		"client header": {func(*request22) response22 { return response22{client: true, data: []byte("x")} }, errBadResponse},
		"too old":       {func(*request22) response22 { return response22{age: 2 * time.Minute, data: []byte("x")} }, errStale},
		"too new":       {func(*request22) response22 { return response22{age: -2 * time.Minute, data: []byte("x")} }, errStale},
		"other request": {func(*request22) response22 { return response22{echo: bytes.Repeat([]byte{5}, 16), data: []byte("x")} }, errBadResponse},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, cfg := startServer22(t, "2022-blake3-aes-128-gcm", []string{key16(1)}, func(s *server22, c net.Conn, r *request22) {
				s.respond(c, r, tc.o(r))
			})
			if _, err := get22(t, cfg); !errors.Is(err, tc.want) {
				t.Fatalf("read = %v, want %v", err, tc.want)
			}
		})
	}
	t.Run("recorded response replayed", func(t *testing.T) {
		var n int
		_, cfg := startServer22(t, "2022-blake3-aes-128-gcm", []string{key16(1)}, func(s *server22, c net.Conn, r *request22) {
			if n++; n == 1 {
				// A good response, kept as it went out.
				a, b := net.Pipe()
				go func() { s.respond(a, r, response22{data: []byte("first")}); a.Close() }()
				recorded, _ = io.ReadAll(b)
				_, _ = c.Write(recorded)
				return
			}
			_, _ = c.Write(recorded)
		})
		if got, err := get22(t, cfg); err != nil || string(got) != "first" {
			t.Fatalf("the first response = %q, %v", got, err)
		}
		if _, err := get22(t, cfg); !errors.Is(err, errBadResponse) {
			t.Fatalf("the replayed response = %v, want it refused (it names another request's salt)", err)
		}
	})
	t.Run("server salt used twice", func(t *testing.T) {
		salt := bytes.Repeat([]byte{42}, 16)
		_, cfg := startServer22(t, "2022-blake3-aes-128-gcm", []string{key16(1)}, func(s *server22, c net.Conn, r *request22) {
			s.respond(c, r, response22{salt: salt, data: []byte("x")})
		})
		o, _ := New(cfg) // one node: the pool belongs to it
		defer o.Close()
		try := func() error {
			c, err := o.DialTCP(context.Background(), "127.0.0.1", 1)
			if err != nil {
				return err
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Write([]byte("a"))
			_, err = io.ReadAtLeast(c, make([]byte, 1), 1)
			return err
		}
		if err := try(); err != nil {
			t.Fatalf("first: %v", err)
		}
		if err := try(); !errors.Is(err, errReplay) {
			t.Fatalf("second = %v, want the repeated salt refused", err)
		}
	})
}

func TestSaltPoolForgets(t *testing.T) {
	var p saltPool
	t0 := time.Now()
	if !p.fresh([]byte("a"), t0) || p.fresh([]byte("a"), t0.Add(time.Second)) {
		t.Fatal("a salt is new once")
	}
	if !p.fresh([]byte("a"), t0.Add(saltPoolKeep+time.Second)) {
		t.Error("a salt older than the window is forgotten")
	}
	for i := 0; i < 10*saltPoolSoftLimit; i++ {
		p.fresh(binary.BigEndian.AppendUint32(nil, uint32(i)), t0)
	}
	if len(p.seen) > 9*saltPoolSoftLimit {
		t.Errorf("the pool holds %d salts", len(p.seen))
	}
}

// The AEAD request, taken apart with the cipher alone.
func TestAEADRequestLayout(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, _ := ln.Accept()
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 0, 1024)
		buf := make([]byte, 1024)
		for len(b) < 16+2+16+7+5+16 {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			b = append(b, buf[:n]...)
		}
		got <- b
	}()
	h, p := xtest.HostPort(ln.Addr().String())
	o, err := New(Config{Server: h, Port: p, Method: AES128GCM, Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	c, err := o.DialTCP(context.Background(), "127.0.0.1", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hello"))
	wire := <-got
	n := o.(*node)
	a, err := n.aeadFor(wire[:16])
	if err != nil {
		t.Fatal(err)
	}
	sizes, data := splitChunks(t, a, wire[16:])
	if len(sizes) != 1 || !bytes.Equal(data, append([]byte{1, 127, 0, 0, 1, 0x1f, 0x90}, "hello"...)) {
		t.Errorf("chunks %v, data % x: want one chunk of address then data", sizes, data)
	}
}

// A read deadline that passes at a chunk boundary is the caller's to extend; one that passes inside a chunk ends the stream.
func TestChunkReaderDeadlineAtBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		max    int
		chacha bool
	}{{"aead", maxChunkAEAD, false}, {"2022", maxChunk2022, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a := testAEAD(t, tc.chacha)
			nonce := func() []byte { return make([]byte, a.NonceSize()) }
			cli, srv := net.Pipe()
			defer cli.Close()
			defer srv.Close()
			r := newChunkReader(cli, a, nonce(), tc.max)
			w := newChunkWriter(srv, a, nonce(), tc.max)
			_ = cli.SetReadDeadline(time.Now().Add(-time.Second))
			for i := 0; i < 2; i++ { // the timeout is not remembered: it comes each time the deadline has passed
				if _, err := r.Read(make([]byte, 8)); !isTimeout(err) {
					t.Fatalf("read with a past deadline = %v, want a timeout", err)
				}
			}
			_ = cli.SetReadDeadline(time.Time{})
			go func() { _, _ = w.Write([]byte("next chunk")) }()
			b := make([]byte, 32)
			if n, err := r.Read(b); err != nil || string(b[:n]) != "next chunk" {
				t.Fatalf("read after the deadline was cleared = %q, %v", b[:n], err)
			}
			// Again with a deadline that expires while waiting.
			_ = cli.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := r.Read(b); !isTimeout(err) {
				t.Fatalf("read that times out = %v", err)
			}
			_ = cli.SetReadDeadline(time.Time{})
			go func() { _, _ = w.Write([]byte("and another")) }()
			if n, err := r.Read(b); err != nil || string(b[:n]) != "and another" {
				t.Fatalf("read after a second timeout = %q, %v", b[:n], err)
			}
			// Inside a chunk: the length block arrives, the payload does not. The frame is cut, and that stays so.
			ov := a.Overhead()
			n2 := nonce()
			n2[0] = 4 // two chunks sealed so far (length and payload each); the next length block uses nonce 4
			var l [2]byte
			binary.BigEndian.PutUint16(l[:], 5)
			go func() { _, _ = srv.Write(a.Seal(nil, n2, l[:], nil)) }()
			_ = cli.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := r.Read(b); !isTimeout(err) {
				t.Fatalf("read inside a chunk = %v, want a timeout", err)
			}
			_ = cli.SetReadDeadline(time.Time{})
			if _, err := r.Read(b); err == nil || !isTimeout(r.err) {
				t.Errorf("a stream cut inside a chunk went on: %v (sticky %v, overhead %d)", err, r.err, ov)
			}
		})
	}
}
