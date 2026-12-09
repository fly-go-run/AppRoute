package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// tcpPair is two ends of a loopback connection (a pipe has no buffer, and a pong sent while the peer is writing would
// block).
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); accepted <- c }()
	client, err = net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return client, <-accepted
}

// wsPeer is the server side of one WebSocket connection, written from the RFC so the client is checked against
// something other than itself (the interop tests against Xray and sing-box are in the protocol packages).
type wsPeer struct {
	t   *testing.T
	c   net.Conn
	br  *bufio.Reader
	req *http.Request
}

// acceptPeer answers one upgrade request on c. status/accept let a test answer wrongly.
func acceptPeer(t *testing.T, c net.Conn, status int, badAccept bool) *wsPeer {
	t.Helper()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		t.Errorf("read upgrade: %v", err)
		return nil
	}
	sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if badAccept {
		accept = "bm9wZQ=="
	}
	resp := fmt.Sprintf("HTTP/1.1 %d X\r\nContent-Length: 0\r\n\r\n", status)
	if status == 101 {
		resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
	}
	if _, err := c.Write([]byte(resp)); err != nil {
		t.Errorf("write upgrade response: %v", err)
		return nil
	}
	return &wsPeer{t: t, c: c, br: br, req: req}
}

type frame struct {
	fin     bool
	op      byte
	masked  bool
	payload []byte
}

// readFrame reads one client frame and unmasks it.
func (p *wsPeer) readFrame() (frame, error) {
	var h [2]byte
	if _, err := io.ReadFull(p.br, h[:]); err != nil {
		return frame{}, err
	}
	f := frame{fin: h[0]&0x80 != 0, op: h[0] & 0xF, masked: h[1]&0x80 != 0}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(p.br, b[:]); err != nil {
			return f, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(p.br, b[:]); err != nil {
			return f, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	var key [4]byte
	if f.masked {
		if _, err := io.ReadFull(p.br, key[:]); err != nil {
			return f, err
		}
	}
	f.payload = make([]byte, n)
	if _, err := io.ReadFull(p.br, f.payload); err != nil {
		return f, err
	}
	if f.masked {
		for i := range f.payload {
			f.payload[i] ^= key[i&3]
		}
	}
	return f, nil
}

// writeFrame sends one unmasked frame; opt lets a test set bits.
func (p *wsPeer) writeFrame(fin bool, op byte, payload []byte, wide bool) {
	p.t.Helper()
	b := []byte{op}
	if fin {
		b[0] |= 0x80
	}
	switch {
	case wide:
		b = append(b, 127)
		b = binary.BigEndian.AppendUint64(b, uint64(len(payload)))
	case len(payload) < 126:
		b = append(b, byte(len(payload)))
	case len(payload) <= 0xFFFF:
		b = append(b, 126)
		b = binary.BigEndian.AppendUint16(b, uint16(len(payload)))
	default:
		b = append(b, 127)
		b = binary.BigEndian.AppendUint64(b, uint64(len(payload)))
	}
	if _, err := p.c.Write(append(b, payload...)); err != nil {
		p.t.Errorf("peer write: %v", err)
	}
}

// pipePeer runs the server side on one end of a pipe and upgrades the other end.
func pipePeer(t *testing.T, w WebSocket, early []byte) (net.Conn, *wsPeer) {
	t.Helper()
	cc, sc := tcpPair(t)
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	peerc := make(chan *wsPeer, 1)
	go func() { peerc <- acceptPeer(t, sc, 101, false) }()
	client, err := w.Check("server.example")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.Upgrade(ctx, cc, early)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	return conn, <-peerc
}

func TestUpgradeRequest(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{
		Path:    "/a b/c?x=1&ed=64",
		Headers: map[string]string{"X-Custom": "yes", "host": "front.example.com"},
	}, []byte("early!"))
	defer conn.Close()
	r := p.req
	if r.Method != "GET" || r.URL.Path != "/a b/c" || r.URL.Query().Get("x") != "1" || r.URL.Query().Has("ed") {
		t.Errorf("request line: %s %s", r.Method, r.URL)
	}
	if r.Host != "front.example.com" {
		t.Errorf("Host = %q, the Host header must win", r.Host)
	}
	if r.Header.Get("X-Custom") != "yes" || r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Errorf("headers: %v", r.Header)
	}
	if ua := r.Header.Get("User-Agent"); !strings.Contains(ua, "Chrome") {
		t.Errorf("User-Agent = %q", ua)
	}
	got, err := base64.RawURLEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Protocol"))
	if err != nil || string(got) != "early!" {
		t.Errorf("early data header = %q, %v", r.Header.Get("Sec-WebSocket-Protocol"), err)
	}
}

func TestUpgradeDefaults(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	if p.req.URL.Path != "/" || p.req.Host != "server.example" || p.req.Header.Get("Sec-WebSocket-Protocol") != "" {
		t.Errorf("request: %s host %q", p.req.URL, p.req.Host)
	}
	// A header named by the node carries early data.
	conn2, p2 := pipePeer(t, WebSocket{MaxEarlyData: 10, EarlyDataHeader: "X-Ed"}, []byte("hi"))
	defer conn2.Close()
	if p2.req.Header.Get("X-Ed") != base64.RawURLEncoding.EncodeToString([]byte("hi")) {
		t.Errorf("X-Ed = %q", p2.req.Header.Get("X-Ed"))
	}
}

func TestCheckRejects(t *testing.T) {
	for name, w := range map[string]WebSocket{
		"negative early data":     {MaxEarlyData: -1},
		"early data without name": {MaxEarlyData: 10},
		"header injection":        {Headers: map[string]string{"X": "a\r\nInjected: 1"}},
		"host injection":          {Host: "a\r\nInjected: 1"},
		"bad header name":         {Headers: map[string]string{"X:Y": "1"}},
	} {
		if _, err := w.Check("h"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestUpgradeRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		bad    bool
	}{"not 101": {404, false}, "wrong accept": {101, true}} {
		cc, sc := tcpPair(t)
		go acceptPeer(t, sc, tc.status, tc.bad)
		c, _ := WebSocket{}.Check("h")
		_, err := c.Upgrade(context.Background(), cc, nil)
		if err == nil {
			t.Errorf("%s: upgrade succeeded", name)
		}
		// The connection is closed on error.
		if _, werr := cc.Write([]byte("x")); werr == nil {
			t.Errorf("%s: connection still open", name)
		}
		_ = sc.Close()
	}
}

func TestUpgradeContextEndsHandshake(t *testing.T) {
	cc, sc := tcpPair(t) // the far side never answers
	defer sc.Close()
	go io.Copy(io.Discard, sc)
	c, _ := WebSocket{}.Check("h")
	ctx, cancel := context.WithCancelCause(context.Background())
	errc := make(chan error, 1)
	go func() { _, err := c.Upgrade(ctx, cc, nil); errc <- err }()
	time.Sleep(100 * time.Millisecond)
	cause := errors.New("reset")
	start := time.Now()
	cancel(cause)
	select {
	case err := <-errc:
		if !errors.Is(err, cause) || time.Since(start) > time.Second {
			t.Fatalf("upgrade = %v after %v", err, time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelling the context did not end the handshake")
	}
}

// Plain connections send a frame in one write, TLS ones in pieces of a record; the peer sees the same frames.
func TestMaskedFramesOfEverySize(t *testing.T) {
	for _, tls := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "pieces"}[tls], func(t *testing.T) { maskedFramesOfEverySize(t, tls) })
	}
}

func maskedFramesOfEverySize(t *testing.T, tls bool) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	conn.(*wsConn).tls = tls
	for _, n := range []int{1, 125, 126, 127, 65535, 65536, 200_000} {
		msg := bytes.Repeat([]byte{byte(n)}, n)
		msg[0], msg[n-1] = 1, 2
		errc := make(chan error, 1)
		go func() {
			var got []byte
			for len(got) < n {
				f, err := p.readFrame()
				if err != nil {
					errc <- err
					return
				}
				if !f.masked || !f.fin || f.op != opBinary {
					errc <- errors.New("client frame must be a final, masked binary frame")
					return
				}
				got = append(got, f.payload...)
			}
			if !bytes.Equal(got, msg) {
				errc <- errors.New("payload differs")
				return
			}
			errc <- nil
		}()
		if m, err := conn.Write(msg); err != nil || m != n {
			t.Fatalf("write %d = %d, %v", n, m, err)
		}
		if err := <-errc; err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

func TestMaskKeyDiffers(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	keys := map[[4]byte]bool{}
	go func() {
		for i := 0; i < 20; i++ {
			conn.Write([]byte("aaaaaaaa"))
		}
	}()
	for i := 0; i < 20; i++ {
		var h [2]byte
		io.ReadFull(p.br, h[:])
		var k [4]byte
		io.ReadFull(p.br, k[:])
		keys[k] = true
		io.CopyN(io.Discard, p.br, int64(h[1]&0x7F))
	}
	if len(keys) < 15 {
		t.Errorf("only %d distinct masking keys in 20 frames", len(keys))
	}
}

func TestReadServerFrames(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	go func() {
		p.writeFrame(true, opBinary, []byte("one"), false)
		p.writeFrame(false, opText, []byte("fra"), false)  // a fragmented message
		p.writeFrame(true, opPing, []byte("ping!"), false) // a ping between fragments
		p.writeFrame(true, opContinuation, []byte("gments"), false)
		p.writeFrame(true, opBinary, nil, false) // an empty message
		p.writeFrame(true, opPong, []byte("unasked"), false)
		p.writeFrame(true, opBinary, []byte("wide"), true) // a 64-bit length for a short payload
		big := bytes.Repeat([]byte("x"), 70000)
		p.writeFrame(true, opBinary, big, false)
		p.writeFrame(true, opClose, []byte{0x03, 0xE8}, false)
	}()
	var got []byte
	buf := make([]byte, 5) // smaller than the frames
	for {
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			if err != io.EOF {
				t.Fatalf("read: %v", err)
			}
			break
		}
	}
	want := append([]byte("onefragmentswide"), bytes.Repeat([]byte("x"), 70000)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes (%q...), want %d", len(got), got[:min(len(got), 30)], len(want))
	}
	// The client answered the ping with a pong that carries the same bytes, and the close with its own.
	var pong, closeSeen bool
	for !closeSeen {
		f, err := p.readFrame()
		if err != nil {
			break
		}
		switch f.op {
		case opPong:
			pong = string(f.payload) == "ping!"
		case opClose:
			closeSeen = true
		}
	}
	if !pong || !closeSeen {
		t.Errorf("pong %v, close %v", pong, closeSeen)
	}
	// The end is lasting.
	if _, err := conn.Read(buf); err != io.EOF {
		t.Errorf("read after the close frame = %v", err)
	}
}

func TestReadRejectsBadFrames(t *testing.T) {
	for name, raw := range map[string][]byte{
		"reserved bit":       {0xC2, 0x01, 'x'},
		"masked from server": {0x82, 0x81, 1, 2, 3, 4, 'x'},
		"reserved opcode":    {0x83, 0x00},
		"fragmented ping":    {0x09, 0x00},
		"long control":       {0x89, 126, 0, 200},
	} {
		conn, p := pipePeer(t, WebSocket{}, nil)
		go p.c.Write(raw)
		if _, err := conn.Read(make([]byte, 8)); err == nil || err == io.EOF {
			t.Errorf("%s: read = %v, want a protocol error", name, err)
		}
		_ = conn.Close()
	}
}

// A read that times out in the middle of a frame header, or of a payload, loses nothing: the next read goes on.
func TestReadDeadlineKeepsTheStream(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	payload := bytes.Repeat([]byte("abcdefgh"), 100) // 800 bytes: a 16-bit length
	frame := append([]byte{0x82, 126, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	send := make(chan []byte)
	go func() {
		for b := range send {
			p.c.Write(b)
		}
	}()
	defer close(send)
	var got []byte
	buf := make([]byte, 300)
	pieces := [][]byte{frame[:1], frame[1:3], frame[3:100], frame[100:500], frame[500:]}
	for _, piece := range pieces {
		_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := conn.Read(buf); !os.IsTimeout(err) {
			t.Fatalf("read with nothing sent = %v, want a timeout", err)
		}
		send <- piece
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		time.Sleep(20 * time.Millisecond)
		for len(got) < len(payload) {
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := conn.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				if !os.IsTimeout(err) {
					t.Fatalf("read: %v", err)
				}
				break
			}
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %d bytes, want %d intact", len(got), len(payload))
	}
}

func TestCloseWakesReadAndSendsCloseFrame(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	errc := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); errc <- err }()
	time.Sleep(50 * time.Millisecond)
	closeSeen := make(chan bool, 1)
	go func() { f, err := p.readFrame(); closeSeen <- err == nil && f.op == opClose && f.masked }()
	_ = conn.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("read returned no error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not wake the read")
	}
	if !<-closeSeen {
		t.Error("no masked close frame before the connection closed")
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Error("write after Close succeeded")
	}
	_ = conn.Close() // twice is fine
}

func TestLazyConn(t *testing.T) {
	type call struct{ early []byte }
	mk := func(max int, calls chan<- call) (*LazyConn, net.Conn) {
		cc, sc := tcpPair(t)
		t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
		return NewLazy(context.Background(), max, func(ctx context.Context, early []byte) (net.Conn, error) {
			calls <- call{early}
			return cc, nil
		}), sc
	}
	t.Run("first write fits", func(t *testing.T) {
		calls := make(chan call, 1)
		l, _ := mk(8, calls)
		if n, err := l.Write([]byte("fits")); n != 4 || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
		if c := <-calls; string(c.early) != "fits" {
			t.Errorf("early = %q", c.early)
		}
	})
	t.Run("first write too large", func(t *testing.T) {
		calls := make(chan call, 1)
		l, sc := mk(3, calls)
		done := make(chan struct{})
		var got []byte
		go func() { got = make([]byte, 6); io.ReadFull(sc, got); close(done) }()
		if n, err := l.Write([]byte("larger")); n != 6 || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
		<-done
		if c := <-calls; c.early != nil || string(got) != "larger" {
			t.Errorf("early = %q, then %q", c.early, got)
		}
	})
	t.Run("empty write dials", func(t *testing.T) {
		calls := make(chan call, 1)
		l, _ := mk(8, calls)
		if n, err := l.Write(nil); n != 0 || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
		if c := <-calls; c.early != nil {
			t.Errorf("early = %q", c.early)
		}
	})
	t.Run("a read waits for the write; close ends it", func(t *testing.T) {
		calls := make(chan call, 1)
		l, _ := mk(8, calls)
		errc := make(chan error, 1)
		go func() { _, err := l.Read(make([]byte, 1)); errc <- err }()
		select {
		case <-errc:
			t.Fatal("read returned before any write")
		case <-time.After(100 * time.Millisecond):
		}
		_ = l.Close()
		select {
		case err := <-errc:
			if err == nil {
				t.Error("read after Close = nil")
			}
		case <-time.After(time.Second):
			t.Fatal("Close did not wake the read")
		}
		if len(calls) != 0 {
			t.Error("closed before the first write, yet dialed")
		}
	})
	t.Run("a dial error is the write's", func(t *testing.T) {
		boom := errors.New("boom")
		l := NewLazy(context.Background(), 8, func(context.Context, []byte) (net.Conn, error) { return nil, boom })
		if _, err := l.Write([]byte("x")); !errors.Is(err, boom) {
			t.Fatalf("write = %v", err)
		}
		if _, err := l.Read(make([]byte, 1)); !errors.Is(err, boom) {
			t.Fatalf("read = %v", err)
		}
	})
	t.Run("Close during the dial ends it", func(t *testing.T) {
		started := make(chan struct{})
		l := NewLazy(context.Background(), 8, func(ctx context.Context, _ []byte) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		errc := make(chan error, 1)
		go func() { _, err := l.Write([]byte("x")); errc <- err }()
		<-started
		_ = l.Close()
		select {
		case err := <-errc:
			if err == nil {
				t.Error("write succeeded")
			}
		case <-time.After(time.Second):
			t.Fatal("Close did not end the dial")
		}
	})
}

// settingsClamp lowers the announced maximum frame size however the first SETTINGS frame is cut up, and leaves the rest
// of the stream alone.
func TestSettingsClamp(t *testing.T) {
	settings := []byte{
		0, 0, 18, 4, 0, 0, 0, 0, 0, // SETTINGS, 3 entries
		0, 3, 0, 0, 0, 100, // MAX_CONCURRENT_STREAMS 100
		0, 5, 0, 0x10, 0, 0, // MAX_FRAME_SIZE 1 MiB
		0, 4, 0, 0x40, 0, 0, // INITIAL_WINDOW_SIZE
	}
	rest := []byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0x10, 0, 0} // a later SETTINGS frame: left as it is
	stream := append(append([]byte(nil), settings...), rest...)
	want := append([]byte(nil), stream...)
	copy(want[9+6+2:], []byte{0, 0, 0x40, 0})
	for cut := 1; cut <= len(stream); cut++ {
		c1, c2 := tcpPair(t)
		go func() { c2.Write(stream[:cut]); time.Sleep(10 * time.Millisecond); c2.Write(stream[cut:]); c2.Close() }()
		got, err := io.ReadAll(&settingsClamp{Conn: c1})
		c1.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("cut at %d: got %v, %v\nwant %v", cut, got, err, want)
		}
	}
	// A stream that does not start with SETTINGS is passed on untouched.
	other := []byte{0, 0, 2, 1, 0, 0, 0, 0, 1, 9, 9, 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0x10, 0, 0}
	c1, c2 := tcpPair(t)
	go func() { c2.Write(other); c2.Close() }()
	if got, _ := io.ReadAll(&settingsClamp{Conn: c1}); !bytes.Equal(got, other) {
		t.Errorf("a stream without a leading SETTINGS frame was changed: %v", got)
	}
}

// A ping that arrives while a long write holds the wire is answered when the write's frame is out, not dropped.
func TestPongIsNotLostUnderWriteLoad(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	// The client reads (that is where a ping is handled) and writes a lot while the peer does not read yet.
	go func() { _, _ = conn.Read(make([]byte, 1)) }()
	big := bytes.Repeat([]byte("x"), 32<<20)
	wrote := make(chan error, 1)
	go func() { _, err := conn.Write(big); wrote <- err }()
	time.Sleep(300 * time.Millisecond) // the write is stuck: the socket buffers are full
	p.writeFrame(true, opPing, []byte("keepalive"), false)
	time.Sleep(300 * time.Millisecond) // the reader has seen the ping and could not answer
	pong := false
	got := 0
	for got < len(big) || !pong {
		f, err := p.readFrame()
		if err != nil {
			t.Fatalf("after %d bytes: %v", got, err)
		}
		switch f.op {
		case opBinary:
			got += len(f.payload)
		case opPong:
			pong = string(f.payload) == "keepalive"
		}
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
}

// Answering a ping does not undo the write deadline the caller set.
func TestControlFrameKeepsTheWriteDeadline(t *testing.T) {
	conn, p := pipePeer(t, WebSocket{}, nil)
	defer conn.Close()
	go func() { _, _ = conn.Read(make([]byte, 1)) }()
	go io.Copy(io.Discard, p.br)
	_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
	p.writeFrame(true, opPing, nil, false)
	time.Sleep(100 * time.Millisecond) // the pong went out
	time.Sleep(400 * time.Millisecond) // and the deadline passed
	if _, err := conn.Write([]byte("late")); !os.IsTimeout(err) {
		t.Fatalf("write after the deadline = %v, want a timeout", err)
	}
}
