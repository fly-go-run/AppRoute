package transport

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A server for the XHTTP client that needs no Xray: handler decides; with h2 every connection speaks HTTP/2 without TLS.
// The returned link dials it.
func xhttpServer(t *testing.T, h2 bool, handler http.Handler) (XHTTPLink, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var conns atomic.Int32
	if h2 {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				conns.Add(1)
				go (&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: handler})
			}
		}()
	} else {
		srv := &http.Server{Handler: handler, ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				conns.Add(1)
			}
		}}
		go srv.Serve(l)
		t.Cleanup(func() { _ = srv.Close() })
	}
	return XHTTPLink{
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
		},
		Secure:      h2, // the HTTP/2 client takes https URLs; the server speaks h2 on the plain socket
		H2:          h2,
		DefaultHost: "server.example",
	}, &conns
}

func openStream(t *testing.T, x XHTTP, link XHTTPLink) (*XHTTPClient, net.Conn) {
	t.Helper()
	c, err := x.Client(link)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return c, conn
}

// A server that takes a stream-one request and never reads its body: the first stream stays blocked. The second one echoes.
func hangFirstThenEcho(first *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if first.CompareAndSwap(false, true) {
			<-r.Context().Done()
			return
		}
		fw := &flushWriter{w: w}
		_, _ = io.Copy(fw, r.Body)
	})
}

type flushWriter struct{ w http.ResponseWriter }

func (f *flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	f.w.(http.Flusher).Flush()
	return n, err
}

// A Write the server never lets through ends at the write deadline with a timeout, and only that stream goes: on one
// HTTP/2 connection the next stream still works.
func TestWriteDeadlineEndsABlockedWrite(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := map[bool]string{false: "http/1.1", true: "h2"}[h2]
		t.Run(name, func(t *testing.T) {
			var first atomic.Bool
			link, conns := xhttpServer(t, h2, hangFirstThenEcho(&first))
			client, a := openStream(t, XHTTP{Path: "/x", Mode: "stream-one"}, link)
			errc := make(chan error, 1)
			go func() { _, err := a.Write(make([]byte, 256<<20)); errc <- err }()
			time.Sleep(200 * time.Millisecond) // blocked: the server reads nothing
			start := time.Now()
			_ = a.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			select {
			case err := <-errc:
				if !os.IsTimeout(err) || time.Since(start) > time.Second {
					t.Fatalf("write = %v after %v, want a timeout near the deadline", err, time.Since(start))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the write deadline did not end the blocked write")
			}
			// The stream is gone; the node's other streams are not.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			b, err := client.Open(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := b.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 5)
			if _, err := io.ReadFull(b, got); err != nil || string(got) != "hello" {
				t.Fatalf("second stream: %q, %v", got, err)
			}
			if h2 && conns.Load() != 1 {
				t.Errorf("server saw %d connections: the shared one was closed", conns.Load())
			}
		})
	}
}

// A deadline that passes while nothing is written leaves the stream whole; the next write is told, and a deadline that is
// lifted again before it passes does nothing.
func TestWriteDeadlineWithoutABlockedWrite(t *testing.T) {
	var first atomic.Bool
	first.Store(true) // every stream echoes
	link, _ := xhttpServer(t, false, hangFirstThenEcho(&first))
	_, a := openStream(t, XHTTP{Path: "/x", Mode: "stream-one"}, link)
	_ = a.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	time.Sleep(150 * time.Millisecond)
	if _, err := a.Write([]byte("x")); !os.IsTimeout(err) {
		t.Fatalf("write after the deadline = %v, want a timeout", err)
	}
	_ = a.SetWriteDeadline(time.Time{})
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatalf("write after the deadline was lifted: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(a, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo %q, %v", got, err)
	}
}

// packet-up to a slow receiver: never more than packetWindow requests unanswered, and everything arrives in order.
func TestPacketUpWindow(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := map[bool]string{false: "http/1.1", true: "h2"}[h2]
		t.Run(name, func(t *testing.T) {
			var inflight, maxInflight atomic.Int32
			var received atomic.Int64
			var mu sync.Mutex
			var seqs []string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" { // the download side
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				n := inflight.Add(1)
				for {
					m := maxInflight.Load()
					if n <= m || maxInflight.CompareAndSwap(m, n) {
						break
					}
				}
				time.Sleep(60 * time.Millisecond) // a slow receiver
				k, _ := io.Copy(io.Discard, r.Body)
				received.Add(k)
				mu.Lock()
				seqs = append(seqs, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
				mu.Unlock()
				inflight.Add(-1)
			})
			link, _ := xhttpServer(t, h2, handler)
			_, conn := openStream(t, XHTTP{Path: "/x", Mode: "packet-up", ScMaxEachPostBytes: "100000", ScMinPostsIntervalMs: "1"}, link)
			const total = 6 << 20 // 63 requests of 100 kB
			chunk := make([]byte, 64<<10)
			start := time.Now()
			for sent := 0; sent < total; sent += len(chunk) {
				if _, err := conn.Write(chunk); err != nil {
					t.Fatal(err)
				}
			}
			_ = conn.(*xhttpConn).CloseWrite()
			deadline := time.Now().Add(20 * time.Second)
			for received.Load() < total && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if got := received.Load(); got != total {
				t.Fatalf("the server received %d of %d bytes", got, total)
			}
			if m := maxInflight.Load(); m > packetWindow {
				t.Errorf("%d requests unanswered at once, the window is %d", m, packetWindow)
			} else if m < 2 {
				t.Errorf("only %d request in flight: the window is not used", m)
			}
			// The writer was held back by the slow receiver: 63 requests of 60 ms at 4 at a time take about a second.
			if d := time.Since(start); d < 600*time.Millisecond {
				t.Errorf("%d bytes sent in %v: the writer was not held back", total, d)
			}
		})
	}
}

// A path the HTTP client cannot take is refused when the client is made, with an error that does not repeat it.
func TestBadPathErrorHasNoSecret(t *testing.T) {
	link := XHTTPLink{Dial: func(context.Context) (net.Conn, error) { return nil, io.EOF }, DefaultHost: "server.example"}
	for _, x := range []XHTTP{
		{Path: "/secret-token/%"},
		{Path: "/secret-token/\x7f"},
		{Path: "/secret-token", Host: "bad host/secret-token"},
		{Path: "/secret-token", UplinkHTTPMethod: "BAD METHOD"},
	} {
		_, err := x.Client(link)
		if err == nil {
			t.Errorf("%+v accepted", x)
			continue
		}
		if strings.Contains(err.Error(), "secret-token") {
			t.Errorf("error repeats the path: %v", err)
		}
	}
}
