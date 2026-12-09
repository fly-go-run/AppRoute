package group

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A probe reaches the network only through the dial it is given, with HEAD, and keeps the redirect as the answer.
func TestProbeSendsHeadThroughTheGivenDialOnlyAndDoesNotFollowRedirects(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // an environment proxy must not be used
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	var method atomic.Value
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		method.Store(r.Method)
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	var dialed atomic.Value
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		dialed.Store(addr)
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	d, ok, err := Probe(context.Background(), "http://probe.example/204", dial, func(s int) bool { return s == 204 })
	if err != nil || !ok || d < time.Millisecond {
		t.Fatalf("delay %v ok %v err %v", d, ok, err)
	}
	if method.Load() != "HEAD" || dialed.Load() != "probe.example:80" {
		t.Fatalf("method %v, dialled %v", method.Load(), dialed.Load())
	}
	// A redirect is the answer: the status is checked, the target is not fetched.
	_, ok, err = Probe(context.Background(), "http://probe.example/go", dial, func(s int) bool { return s == 204 })
	if err != nil || ok || hits.Load() != 2 {
		t.Fatalf("redirect: ok %v err %v hits %d", ok, err, hits.Load())
	}
	// Any status passes without a check.
	if _, ok, err = Probe(context.Background(), "http://probe.example/go", dial, nil); err != nil || !ok {
		t.Fatalf("no status check: %v %v", ok, err)
	}
}

// The timeout covers the dial, and a failure never carries the URL (it may hold a token).
func TestProbeTimesOutInTheDialAndKeepsTheURLOutOfItsErrors(t *testing.T) {
	hang := func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := Probe(ctx, "https://probe.example/path?token=SECRET", hang, nil)
	if err == nil || time.Since(start) > time.Second || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	refuse := func(context.Context, string) (net.Conn, error) { return nil, errors.New("dial failed") }
	_, _, err = Probe(context.Background(), "https://probe.example/path?token=SECRET", refuse, nil)
	if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "probe.example/path") {
		t.Fatalf("error leaks the URL: %v", err)
	}
	var pe *ProbeError
	if !errors.As(err, &pe) {
		t.Fatalf("not a ProbeError: %T", err)
	}
	if _, _, err = Probe(context.Background(), "ftp://probe.example/", refuse, nil); !errors.Is(err, ErrProbeScheme) {
		t.Fatalf("scheme: %v", err)
	}
}

// TLS is verified against the system roots: a server with an unknown certificate is a failure, not a pass.
func TestProbeVerifiesTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := Probe(ctx, "https://probe.example/204", dial, nil); err == nil {
		t.Fatal("an unknown certificate passed")
	}
}
