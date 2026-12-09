package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
)

// LR2 (docs/specs/LR2-node-quality.md): stability sampling, byte- and time-bounded download speed, and REST validation.

type fakeQualityOutbound struct {
	dials atomic.Int32
	dial  func(ctx context.Context, host string, port uint16) (net.Conn, error)
}

func (f *fakeQualityOutbound) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	f.dials.Add(1)
	return f.dial(ctx, host, port)
}

func (f *fakeQualityOutbound) ListenUDP(context.Context) (net.PacketConn, error) {
	return nil, errors.New("udp unsupported")
}

func (f *fakeQualityOutbound) SupportsUDP() bool { return false }
func (f *fakeQualityOutbound) ResetSession()     {}
func (f *fakeQualityOutbound) Close() error      { return nil }

func TestMeasureQualityComputesStatsAndByteBoundedDownload(t *testing.T) {
	var headCount atomic.Int32
	var dlCount atomic.Int32
	payload := bytes.Repeat([]byte("a"), 256*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/204":
			n := headCount.Add(1)
			// Deterministic varying latencies: 10, 30, 20, 40, 20 ms -> median 20, jitter mean(|20|,|10|,|20|,|20|)=17.5 -> 18 ms
			sleepMs := []int{10, 30, 20, 40, 20}[(int(n)-1)%5]
			time.Sleep(time.Duration(sleepMs) * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		case "/down":
			dlCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var dials atomic.Int32
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	opts := qualityOptions{
		samples:         5,
		delayURL:        srv.URL + "/204",
		sampleTimeout:   2 * time.Second,
		downloadURL:     srv.URL + "/down",
		maxBytes:        64 * 1024, // cap below 256 KiB payload
		downloadTimeout: 3 * time.Second,
	}
	res := measureQuality(context.Background(), dial, opts)
	if res.Attempts != 5 || res.Succeeded != 5 {
		t.Fatalf("samples = %d/%d, want 5/5", res.Succeeded, res.Attempts)
	}
	if res.MinDelay <= 0 || res.MaxDelay < res.MedianDelay || res.MedianDelay < res.MinDelay {
		t.Fatalf("ordering broken: min=%d med=%d max=%d", res.MinDelay, res.MedianDelay, res.MaxDelay)
	}
	if res.Jitter == nil || *res.Jitter < 5 {
		t.Fatalf("jitter = %v, want >= 5 ms", res.Jitter)
	}
	if res.DownloadBytes != 64*1024 {
		t.Fatalf("downloadBytes = %d, want %d", res.DownloadBytes, 64*1024)
	}
	if res.DownloadDurationMs < 1 || res.DownloadBps <= 0 {
		t.Fatalf("download metrics invalid: dur=%d bps=%d", res.DownloadDurationMs, res.DownloadBps)
	}
	if res.MeasuredAt == 0 || dlCount.Load() != 1 || dials.Load() != 6 {
		t.Fatalf("counts: measuredAt=%d dl=%d dials=%d", res.MeasuredAt, dlCount.Load(), dials.Load())
	}
}

func TestMeasureQualityTimeBoundedDownloadStopsAtTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		chunk := bytes.Repeat([]byte("b"), 4096)
		for i := 0; i < 200; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	}))
	defer srv.Close()

	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	opts := qualityOptions{
		samples:         2,
		delayURL:        srv.URL + "/204",
		sampleTimeout:   2 * time.Second,
		downloadURL:     srv.URL + "/down",
		maxBytes:        10 * 1024 * 1024,
		downloadTimeout: 200 * time.Millisecond,
	}
	start := time.Now()
	res := measureQuality(context.Background(), dial, opts)
	took := time.Since(start)
	if took > 2*time.Second {
		t.Fatalf("time-bounded download took %v, expected ~200 ms", took)
	}
	if res.DownloadBytes <= 0 || res.DownloadBytes >= opts.maxBytes {
		t.Fatalf("downloadBytes = %d, expected partial > 0 and < %d", res.DownloadBytes, opts.maxBytes)
	}
	if res.DownloadBps <= 0 || res.DownloadDurationMs < 100 {
		t.Fatalf("download speed invalid: dur=%d bps=%d", res.DownloadDurationMs, res.DownloadBps)
	}
}

func TestMeasureQualityPartialLossAndDownloadFailure(t *testing.T) {
	var headCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/204":
			if headCount.Add(1)%2 == 0 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/down":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	opts := qualityOptions{
		samples:         5,
		delayURL:        srv.URL + "/204",
		sampleTimeout:   2 * time.Second,
		downloadURL:     srv.URL + "/down",
		maxBytes:        64 * 1024,
		downloadTimeout: time.Second,
	}
	res := measureQuality(context.Background(), dial, opts)
	if res.Attempts != 5 || res.Succeeded != 3 {
		t.Fatalf("samples = %d/%d, want 3/5", res.Succeeded, res.Attempts)
	}
	if res.MedianDelay <= 0 || res.Jitter == nil {
		t.Fatalf("latency stats missing: %+v", res)
	}
	if res.DownloadBytes != 0 || res.DownloadBps != 0 {
		t.Fatalf("failed download must leave download fields zero: %+v", res)
	}
}

func TestMeasureQualityAllSamplesFailedSkipsDownload(t *testing.T) {
	var dlHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			dlHits.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	opts := qualityOptions{
		samples:         3,
		delayURL:        srv.URL + "/204",
		sampleTimeout:   time.Second,
		downloadURL:     srv.URL + "/down",
		maxBytes:        64 * 1024,
		downloadTimeout: time.Second,
	}
	res := measureQuality(context.Background(), dial, opts)
	if res.Attempts != 3 || res.Succeeded != 0 || res.MedianDelay != 0 || res.Jitter != nil {
		t.Fatalf("unexpected result on total failure: %+v", res)
	}
	if dlHits.Load() != 0 {
		t.Fatalf("download hit %d times, want 0 when all probes failed", dlHits.Load())
	}
}

func TestQualityEndpointValidationAndProxyDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("z"), 32*1024))
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().String()
	fakeOB := &fakeQualityOutbound{
		dial: func(ctx context.Context, host string, port uint16) (net.Conn, error) {
			target := net.JoinHostPort(host, strconv.Itoa(int(port)))
			if target != srvAddr {
				return nil, errors.New("unexpected external dial")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		},
	}
	oldOpen := nativeOpen
	nativeOpen = func(d V2N.Def, dial V2O.Dialer) (V2O.Outbound, error) {
		return fakeOB, nil
	}
	t.Cleanup(func() { nativeOpen = oldOpen })

	port, secret := startCore(t, "MATCH,DIRECT")

	// Groups, DIRECT, REJECT -> 400; unknown -> 404; invalid query -> 400.
	for _, name := range []string{SelectGroup, "DIRECT", "REJECT"} {
		code, _ := controllerDo(t, port, secret, http.MethodGet, "/proxies/"+name+"/quality", "")
		if code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, code)
		}
	}
	if code, _ := controllerDo(t, port, secret, http.MethodGet, "/proxies/no-such-node/quality", ""); code != http.StatusNotFound {
		t.Errorf("unknown node: got %d, want 404", code)
	}
	if code, _ := controllerDo(t, port, secret, http.MethodGet, "/proxies/HK-Reality/quality?delayUrl=ftp://bad", ""); code != http.StatusBadRequest {
		t.Errorf("bad url: got %d, want 400", code)
	}

	// Valid proxy node dials strictly through the node's outbound.
	q := url.Values{}
	q.Set("samples", "3")
	q.Set("delayUrl", srv.URL+"/204")
	q.Set("downloadUrl", srv.URL+"/down")
	q.Set("maxBytes", "16384")
	q.Set("downloadTimeout", "2000")
	code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies/HK-Reality/quality?"+q.Encode(), "")
	if code != http.StatusOK {
		t.Fatalf("quality endpoint: %d %s", code, body)
	}
	var res qualityResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if res.Attempts != 3 || res.Succeeded != 3 || res.DownloadBytes != 16384 || res.DownloadBps <= 0 {
		t.Fatalf("unexpected quality reply: %+v", res)
	}
	if fakeOB.dials.Load() < 4 {
		t.Fatalf("expected outbound DialTCP to be called at least 4 times, got %d", fakeOB.dials.Load())
	}
	// Never leak credentials.
	for _, secretText := range []string{"11111111-1111", "secretpw", "ABCDEFGHIJ"} {
		if strings.Contains(string(body), secretText) {
			t.Fatalf("answer leaked %q: %s", secretText, body)
		}
	}

	// Unauthorized request gets 401.
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/proxies/HK-Reality/quality", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth: got %d, want 401", resp.StatusCode)
	}
}
