package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2G "github.com/fly-go-run/AppRoute/V2/group"
)

// LR2 (docs/specs/LR2-node-quality.md): on-demand quality check through a proxy node itself — multiple HTTP HEAD
// probes for median latency, jitter and loss, followed by a byte- and time-bounded download speed test. Everything dials
// strictly through the node's own DialTCP, never direct.

const (
	qualityDefaultSamples         = 5
	qualityMinSamples             = 1
	qualityMaxSamples             = 10
	qualityDefaultSampleTimeout   = 3000 * time.Millisecond
	qualityMinSampleTimeout       = 100 * time.Millisecond
	qualityMaxSampleTimeout       = 10000 * time.Millisecond
	qualityDefaultDownloadURL     = "https://speed.cloudflare.com/__down?bytes=10485760"
	qualityDefaultMaxBytes        = 10 * 1024 * 1024
	qualityMinMaxBytes            = 1024
	qualityMaxMaxBytes            = 25 * 1024 * 1024
	qualityDefaultDownloadTimeout = 5000 * time.Millisecond
	qualityMinDownloadTimeout     = 100 * time.Millisecond
	qualityMaxDownloadTimeout     = 15000 * time.Millisecond
	qualityHeaderTimeout          = 4000 * time.Millisecond
	qualityMaxRedirects           = 3
)

type qualityOptions struct {
	samples         int
	delayURL        string
	sampleTimeout   time.Duration
	downloadURL     string
	maxBytes        int64
	downloadTimeout time.Duration
}

type qualityResult struct {
	Attempts           int   `json:"attempts"`
	Succeeded          int   `json:"succeeded"`
	MedianDelay        int   `json:"medianDelay,omitempty"`
	MinDelay           int   `json:"minDelay,omitempty"`
	MaxDelay           int   `json:"maxDelay,omitempty"`
	Jitter             *int  `json:"jitter,omitempty"`
	DownloadBytes      int64 `json:"downloadBytes,omitempty"`
	DownloadDurationMs int   `json:"downloadDurationMs,omitempty"`
	DownloadBps        int64 `json:"downloadBps,omitempty"`
	MeasuredAt         int64 `json:"measuredAt"`
}

func validHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

func parseQualityOptions(q url.Values) (qualityOptions, error) {
	opts := qualityOptions{
		samples:         qualityDefaultSamples,
		delayURL:        probeURL,
		sampleTimeout:   qualityDefaultSampleTimeout,
		downloadURL:     qualityDefaultDownloadURL,
		maxBytes:        qualityDefaultMaxBytes,
		downloadTimeout: qualityDefaultDownloadTimeout,
	}
	if v := q.Get("samples"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return opts, errors.New("invalid samples")
		}
		opts.samples = min(max(n, qualityMinSamples), qualityMaxSamples)
	}
	if v := q.Get("sampleTimeout"); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil || ms <= 0 {
			return opts, errors.New("invalid sampleTimeout")
		}
		opts.sampleTimeout = min(max(time.Duration(ms)*time.Millisecond, qualityMinSampleTimeout), qualityMaxSampleTimeout)
	}
	if v := q.Get("delayUrl"); v != "" {
		if !validHTTPURL(v) {
			return opts, errors.New("invalid delayUrl")
		}
		opts.delayURL = v
	}
	if v := q.Get("downloadUrl"); v != "" {
		if !validHTTPURL(v) {
			return opts, errors.New("invalid downloadUrl")
		}
		opts.downloadURL = v
	}
	if v := q.Get("maxBytes"); v != "" {
		b, err := strconv.ParseInt(v, 10, 64)
		if err != nil || b <= 0 {
			return opts, errors.New("invalid maxBytes")
		}
		opts.maxBytes = min(max(b, qualityMinMaxBytes), qualityMaxMaxBytes)
	}
	if v := q.Get("downloadTimeout"); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil || ms <= 0 {
			return opts, errors.New("invalid downloadTimeout")
		}
		opts.downloadTimeout = min(max(time.Duration(ms)*time.Millisecond, qualityMinDownloadTimeout), qualityMaxDownloadTimeout)
	}
	return opts, nil
}

// measureQuality runs sequential HEAD probes and then a bounded download through dial.
func measureQuality(ctx context.Context, dial V2G.DialFunc, opts qualityOptions) qualityResult {
	var delays []time.Duration
	attempts := 0
	okStatus := probeStatus("200-399")
	for i := 0; i < opts.samples; i++ {
		if ctx.Err() != nil {
			break
		}
		attempts++
		sctx, cancel := context.WithTimeout(ctx, opts.sampleTimeout)
		d, pass, err := V2G.Probe(sctx, opts.delayURL, dial, okStatus)
		cancel()
		if err == nil && pass && d > 0 {
			delays = append(delays, d)
		}
	}
	res := qualityResult{
		Attempts:   attempts,
		Succeeded:  len(delays),
		MeasuredAt: time.Now().UnixMilli(),
	}
	if len(delays) == 0 {
		return res
	}
	if len(delays) >= 2 {
		var diffSum time.Duration
		for i := 1; i < len(delays); i++ {
			diff := delays[i] - delays[i-1]
			if diff < 0 {
				diff = -diff
			}
			diffSum += diff
		}
		j := int((diffSum / time.Duration(len(delays)-1)).Round(time.Millisecond) / time.Millisecond)
		res.Jitter = &j
	}
	sorted := append([]time.Duration(nil), delays...)
	slices.Sort(sorted)
	res.MinDelay = lineMillis(sorted[0])
	res.MaxDelay = lineMillis(sorted[len(sorted)-1])
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		res.MedianDelay = lineMillis(sorted[mid])
	} else {
		res.MedianDelay = lineMillis((sorted[mid-1] + sorted[mid]) / 2)
	}
	if ctx.Err() == nil {
		res.DownloadBytes, res.DownloadDurationMs, res.DownloadBps = measureDownload(ctx, dial, opts)
	}
	res.MeasuredAt = time.Now().UnixMilli()
	return res
}

// cancelConn closes the underlying net.Conn when ctx is canceled, stopping a blocked body read cleanly and without
// racing with http.Response.Body.Read.
type cancelConn struct {
	net.Conn
	stop func() bool
	once sync.Once
}

func wrapCancelConn(ctx context.Context, c net.Conn) net.Conn {
	cc := &cancelConn{Conn: c}
	cc.stop = context.AfterFunc(ctx, func() { _ = cc.Close() })
	return cc
}

func (c *cancelConn) Close() error {
	var err error
	c.once.Do(func() {
		if c.stop != nil {
			c.stop()
		}
		err = c.Conn.Close()
	})
	return err
}

func measureDownload(ctx context.Context, dial V2G.DialFunc, opts qualityOptions) (bytes int64, durationMs int, bps int64) {
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, opts.downloadURL, nil)
	if err != nil {
		return 0, 0, 0
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			c, err := dial(dctx, addr)
			if err != nil {
				return nil, err
			}
			return wrapCancelConn(reqCtx, c), nil
		},
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: max(opts.downloadTimeout, qualityHeaderTimeout),
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= qualityMaxRedirects || !validHTTPURL(r.URL.String()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, 0, 0
	}

	start := time.Now()
	timer := time.AfterFunc(opts.downloadTimeout, cancel)
	defer timer.Stop()

	buf := make([]byte, 32*1024)
	limited := io.LimitReader(resp.Body, opts.maxBytes)
	var total int64
	for {
		n, rerr := limited.Read(buf)
		total += int64(n)
		if rerr != nil {
			break
		}
	}
	if total <= 0 {
		return 0, 0, 0
	}
	elapsed := time.Since(start)
	ms := lineMillis(elapsed)
	seconds := elapsed.Seconds()
	if seconds < 0.001 {
		seconds = 0.001
	}
	return total, ms, int64(float64(total) / seconds)
}

// restQuality answers GET /proxies/{node}/quality. Only single proxy nodes (not groups, DIRECT, REJECT, Tailscale, or
// unsupported nodes) can be tested. Never logs credentials or URLs.
func restQuality(w http.ResponseWriter, r *http.Request) {
	_, x, ok := restExitNamed(w, r)
	if !ok {
		return
	}
	n, ok := x.(*nodeExit)
	if !ok || n.ob == nil || n.tailscale != nil {
		restError(w, http.StatusBadRequest, "Cannot be tested")
		return
	}
	opts, err := parseQualityOptions(r.URL.Query())
	if err != nil {
		restError(w, http.StatusBadRequest, "Body invalid")
		return
	}
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		d, derr := nodeDest(addr)
		if derr != nil {
			return nil, derr
		}
		res, derr := n.DialTCP(ctx, &V2X.Dial{Dest: d})
		return res.Conn, derr
	}
	res := measureQuality(r.Context(), dial, opts)
	if r.Context().Err() != nil {
		restError(w, http.StatusGatewayTimeout, "Timeout")
		return
	}
	restJSON(w, http.StatusOK, res)
}
