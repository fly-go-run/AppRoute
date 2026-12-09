// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"golang.org/x/net/http2"
)

// XHTTP is the XHTTP (SplitHTTP) transport of a node. The names and the semantics are Xray's client; the requests are
// built by Xray's own code (splithttp.Config), so every placement option works as there. Not offered: the connection
// reuse settings (XMUX), download-settings (a separate download server) and HTTP/3.
type XHTTP struct {
	Host         string
	Path         string
	Mode         string // "", auto, packet-up, stream-up, stream-one
	Headers      map[string]string
	NoGRPCHeader bool

	XPaddingBytes     string // "n" or "from-to"
	XPaddingObfsMode  bool
	XPaddingKey       string
	XPaddingHeader    string
	XPaddingPlacement string
	XPaddingMethod    string

	UplinkHTTPMethod     string
	SessionPlacement     string
	SessionKey           string
	SessionTable         string
	SessionLength        string
	SeqPlacement         string
	SeqKey               string
	UplinkDataPlacement  string
	UplinkDataKey        string
	UplinkChunkSize      string
	ScMaxEachPostBytes   string
	ScMinPostsIntervalMs string
}

// XHTTPLink is how the transport reaches its server; the caller fills it from the node.
type XHTTPLink struct {
	// Dial opens a connection to the server with TLS or Reality already done. The transport calls it with a context
	// that does not end with the request that needs the connection; the caller bounds it (handshake time, reset, close).
	Dial func(ctx context.Context) (net.Conn, error)
	// Secure says the connection is TLS or Reality: the requests are https.
	Secure bool
	// H2 says HTTP/2 runs over the connection (Reality, and TLS unless its ALPN is http/1.1 only); otherwise HTTP/1.1.
	H2 bool
	// Reality is what auto mode looks at: Reality picks stream-one.
	Reality bool
	// DefaultHost is the host of the request when Host is empty: the TLS server name, else the server's address.
	DefaultHost string
}

// XHTTPClient is a checked XHTTP transport; it keeps the HTTP client (and so the server connection) that streams share.
type XHTTPClient struct {
	cfg  *splithttp.Config
	link XHTTPLink
	url  string // the request URL without session and sequence
	mode string

	maxPost  int
	minDelay time.Duration

	mu     sync.Mutex
	closed bool
	hc     *httpPair
	live   map[*xhttpConn]struct{}
	conns  map[net.Conn]struct{} // server connections of every generation, closed with the client
}

// httpPair is one generation of HTTP clients: streams use stream, uploads of packet-up use upload (the same client with
// HTTP/2; with HTTP/1.1 a pool of keep-alive connections, because a stream's response must not hold a connection the
// uploads need).
type httpPair struct {
	stream, upload *http.Client
	transports     []interface{ CloseIdleConnections() }
}

// connIdleTimeout and h2KeepAlive are Xray's (common/net): an idle connection ends after five minutes, and HTTP/2
// pings every 45 s when quiet, as Chrome does.
const (
	connIdleTimeout = 300 * time.Second
	h2KeepAlive     = 45 * time.Second
)

func parseRange(s string, def [2]int32) (*splithttp.RangeConfig, error) {
	if s == "" {
		return &splithttp.RangeConfig{From: def[0], To: def[1]}, nil
	}
	a, b, found := strings.Cut(s, "-")
	from, err := strconv.ParseInt(strings.TrimSpace(a), 10, 32)
	if err != nil {
		return nil, errors.New("invalid range")
	}
	to := from
	if found {
		if to, err = strconv.ParseInt(strings.TrimSpace(b), 10, 32); err != nil {
			return nil, errors.New("invalid range")
		}
	}
	if from < 0 || to < from {
		return nil, errors.New("invalid range")
	}
	return &splithttp.RangeConfig{From: int32(from), To: int32(to)}, nil
}

// Client checks the options (the validation and the defaults are those of Xray's configuration loader) and makes the
// client. It opens nothing.
func (x XHTTP) Client(link XHTTPLink) (*XHTTPClient, error) {
	if link.Dial == nil {
		return nil, errors.New("xhttp: no dialer")
	}
	cfg := &splithttp.Config{
		Host: x.Host, Path: x.Path, Mode: x.Mode, Headers: x.Headers, NoGRPCHeader: x.NoGRPCHeader,
		XPaddingObfsMode: x.XPaddingObfsMode, XPaddingKey: x.XPaddingKey, XPaddingHeader: x.XPaddingHeader,
		XPaddingPlacement: x.XPaddingPlacement, XPaddingMethod: x.XPaddingMethod,
		UplinkHTTPMethod: x.UplinkHTTPMethod, SessionIDPlacement: x.SessionPlacement, SessionIDKey: x.SessionKey,
		SessionIDTable: x.SessionTable, SeqPlacement: x.SeqPlacement, SeqKey: x.SeqKey,
		UplinkDataPlacement: x.UplinkDataPlacement, UplinkDataKey: x.UplinkDataKey,
	}
	var err error
	zero := [2]int32{}
	if cfg.XPaddingBytes, err = parseRange(x.XPaddingBytes, zero); err != nil {
		return nil, fmt.Errorf("x-padding-bytes: %w", err)
	}
	if x.XPaddingBytes != "" && (cfg.XPaddingBytes.From <= 0 || cfg.XPaddingBytes.To <= 0) {
		return nil, errors.New("x-padding-bytes cannot be disabled")
	}
	if cfg.UplinkChunkSize, err = parseRange(x.UplinkChunkSize, zero); err != nil {
		return nil, fmt.Errorf("uplink-chunk-size: %w", err)
	}
	if cfg.ScMaxEachPostBytes, err = parseRange(x.ScMaxEachPostBytes, zero); err != nil {
		return nil, fmt.Errorf("sc-max-each-post-bytes: %w", err)
	}
	if cfg.ScMinPostsIntervalMs, err = parseRange(x.ScMinPostsIntervalMs, zero); err != nil {
		return nil, fmt.Errorf("sc-min-posts-interval-ms: %w", err)
	}
	if cfg.SessionIDLength, err = parseRange(x.SessionLength, zero); err != nil {
		return nil, fmt.Errorf("session-length: %w", err)
	}
	if err := normalize(cfg); err != nil {
		return nil, err
	}
	c := &XHTTPClient{cfg: cfg, link: link, live: map[*xhttpConn]struct{}{}, conns: map[net.Conn]struct{}{}}
	c.mode = cfg.Mode
	if c.mode == "auto" {
		c.mode = "packet-up"
		if link.Reality {
			c.mode = "stream-one"
		}
	}
	host := cfg.Host
	if host == "" {
		host = link.DefaultHost
	}
	if host == "" {
		return nil, errors.New("xhttp: no host")
	}
	scheme := "http"
	if link.Secure {
		scheme = "https"
	}
	u := scheme + "://" + host + cfg.GetNormalizedPath()
	if q := cfg.GetNormalizedQuery(); q != "" {
		u += "?" + q
	}
	// A path the HTTP client cannot take is the node's mistake, found here: what net/http would say about it holds the
	// path, which can hold a secret, and ends in the connection list.
	if _, err := url.Parse(u); err != nil {
		return nil, errors.New("xhttp: invalid path or host")
	}
	if _, err := http.NewRequest(cfg.GetNormalizedUplinkHTTPMethod(), u, nil); err != nil {
		return nil, errors.New("xhttp: invalid path, host or uplink-http-method")
	}
	c.url = u
	c.maxPost = int(cfg.GetNormalizedScMaxEachPostBytes().From) // Xray draws one size per stream from the range; the lower bound is within it
	if c.maxPost <= 0 {
		return nil, errors.New("sc-max-each-post-bytes must be bigger than 0")
	}
	c.minDelay = time.Duration(cfg.GetNormalizedScMinPostsIntervalMs().From) * time.Millisecond
	return c, nil
}

// normalize applies the defaults and the checks of Xray's configuration loader (infra/conf SplitHTTPConfig.Build).
//
// Adapted from Xray-core infra/conf/transport_method.go SplitHTTPConfig.Build (MPL-2.0).
func normalize(c *splithttp.Config) error {
	switch c.Mode {
	case "":
		c.Mode = "auto"
	case "auto", "packet-up", "stream-up", "stream-one":
	default:
		return errors.New("unsupported mode")
	}
	for k := range c.Headers {
		if strings.EqualFold(k, "host") {
			return errors.New(`headers cannot contain "host"`)
		}
	}
	if c.XPaddingKey == "" {
		c.XPaddingKey = "x_padding"
	}
	if c.XPaddingHeader == "" {
		c.XPaddingHeader = "X-Padding"
	}
	switch c.XPaddingPlacement {
	case "":
		c.XPaddingPlacement = "queryInHeader"
	case "cookie", "header", "query", "queryInHeader":
	default:
		return errors.New("unsupported padding placement")
	}
	switch c.XPaddingMethod {
	case "":
		c.XPaddingMethod = "repeat-x"
	case "repeat-x", "tokenish":
	default:
		return errors.New("unsupported padding method")
	}
	switch c.UplinkDataPlacement {
	case "":
		c.UplinkDataPlacement = splithttp.PlacementAuto
	case splithttp.PlacementAuto, splithttp.PlacementBody:
	case splithttp.PlacementCookie, splithttp.PlacementHeader:
		if c.Mode != "packet-up" {
			return errors.New("uplink-data-placement is for packet-up only")
		}
	default:
		return errors.New("unsupported uplink data placement")
	}
	if c.UplinkHTTPMethod == "" {
		c.UplinkHTTPMethod = "POST"
	}
	c.UplinkHTTPMethod = strings.ToUpper(c.UplinkHTTPMethod)
	if c.UplinkHTTPMethod == "GET" && c.Mode != "packet-up" {
		return errors.New("uplink-http-method GET is for packet-up only")
	}
	switch c.SessionIDPlacement {
	case "":
		c.SessionIDPlacement = "path"
	case "path", "cookie", "header", "query":
	default:
		return errors.New("unsupported session placement")
	}
	switch c.SeqPlacement {
	case "":
		c.SeqPlacement = "path"
	case "path", "cookie", "header", "query":
	default:
		return errors.New("unsupported seq placement")
	}
	if c.SessionIDPlacement != "path" && c.SessionIDKey == "" {
		switch c.SessionIDPlacement {
		case "cookie", "query":
			c.SessionIDKey = "x_session"
		case "header":
			c.SessionIDKey = "X-Session"
		}
	}
	if c.SessionIDTable != "" {
		if predefined, ok := splithttp.PredefinedTable[c.SessionIDTable]; ok {
			c.SessionIDTable = predefined
		}
		if c.SessionIDLength.From <= 0 {
			return errors.New("session-length must be greater than 0")
		}
		for i := 0; i < len(c.SessionIDTable); i++ {
			if c.SessionIDTable[i] >= 0x80 {
				return errors.New("session-table must be ASCII")
			}
		}
	}
	if c.SeqPlacement != "path" && c.SeqKey == "" {
		switch c.SeqPlacement {
		case "cookie", "query":
			c.SeqKey = "x_seq"
		case "header":
			c.SeqKey = "X-Seq"
		}
	}
	if c.UplinkDataPlacement != splithttp.PlacementBody && c.UplinkDataKey == "" {
		switch c.UplinkDataPlacement {
		case splithttp.PlacementCookie:
			c.UplinkDataKey = "x_data"
		case splithttp.PlacementAuto, splithttp.PlacementHeader:
			c.UplinkDataKey = "X-Data"
		}
	}
	return nil
}

// Mode is the mode the client works in (auto resolved).
func (c *XHTTPClient) Mode() string { return c.mode }

// tracked is a server connection the client closes with itself; Close takes it off the set.
type tracked struct {
	net.Conn
	c *XHTTPClient
}

func (t *tracked) Close() error {
	t.c.mu.Lock()
	delete(t.c.conns, t)
	t.c.mu.Unlock()
	return t.Conn.Close()
}

func (c *XHTTPClient) dial(ctx context.Context) (net.Conn, error) {
	conn, err := c.link.Dial(ctx)
	if err != nil {
		return nil, err
	}
	t := &tracked{Conn: conn, c: c}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	c.conns[t] = struct{}{}
	c.mu.Unlock()
	return t, nil
}

func (c *XHTTPClient) newPair() *httpPair {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) }
	if c.link.H2 {
		t := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &settingsClamp{Conn: conn}, nil // see settingsClamp
			},
			IdleConnTimeout: connIdleTimeout,
			ReadIdleTimeout: h2KeepAlive,
		}
		hc := &http.Client{Transport: t}
		return &httpPair{stream: hc, upload: hc, transports: []interface{ CloseIdleConnections() }{t}}
	}
	// A response that streams while the connection is shared by later requests is where net/http's keep-alive and a
	// custom dialer disagree (Xray found the same): streams get a connection each, uploads a small pool.
	streamT := &http.Transport{DialContext: dial, DialTLSContext: dial, DisableKeepAlives: true}
	uploadT := &http.Transport{DialContext: dial, DialTLSContext: dial, MaxIdleConnsPerHost: 4, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	return &httpPair{
		stream: &http.Client{Transport: streamT}, upload: &http.Client{Transport: uploadT},
		transports: []interface{ CloseIdleConnections() }{streamT, uploadT},
	}
}

func (c *XHTTPClient) pair() (*httpPair, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.hc == nil {
		c.hc = c.newPair()
	}
	return c.hc, nil
}

// Reset drops the HTTP client the streams share, so the next stream connects to the server again; the streams that
// run keep their connections (the node's owner closes those whose network is gone). The idle connections end now.
func (c *XHTTPClient) Reset() {
	c.mu.Lock()
	old := c.hc
	c.hc = nil
	c.mu.Unlock()
	if old != nil {
		for _, t := range old.transports {
			t.CloseIdleConnections()
		}
	}
}

// Close ends the client: its streams and every server connection.
func (c *XHTTPClient) Close() error {
	c.mu.Lock()
	c.closed = true
	live := make([]*xhttpConn, 0, len(c.live))
	for s := range c.live {
		live = append(live, s)
	}
	conns := make([]net.Conn, 0, len(c.conns))
	for k := range c.conns {
		conns = append(conns, k)
	}
	old := c.hc
	c.hc = nil
	c.mu.Unlock()
	for _, s := range live {
		_ = s.Close()
	}
	if old != nil {
		for _, t := range old.transports {
			t.CloseIdleConnections()
		}
	}
	for _, k := range conns {
		_ = k.Close()
	}
	return nil
}

// respHandle is the response of a request that runs in the background.
type respHandle struct {
	got   chan struct{} // closed once the server connection is there, or the request failed first
	ready chan struct{} // closed once the response (or its failure) is there
	body  io.ReadCloser
	err   error

	remote, local net.Addr
}

// bare drops the request URL that net/http puts in its errors: it holds the path and the session id, which the dial
// error (shown in the connection list and logs) has no use for.
func bare(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// start sends req on hc in the background. A response that is not 200 is an error; for upload requests the body of a
// 200 is drained and closed, and ready fires when the request is over.
func start(ctx context.Context, hc *http.Client, req *http.Request, upload bool) *respHandle {
	h := &respHandle{got: make(chan struct{}), ready: make(chan struct{})}
	var once sync.Once
	gotConn := func() { once.Do(func() { close(h.got) }) }
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		h.remote, h.local = info.Conn.RemoteAddr(), info.Conn.LocalAddr()
		gotConn()
	}}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	go func() {
		resp, err := hc.Do(req)
		gotConn()
		switch {
		case err != nil:
			h.err = bare(err)
		case resp.StatusCode != http.StatusOK:
			h.err = fmt.Errorf("xhttp: unexpected status %s", resp.Status)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		case upload:
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			h.err = io.EOF // the server is done with the upload
		default:
			h.body = resp.Body
		}
		close(h.ready)
	}()
	return h
}

// wait blocks until the server connection is there; false when ctx ended first.
func (h *respHandle) wait(ctx context.Context) error {
	select {
	case <-h.got:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Open starts a stream: the requests run, and the connection returned reads the response and writes the request body.
// ctx bounds the setup only (until the server connection is there); the stream lives until it is closed.
func (c *XHTTPClient) Open(ctx context.Context) (net.Conn, error) {
	hp, err := c.pair()
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	sessionID := ""
	if c.mode != "stream-one" {
		sessionID = c.cfg.GenerateSessionID()
	}
	conn := &xhttpConn{client: c, cancel: cancel, chunks: make(chan chunk, 2), closed: make(chan struct{}), wake: make(chan struct{}, 1)}
	fail := func(err error) (net.Conn, error) {
		cancel()
		if ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		return nil, err
	}

	switch c.mode {
	case "stream-one":
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(rctx, c.cfg.GetNormalizedUplinkHTTPMethod(), c.url, pr)
		if err != nil {
			return fail(errBadRequest)
		}
		c.cfg.FillStreamRequest(req, "", "")
		conn.down = start(rctx, hp.stream, req, false)
		conn.up = &pipeUpload{pw: pw, pr: pr}
	case "stream-up":
		down, err := http.NewRequestWithContext(rctx, http.MethodGet, c.url, nil)
		if err != nil {
			return fail(errBadRequest)
		}
		c.cfg.FillStreamRequest(down, sessionID, "")
		conn.down = start(rctx, hp.stream, down, false)
		if err := conn.down.wait(ctx); err != nil {
			return fail(err)
		}
		pr, pw := io.Pipe()
		up, err := http.NewRequestWithContext(rctx, c.cfg.GetNormalizedUplinkHTTPMethod(), c.url, pr)
		if err != nil {
			return fail(errBadRequest)
		}
		c.cfg.FillStreamRequest(up, sessionID, "")
		upHandle := start(rctx, hp.upload, up, true)
		conn.up = &pipeUpload{pw: pw, pr: pr}
		go func() {
			// The upload request is over (an error, or the server ended it): writes fail from now on.
			<-upHandle.ready
			err := upHandle.err
			if err == io.EOF {
				err = io.ErrClosedPipe
			}
			_ = pr.CloseWithError(err)
			_ = pw.CloseWithError(err)
		}()
		if err := upHandle.wait(ctx); err != nil {
			return fail(err)
		}
	default: // packet-up
		down, err := http.NewRequestWithContext(rctx, http.MethodGet, c.url, nil)
		if err != nil {
			return fail(errBadRequest)
		}
		c.cfg.FillStreamRequest(down, sessionID, "")
		conn.down = start(rctx, hp.stream, down, false)
		conn.up = newPacketUpload(c, hp.upload, rctx, sessionID, conn)
	}
	if err := conn.down.wait(ctx); err != nil {
		return fail(err)
	}
	if conn.down.remote == nil { // the request failed before it had a connection: report it on the dial
		<-conn.down.ready
		return fail(conn.down.err)
	}
	// Only the connection is waited for, not the response: for XHTTP that comes with the first data, and a dial as slow
	// as that would hold the application's first write back. A bad status shows on the first read.
	conn.remote, conn.local = conn.down.remote, conn.down.local
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return fail(net.ErrClosed)
	}
	c.live[conn] = struct{}{}
	c.mu.Unlock()
	go conn.pump()
	return conn, nil
}

// packetBufs is how the packet-up writer's pending bytes are bought.
var packetBufs = sync.Pool{New: func() any { b := make([]byte, 0, 64<<10); return &b }}

func multiBuffer(b []byte) buf.MultiBuffer { return buf.MergeBytes(nil, b) }
