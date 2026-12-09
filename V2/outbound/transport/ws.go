// Package transport holds the two stream transports V2's Xray-family outbounds ride on besides plain TCP (V2-R8b): a
// WebSocket client and an XHTTP client. Both turn a connection the caller already secured (TLS, Reality or nothing)
// into the stream the protocol speaks over, so they take no part in dialing: the caller's dialer, chain entry and
// interface binding stay what open the socket.
//
// The WebSocket client is written here (RFC 6455, client side only) because Xray's depends on its global dialers and a
// gorilla connection cannot keep a read after a deadline; the XHTTP client reuses Xray's request builder
// (transport/internet/splithttp, MPL-2.0) and drives net/http with the caller's connections.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// WebSocket is the WebSocket transport of a node.
type WebSocket struct {
	// Path is the request path, with its query. A "?ed=N" in it (the way Xray and V2Ray clients write early data) is
	// taken as MaxEarlyData N carried in Sec-WebSocket-Protocol and is not sent.
	Path string
	// Host is the Host header; "" uses the server's name, a "Host" in Headers wins.
	Host    string
	Headers map[string]string
	// MaxEarlyData is how many bytes of the first payload travel in the upgrade request, in the header named
	// EarlyDataHeader (base64url, no padding). 0: none. The dial is then made at the first write, which names the size.
	MaxEarlyData    int
	EarlyDataHeader string
}

// WSClient is a checked WebSocket transport.
type WSClient struct {
	uri    string // path and query
	host   string
	header http.Header
	ed     int
	edName string
}

// defaultUserAgent is what a browser says; Go's own would name the client in every upgrade.
const defaultUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"

// Check validates the transport; defaultHost is the name used in the Host header when neither Host nor Headers give one.
func (w WebSocket) Check(defaultHost string) (*WSClient, error) {
	u, err := url.Parse(w.Path)
	if err != nil {
		return nil, errors.New("invalid path")
	}
	c := &WSClient{ed: w.MaxEarlyData, edName: w.EarlyDataHeader, header: http.Header{}}
	if q := u.Query(); q.Get("ed") != "" {
		n, err := strconv.Atoi(q.Get("ed"))
		if err == nil {
			c.ed, c.edName = n, "Sec-WebSocket-Protocol"
			q.Del("ed")
			u.RawQuery = q.Encode()
		}
	}
	if c.ed < 0 {
		return nil, errors.New("invalid max-early-data")
	}
	if c.ed > 0 && c.edName == "" {
		return nil, errors.New("early data needs a header name")
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	c.uri = p
	if u.RawQuery != "" {
		c.uri += "?" + u.RawQuery
	}
	for k, v := range w.Headers {
		if strings.EqualFold(k, "host") {
			c.host = v
			continue
		}
		c.header.Add(k, v)
	}
	if c.host == "" {
		c.host = w.Host
	}
	if c.host == "" {
		c.host = defaultHost
	}
	if strings.ContainsAny(c.host, "\r\n") || strings.ContainsAny(c.uri, "\r\n") {
		return nil, errors.New("invalid header")
	}
	for k, vs := range c.header {
		if strings.ContainsAny(k, "\r\n:") {
			return nil, errors.New("invalid header")
		}
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n") {
				return nil, errors.New("invalid header")
			}
		}
	}
	return c, nil
}

// MaxEarlyData is how many bytes of the first write Upgrade can carry; 0 when none.
func (c *WSClient) MaxEarlyData() int { return c.ed }

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Upgrade runs the WebSocket handshake on conn (already TLS-wrapped when the node is) and returns the stream. early,
// at most MaxEarlyData bytes, is sent in the upgrade request and is not written again. ctx ends the handshake: a
// cancelled one closes conn. On error conn is closed.
func (c *WSClient) Upgrade(ctx context.Context, conn net.Conn, early []byte) (net.Conn, error) {
	if len(early) > c.ed {
		_ = conn.Close()
		return nil, errors.New("early data too large")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	fail := func(err error) (net.Conn, error) {
		stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			if cause := context.Cause(ctx); cause != nil {
				return nil, cause
			}
			return nil, ctx.Err()
		}
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}

	var key [16]byte
	_, _ = rand.Read(key[:])
	secKey := base64.StdEncoding.EncodeToString(key[:])
	var req bytes.Buffer
	req.Grow(512)
	req.WriteString("GET " + c.uri + " HTTP/1.1\r\nHost: " + c.host + "\r\n")
	if c.header.Get("User-Agent") == "" {
		req.WriteString("User-Agent: " + defaultUserAgent + "\r\n")
	}
	req.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + secKey + "\r\n")
	if len(early) > 0 {
		req.WriteString(c.edName + ": " + base64.RawURLEncoding.EncodeToString(early) + "\r\n")
	}
	for k, vs := range c.header {
		for _, v := range vs {
			req.WriteString(k + ": " + v + "\r\n")
		}
	}
	req.WriteString("\r\n")
	if _, err := conn.Write(req.Bytes()); err != nil {
		return fail(err)
	}
	br := bufio.NewReaderSize(conn, wsReadBuffer)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return fail(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fail(fmt.Errorf("unexpected status: %s", resp.Status))
	}
	if !headerHasToken(resp.Header, "Connection", "upgrade") || !headerHasToken(resp.Header, "Upgrade", "websocket") {
		return fail(errors.New("not a WebSocket upgrade"))
	}
	sum := sha1.Sum([]byte(secKey + wsGUID))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return fail(errors.New("unexpected Sec-WebSocket-Accept"))
	}
	if !stop() {
		// The context ended between the response and now; stop() found the callback already running.
		_ = conn.Close()
		return fail(ctx.Err())
	}
	_ = conn.SetDeadline(zeroTime)
	return newWSConn(conn, br), nil
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}
