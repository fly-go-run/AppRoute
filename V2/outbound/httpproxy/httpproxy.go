// Package httpproxy is AppRoute's HTTP proxy client outbound: CONNECT tunnels (RFC 9110 §9.3.6) with Basic
// authentication and extra headers, optionally inside TLS. HTTP proxies carry no UDP. It is standard-library code.
package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// Config is one HTTP proxy node.
type Config struct {
	Server   string // host name or IP literal
	Port     uint16
	Username string
	Password string
	// Headers are sent with every CONNECT, after the defaults (so they replace a default of the same name).
	Headers map[string]string

	// TLS wraps the connection to the proxy in TLS (an HTTPS proxy).
	TLS        bool
	ServerName string // default Server
	SkipVerify bool
	// PinSHA256 is the hex SHA-256 of a certificate in the proxy's chain; it replaces the system trust check.
	PinSHA256 string

	Dialer outbound.Dialer
}

type node struct {
	cfg    Config
	tls    *tls.Config
	host   string   // the Host header when configured, otherwise the CONNECT target
	header []string // the other header lines, ready to send
	closed atomic.Bool
}

// maxResponseHeader bounds the proxy's answer: a server that never ends its headers cannot grow our memory.
const maxResponseHeader = 16 << 10

// New checks the configuration; it opens nothing.
func New(cfg Config) (outbound.Outbound, error) {
	if cfg.Server == "" {
		return nil, errors.New("missing server")
	}
	if cfg.Port == 0 {
		return nil, errors.New("invalid port")
	}
	n := &node{cfg: cfg}
	if cfg.TLS {
		name := cfg.ServerName
		if name == "" {
			name = cfg.Server
		}
		t := &tls.Config{ServerName: name, InsecureSkipVerify: cfg.SkipVerify, MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(32)}
		if cfg.PinSHA256 != "" {
			pin, err := outbound.ParsePin(cfg.PinSHA256)
			if err != nil {
				return nil, err
			}
			t.InsecureSkipVerify = true
			t.VerifyPeerCertificate = outbound.PinVerifier(pin, name)
		}
		n.tls = t
	}
	h := map[string]string{"User-Agent": "Go-http-client/1.1", "Proxy-Connection": "Keep-Alive"}
	for k, v := range cfg.Headers {
		if !validHeader(k, v) {
			return nil, errors.New("invalid header")
		}
		h[canonical(k)] = v
	}
	if cfg.Username != "" {
		h["Proxy-Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Username+":"+cfg.Password))
	}
	n.host = h["Host"] // a configured Host replaces the target's
	delete(h, "Host")
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n.header = append(n.header, k+": "+h[k]+"\r\n")
	}
	return n, nil
}

// canonical gives header names one spelling so that "host" and "Host" are one entry.
func canonical(k string) string {
	parts := strings.Split(strings.ToLower(k), "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

func validHeader(k, v string) bool {
	if k == "" || strings.ContainsAny(k, " \t\r\n:") || strings.ContainsAny(v, "\r\n") {
		return false
	}
	return true
}

func (n *node) SupportsUDP() bool { return false }

func (n *node) ListenUDP(context.Context) (net.PacketConn, error) {
	return nil, outbound.ErrUDPUnsupported
}

// ResetSession has nothing to drop: every dial is its own connection to the proxy.
func (n *node) ResetSession() {}

// Close stops new dials. Tunnels already made are the flows' own and end with them, as the node this replaces left
// them.
func (n *node) Close() error {
	n.closed.Store(true)
	return nil
}

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if n.closed.Load() {
		return nil, outbound.ErrClosed
	}
	address := net.JoinHostPort(n.cfg.Server, strconv.Itoa(int(n.cfg.Port)))
	c, err := n.cfg.Dialer.DialServer(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", address, err)
	}
	if n.tls != nil {
		tc := tls.Client(c, n.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("%s connect error: %w", address, err)
		}
		c = tc
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	out, err := n.connect(c, net.JoinHostPort(host, strconv.Itoa(int(port))))
	if !stop() {
		_ = c.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return out, nil
}

// connect sends CONNECT and reads the answer. Whatever the far end sent right behind the answer (a server that speaks
// first) is kept: the returned connection reads it before anything else.
func (n *node) connect(c net.Conn, target string) (net.Conn, error) {
	var sb strings.Builder
	host := n.host
	if host == "" {
		host = target
	}
	sb.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + host + "\r\n")
	for _, l := range n.header {
		sb.WriteString(l)
	}
	sb.WriteString("\r\n")
	if _, err := c.Write([]byte(sb.String())); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(c, 4096)
	line, err := readLine(br)
	if err != nil {
		return nil, err
	}
	// "HTTP/1.1 200 Connection established"
	proto, rest, ok := strings.Cut(line, " ")
	if !ok || !strings.HasPrefix(proto, "HTTP/") {
		return nil, errors.New("http proxy: not an HTTP answer")
	}
	codeText, _, _ := strings.Cut(rest, " ")
	code, err := strconv.Atoi(codeText)
	if err != nil {
		return nil, errors.New("http proxy: not an HTTP answer")
	}
	// Headers, up to the empty line; a 200 to CONNECT has no body.
	total := len(line)
	for {
		l, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if l == "" {
			break
		}
		if total += len(l); total > maxResponseHeader {
			return nil, errors.New("http proxy: answer too long")
		}
	}
	switch {
	case code == 200:
	case code == 407:
		return nil, errors.New("HTTP need auth")
	case code == 405:
		return nil, errors.New("CONNECT method not allowed by proxy")
	case code >= 500:
		return nil, fmt.Errorf("http proxy: %s", strings.TrimSpace(rest))
	default:
		return nil, fmt.Errorf("can not connect remote err code: %d", code)
	}
	if br.Buffered() == 0 {
		return c, nil
	}
	return &buffered{Conn: c, r: br}, nil
}

func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New("http proxy: answer too long")
		}
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// buffered reads what the answer's reader already holds, then the connection itself.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) {
	if b.r != nil && b.r.Buffered() > 0 {
		return b.r.Read(p)
	}
	b.r = nil
	return b.Conn.Read(p)
}
