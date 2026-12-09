// Package socks5 is AppRoute's SOCKS5 client outbound (RFC 1928, username/password RFC 1929): CONNECT for TCP, UDP
// ASSOCIATE for datagrams, optionally inside TLS. It is standard-library code written from the RFCs.
package socks5

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// Config is one SOCKS5 node.
type Config struct {
	Server   string // host name or IP literal
	Port     uint16
	Username string
	Password string

	// TLS wraps the connection to the server in TLS (a SOCKS5 server behind a TLS front).
	TLS        bool
	ServerName string // default Server
	SkipVerify bool
	// PinSHA256 is the hex SHA-256 of a certificate in the server's chain; it replaces the system trust check.
	PinSHA256 string

	// UDP says the node carries UDP (UDP ASSOCIATE); the server may still refuse it.
	UDP bool

	Dialer outbound.Dialer
}

const (
	ver5 = 5

	methodNone     = 0x00
	methodUserPass = 0x02
	methodRefused  = 0xff

	cmdConnect = 0x01
	cmdUDP     = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

type node struct {
	cfg    Config
	tls    *tls.Config
	closed atomic.Bool
}

// New checks the configuration; it opens nothing.
func New(cfg Config) (outbound.Outbound, error) {
	if cfg.Server == "" {
		return nil, errors.New("missing server")
	}
	if cfg.Port == 0 {
		return nil, errors.New("invalid port")
	}
	if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
		return nil, errors.New("username or password too long")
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
	return n, nil
}

func (n *node) SupportsUDP() bool { return n.cfg.UDP }

// ResetSession has nothing to drop: every dial is its own connection to the server.
func (n *node) ResetSession() {}

// Close stops new dials. Connections already made are the flows' own and end with them, as the node this replaces
// left them.
func (n *node) Close() error {
	n.closed.Store(true)
	return nil
}

// connect opens the connection to the server (TLS included) with ctx bounding the whole of it.
func (n *node) connect(ctx context.Context) (net.Conn, error) {
	if n.closed.Load() {
		return nil, outbound.ErrClosed
	}
	address := net.JoinHostPort(n.cfg.Server, strconv.Itoa(int(n.cfg.Port)))
	c, err := n.cfg.Dialer.DialServer(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", address, err)
	}
	if n.tls == nil {
		return c, nil
	}
	tc := tls.Client(c, n.tls)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("%s connect error: %w", address, err)
	}
	return tc, nil
}

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c, err := n.connect(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := n.handshake(ctx, c, cmdConnect, host, port); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// handshake runs method selection, authentication and the request on c and returns the server's bound address.
func (n *node) handshake(ctx context.Context, c net.Conn, cmd byte, host string, port uint16) (addr, error) {
	// ctx ends the exchange by expiring the connection's deadline; a deadline left behind is cleared on success.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	bound, err := n.exchange(c, cmd, host, port)
	if !stop() {
		return addr{}, ctx.Err()
	}
	if err != nil {
		return addr{}, err
	}
	_ = c.SetDeadline(time.Time{})
	return bound, nil
}

func (n *node) exchange(c net.Conn, cmd byte, host string, port uint16) (addr, error) {
	auth := n.cfg.Username != ""
	greeting := []byte{ver5, 1, methodNone}
	if auth {
		greeting = []byte{ver5, 2, methodNone, methodUserPass}
	}
	if _, err := c.Write(greeting); err != nil {
		return addr{}, err
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return addr{}, err
	}
	if rep[0] != ver5 {
		return addr{}, errors.New("not a SOCKS5 server")
	}
	switch rep[1] {
	case methodNone:
	case methodUserPass:
		if !auth {
			return addr{}, errors.New("socks5: the server requires a username and password")
		}
		b := make([]byte, 0, 3+len(n.cfg.Username)+len(n.cfg.Password))
		b = append(b, 1, byte(len(n.cfg.Username)))
		b = append(b, n.cfg.Username...)
		b = append(b, byte(len(n.cfg.Password)))
		b = append(b, n.cfg.Password...)
		if _, err := c.Write(b); err != nil {
			return addr{}, err
		}
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			return addr{}, err
		}
		if rep[1] != 0 {
			return addr{}, errors.New("socks5: authentication failed")
		}
	case methodRefused:
		return addr{}, errors.New("socks5: no acceptable authentication method")
	default:
		return addr{}, fmt.Errorf("socks5: unsupported authentication method %d", rep[1])
	}

	req := []byte{ver5, cmd, 0}
	req, err := appendAddr(req, host, port)
	if err != nil {
		return addr{}, err
	}
	if _, err := c.Write(req); err != nil {
		return addr{}, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return addr{}, err
	}
	if hdr[0] != ver5 {
		return addr{}, errors.New("not a SOCKS5 server")
	}
	if hdr[1] != 0 {
		return addr{}, &ReplyError{Code: hdr[1]}
	}
	return readAddr(c, hdr[3])
}

// ReplyError is the server's failure answer to a request: the connection to the proxy works, what it was asked to
// reach does not (Code is RFC 1928's reply field: 5 refused, 4 host unreachable, 6 TTL expired, 2 not allowed, ...).
type ReplyError struct{ Code byte }

func (e *ReplyError) Error() string { return "socks5: request failed: " + replyText(e.Code) }

func replyText(code byte) string {
	switch code {
	case 1:
		return "general failure"
	case 2:
		return "connection not allowed by ruleset"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "TTL expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	}
	return "code " + strconv.Itoa(int(code))
}

// addr is an address as SOCKS5 carries it: a name or an IP, and a port.
type addr struct {
	host string
	ip   netip.Addr
	port uint16
}

func (a addr) isUnspecified() bool { return a.ip.IsValid() && a.ip.IsUnspecified() }

func appendAddr(b []byte, host string, port uint16) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b = append(b, atypIPv4)
		} else {
			b = append(b, atypIPv6)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		if host == "" || len(host) > 255 {
			return nil, errors.New("socks5: invalid destination name")
		}
		b = append(b, atypDomain, byte(len(host)))
		b = append(b, host...)
	}
	return append(b, byte(port>>8), byte(port)), nil
}

// readAddr reads the address that follows an address type byte.
func readAddr(r io.Reader, atyp byte) (addr, error) {
	var a addr
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return a, err
		}
		a.ip = netip.AddrFrom4(b)
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return a, err
		}
		a.ip = netip.AddrFrom16(b)
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return a, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.host = string(b)
	default:
		return a, errors.New("socks5: unknown address type")
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return a, err
	}
	a.port = uint16(p[0])<<8 | uint16(p[1])
	return a, nil
}
