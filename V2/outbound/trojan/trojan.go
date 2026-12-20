// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package trojan is AppRoute's Trojan outbound: TCP and UDP over TLS (the standard library's or a uTLS fingerprint).
// The protocol (the password hash, the request header, the UDP packet framing) is Xray-core's (MPL-2.0); what is ours
// is the glue that drives it without Xray's core instance, pipes, dispatcher or goroutines per connection
// (docs/specs/V2-R8a-ss-trojan-vmess.md). The WebSocket transport is offered (V2-R8b, V2/outbound/transport); gRPC,
// Reality, the Shadowsocks wrapper and multiplexing are not.
//
// Adapted from Xray-core proxy/trojan/client.go Process (MPL-2.0).
package trojan

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	xtrojan "github.com/xtls/xray-core/proxy/trojan"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xconn"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
)

// Config is one Trojan node. Zero values mean the defaults.
type Config struct {
	Server   string // host name or IP literal; the dialer resolves it
	Port     uint16
	Password string
	UDP      bool // whether the node carries UDP

	ServerName  string // SNI and name checked; default Server
	Fingerprint string // uTLS ClientHello to imitate (Xray's names); "" sends the standard library's hello
	SkipVerify  bool
	PinSHA256   string // hex SHA-256 of a certificate in the chain, replaces the system trust check
	ALPN        []string

	// WebSocket, when set, carries the connection over a WebSocket (TLS first, offering http/1.1 only).
	WebSocket *transport.WebSocket

	// HandshakeTimeout bounds one dial (connect and TLS) when the caller's context sets none; default 10 s.
	HandshakeTimeout time.Duration
	Dialer           outbound.Dialer
}

type node struct {
	cfg  Config
	x    *xconn.Node
	tls  xconn.Checked
	ws   *transport.WSClient
	acct *xtrojan.MemoryAccount
}

// New checks the configuration; it opens nothing, the first dial connects.
func New(cfg Config) (outbound.Outbound, error) {
	if cfg.Server == "" {
		return nil, errors.New("missing server")
	}
	if cfg.Port == 0 {
		return nil, errors.New("invalid port")
	}
	if cfg.Password == "" {
		return nil, errors.New("missing password")
	}
	if cfg.ServerName == "" {
		cfg.ServerName = cfg.Server
	}
	checked, err := xconn.TLS{ServerName: cfg.ServerName, Fingerprint: cfg.Fingerprint, SkipVerify: cfg.SkipVerify, PinSHA256: cfg.PinSHA256, ALPN: cfg.ALPN, WebSocket: cfg.WebSocket != nil}.Check()
	if err != nil {
		return nil, err
	}
	var ws *transport.WSClient
	if cfg.WebSocket != nil {
		if ws, err = cfg.WebSocket.Check(cfg.ServerName); err != nil {
			return nil, err
		}
	}
	acct, err := (&xtrojan.Account{Password: cfg.Password}).AsAccount()
	if err != nil {
		return nil, err
	}
	return &node{cfg: cfg, x: xconn.NewNode(cfg.HandshakeTimeout), tls: checked, ws: ws, acct: acct.(*xtrojan.MemoryAccount)}, nil
}

func (n *node) SupportsUDP() bool { return n.cfg.UDP }

func (n *node) ResetSession() { n.x.Reset() }

func (n *node) Close() error { return n.x.Close() }

// connect opens the connection the protocol speaks over: the socket, the TLS session and, for a WebSocket node, the
// upgrade.
func (n *node) connect(ctx context.Context) (net.Conn, error) {
	return n.x.Connect(ctx, n.dialTLS, n.ws)
}

func (n *node) dialTLS(ctx context.Context) (net.Conn, error) {
	raw, err := n.cfg.Dialer.DialServer(ctx, net.JoinHostPort(n.cfg.Server, strconv.Itoa(int(n.cfg.Port))))
	if err != nil {
		return nil, err
	}
	return n.tls.Client(ctx, raw)
}

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c, err := n.connect(ctx)
	if err != nil {
		return nil, err
	}
	st, ok := n.x.Open(c, &codec{n: n, dest: xconn.TCPDestination(host, port)})
	if !ok {
		return nil, outbound.ErrClosed
	}
	return st, nil
}

// codec is the Trojan request: the hashed password, the command and the target, then the data as it is. There is no
// response header.
type codec struct {
	n    *node
	dest xnet.Destination
}

func (c *codec) Open(w io.Writer, first []byte) (xconn.Uplink, error) {
	cw := &xtrojan.ConnWriter{Writer: w, Target: c.dest, Account: c.n.acct}
	if _, err := cw.Write(first); err != nil { // an empty first write sends the header alone
		return nil, err
	}
	return cw, nil
}

func (c *codec) Response(r io.Reader) (io.Reader, error) { return r, nil }

// MaxDatagram is the largest datagram a frame carries (Xray's server refuses more).
const MaxDatagram = 8192

// ListenUDP opens an association: a connection that carries every datagram written to it with its destination, and
// every reply with the address it came from. The request goes out with the first datagram.
func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	if !n.cfg.UDP {
		return nil, outbound.ErrUDPUnsupported
	}
	c, err := n.connect(ctx)
	if err != nil {
		return nil, err
	}
	// The UDP request names a destination; the server takes the real ones from the packets. The first datagram's is
	// the one the request carries (set before the first write).
	cd := &codec{n: n}
	st, ok := n.x.Open(c, cd)
	if !ok {
		return nil, outbound.ErrClosed
	}
	return &packetConn{st: st, cd: cd, br: bufio.NewReaderSize(st, 4096), ready: make(chan struct{}), wake: make(chan struct{}, 1)}, nil
}

// packetConn is one association as a net.PacketConn.
type packetConn struct {
	st *xconn.Stream
	cd *codec

	wmu    sync.Mutex
	opened bool
	frame  sliceWriter
	writer xtrojan.PacketWriter // Xray's framing; its Writer is frame

	rmu      sync.Mutex
	br       *bufio.Reader
	reader   xtrojan.PacketReader // Xray's framing; its Reader is br
	lastFrom xnet.Destination     // the answers of one conversation repeat their source
	lastAddr net.Addr

	ready chan struct{} // closed once the first datagram is out (the request names its destination)
	wake  chan struct{} // a new read deadline, for a reader that waits for the first datagram

	dlMu    sync.Mutex
	rdl     time.Time
	peeking bool
}

type sliceWriter struct{ b []byte }

func (w *sliceWriter) Write(p []byte) (int, error) { w.b = append(w.b, p...); return len(p), nil }

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > MaxDatagram {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}
	}
	dest, err := xconn.UDPDestination(addr)
	if err != nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: err}
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if !c.opened {
		c.cd.dest = dest
	}
	c.frame.b = c.frame.b[:0]
	b := buf.New()
	_, _ = b.Write(p)
	b.UDP = &dest
	// The framing is Xray's: destination, length, CRLF, data.
	c.writer.Writer, c.writer.Target = &c.frame, dest
	if err := c.writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		return 0, err
	}
	if _, err := c.st.Write(c.frame.b); err != nil {
		return 0, err
	}
	if !c.opened {
		c.opened = true
		close(c.ready)
	}
	return len(p), nil
}

// waitOpen waits for the first datagram to go out: the request is not sent before it, and nothing can arrive before.
func (c *packetConn) waitOpen() error {
	for {
		select {
		case <-c.ready:
			return nil
		default:
		}
		c.dlMu.Lock()
		dl := c.rdl
		c.dlMu.Unlock()
		var expire <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			expire = timer.C
		}
		select {
		case <-c.ready:
		case <-c.st.Done():
			if timer != nil {
				timer.Stop()
			}
			return net.ErrClosed
		case <-expire:
			return os.ErrDeadlineExceeded
		case <-c.wake:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.ReadFromLazy(func() []byte { return p })
}

func (c *packetConn) ReadFromLazy(buffer func() []byte) (int, net.Addr, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if err := c.waitOpen(); err != nil {
		return 0, nil, err
	}
	for {
		// The wait for the next frame is the only part a deadline applies to: a frame that has begun is read to the end
		// (a deadline in the middle of one would leave the stream cut inside a frame).
		c.dlMu.Lock()
		c.peeking = true
		dl := c.rdl
		c.dlMu.Unlock()
		_ = c.st.SetReadDeadline(dl)
		_, err := c.br.Peek(1)
		c.dlMu.Lock()
		c.peeking = false
		c.dlMu.Unlock()
		_ = c.st.SetReadDeadline(time.Time{})
		if err != nil {
			return 0, nil, c.readErr(err)
		}
		c.reader.Reader = c.br
		mb, err := c.reader.ReadMultiBuffer()
		if err != nil {
			_ = c.Close()
			return 0, nil, err
		}
		if mb.IsEmpty() {
			continue
		}
		first := mb[0]
		n := copy(buffer(), first.Bytes())
		if c.lastAddr == nil || c.lastFrom != *first.UDP {
			c.lastFrom, c.lastAddr = *first.UDP, xconn.AddrOf(*first.UDP)
		}
		addr := c.lastAddr
		buf.ReleaseMulti(mb)
		return n, addr, nil
	}
}

func (c *packetConn) readErr(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return os.ErrDeadlineExceeded
	}
	_ = c.Close()
	return err
}

func (c *packetConn) Close() error                  { return c.st.Close() }
func (c *packetConn) LocalAddr() net.Addr           { return c.st.LocalAddr() }
func (c *packetConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.rdl = t
	select {
	case c.wake <- struct{}{}:
	default:
	}
	if c.peeking {
		return c.st.SetReadDeadline(t)
	}
	return nil
}

// SetWriteDeadline is accepted and ignored: a write on a TLS connection that times out leaves it unusable, and a
// datagram that has to wait for the stream is the congestion signal, not an error.
func (c *packetConn) SetWriteDeadline(time.Time) error { return nil }
