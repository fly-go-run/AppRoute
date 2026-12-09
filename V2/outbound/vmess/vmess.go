// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package vmess is AppRoute's VMess outbound: the AEAD header (alterId 0) with AES-128-GCM or ChaCha20-Poly1305 bodies,
// over TCP, optionally under TLS, and UDP as XUDP. The protocol (the AEAD header, the body chunks, the response header)
// is Xray-core's (MPL-2.0); what is ours is the glue that drives it without Xray's core instance, pipes, dispatcher or
// goroutines per connection (docs/specs/V2-R8a-ss-trojan-vmess.md). The WebSocket transport is offered (V2-R8b,
// V2/outbound/transport). The legacy mode (alterId > 0), gRPC / HTTP transports and multiplexing are not offered; Xray's implementation has no unencrypted ("none", "zero") body.
//
// Adapted from Xray-core proxy/vmess/outbound/outbound.go Process (MPL-2.0).
package vmess

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"hash/crc64"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xvmess "github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xconn"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless"
)

// Config is one VMess node (AEAD). Zero values mean the defaults.
type Config struct {
	Server string // host name or IP literal; the dialer resolves it
	Port   uint16
	UUID   string // an id in UUID form or any string of at most 30 bytes, which maps to one (as Xray does)
	// Security is the body cipher: "" or "auto" (AES-128-GCM where the hardware has it, otherwise ChaCha20-Poly1305),
	// "aes-128-gcm" or "chacha20-poly1305".
	Security string
	// GlobalPadding pads the length fields (mihomo's global-padding); AuthenticatedLength authenticates them
	// (authenticated-length). Both are negotiated in the request header.
	GlobalPadding       bool
	AuthenticatedLength bool
	// UDP says the node carries UDP, as XUDP (Mux.cool frames that name the destination of every datagram). Plain
	// per-destination VMess UDP is not offered.
	UDP bool

	TLS         bool
	ServerName  string // SNI and name checked; default Server
	Fingerprint string // uTLS ClientHello to imitate (Xray's names); "" sends the standard library's hello
	SkipVerify  bool
	PinSHA256   string
	ALPN        []string

	// WebSocket, when set, carries the connection over a WebSocket (after TLS when TLS is on, which then offers
	// http/1.1 only). The Host header defaults to Server.
	WebSocket *transport.WebSocket

	// HandshakeTimeout bounds one dial (connect and TLS) when the caller's context sets none; default 10 s.
	HandshakeTimeout time.Duration
	Dialer           outbound.Dialer
}

type node struct {
	cfg      Config
	x        *xconn.Node
	tls      xconn.Checked
	ws       *transport.WSClient
	user     *protocol.MemoryUser
	account  *xvmess.MemoryAccount
	security protocol.SecurityType
	seed     int64
}

// New checks the configuration; it opens nothing, the first dial connects.
func New(cfg Config) (outbound.Outbound, error) {
	if cfg.Server == "" {
		return nil, errors.New("missing server")
	}
	if cfg.Port == 0 {
		return nil, errors.New("invalid port")
	}
	id, err := uuid.ParseString(cfg.UUID)
	if err != nil {
		return nil, errors.New("invalid uuid")
	}
	var sec protocol.SecurityType
	switch strings.ToLower(cfg.Security) {
	case "", "auto":
		sec = (&protocol.SecurityConfig{Type: protocol.SecurityType_AUTO}).GetSecurityType()
	case "aes-128-gcm":
		sec = protocol.SecurityType_AES128_GCM
	case "chacha20-poly1305":
		sec = protocol.SecurityType_CHACHA20_POLY1305
	default:
		return nil, errors.New("unsupported security")
	}
	if cfg.ServerName == "" {
		cfg.ServerName = cfg.Server
	}
	n := &node{cfg: cfg, x: xconn.NewNode(cfg.HandshakeTimeout), security: sec}
	if cfg.TLS {
		if n.tls, err = (xconn.TLS{ServerName: cfg.ServerName, Fingerprint: cfg.Fingerprint, SkipVerify: cfg.SkipVerify, PinSHA256: cfg.PinSHA256, ALPN: cfg.ALPN, WebSocket: cfg.WebSocket != nil}).Check(); err != nil {
			return nil, err
		}
	}
	if cfg.WebSocket != nil {
		if n.ws, err = cfg.WebSocket.Check(cfg.Server); err != nil {
			return nil, err
		}
	}
	n.account = &xvmess.MemoryAccount{ID: protocol.NewID(id), Security: sec, AuthenticatedLengthExperiment: cfg.AuthenticatedLength}
	n.user = &protocol.MemoryUser{Account: n.account}
	// Xray derives the drainer's behaviour from the id, so a wrong response is read the same way every time.
	mac := hmac.New(sha256.New, []byte("VMessBF"))
	mac.Write(n.account.ID.Bytes())
	n.seed = int64(crc64.Checksum(mac.Sum(nil), crc64.MakeTable(crc64.ISO)))
	return n, nil
}

func (n *node) SupportsUDP() bool { return n.cfg.UDP }

func (n *node) ResetSession() { n.x.Reset() }

func (n *node) Close() error { return n.x.Close() }

func (n *node) connect(ctx context.Context) (net.Conn, error) {
	return n.x.Connect(ctx, n.dialTLS, n.ws)
}

func (n *node) dialTLS(ctx context.Context) (net.Conn, error) {
	raw, err := n.cfg.Dialer.DialServer(ctx, net.JoinHostPort(n.cfg.Server, strconv.Itoa(int(n.cfg.Port))))
	if err != nil {
		return nil, err
	}
	if !n.cfg.TLS {
		return raw, nil
	}
	return n.tls.Client(ctx, raw)
}

func (n *node) open(ctx context.Context, cmd protocol.RequestCommand, host string, port uint16) (*xconn.Stream, error) {
	c, err := n.connect(ctx)
	if err != nil {
		return nil, err
	}
	cd := &codec{n: n, cmd: cmd}
	if cmd == protocol.RequestCommandTCP {
		d := xconn.TCPDestination(host, port)
		cd.addr, cd.port = d.Address, d.Port
	}
	st, ok := n.x.Open(c, cd)
	if !ok {
		return nil, outbound.ErrClosed
	}
	return st, nil
}

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	st, err := n.open(ctx, protocol.RequestCommandTCP, host, port)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// ListenUDP opens an association: one connection whose command is "mux", carrying XUDP frames. The request goes out
// with the first datagram.
func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	if !n.cfg.UDP {
		return nil, outbound.ErrUDPUnsupported
	}
	st, err := n.open(ctx, protocol.RequestCommandMux, "", 0)
	if err != nil {
		return nil, err
	}
	return vless.NewDatagramConn(st), nil
}

// codec is one VMess exchange: the AEAD request header and the body writer out, the response header and the body reader
// in. The session keys are made per exchange.
//
// Adapted from Xray-core proxy/vmess/outbound/outbound.go Process (MPL-2.0).
type codec struct {
	n    *node
	cmd  protocol.RequestCommand
	addr xnet.Address
	port xnet.Port

	sess *encoding.ClientSession
	req  *protocol.RequestHeader
}

func (c *codec) Open(w io.Writer, first []byte) (xconn.Uplink, error) {
	n := c.n
	req := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    n.user,
		Command: c.cmd,
		Address: c.addr,
		Port:    c.port,
		Option:  protocol.RequestOptionChunkStream,
	}
	req.Security = n.security
	req.Option.Set(protocol.RequestOptionChunkMasking) // AES-128-GCM and ChaCha20-Poly1305 both mask the lengths
	if n.cfg.GlobalPadding {
		req.Option.Set(protocol.RequestOptionGlobalPadding)
	}
	if n.account.AuthenticatedLengthExperiment {
		req.Option.Set(protocol.RequestOptionAuthenticatedLength)
	}
	c.sess = encoding.NewClientSession(context.Background(), n.seed)
	c.req = req
	if err := c.sess.EncodeRequestHeader(req, w); err != nil {
		return nil, err
	}
	bw, err := c.sess.EncodeRequestBody(req, w)
	if err != nil {
		return nil, err
	}
	up := &uplink{BufWriter: xconn.BufWriter{W: bw}, bw: bw}
	if len(first) > 0 {
		if _, err := up.Write(first); err != nil {
			return nil, err
		}
	}
	return up, nil
}

func (c *codec) Response(r io.Reader) (io.Reader, error) {
	br := &buf.BufferedReader{Reader: buf.NewReader(r)}
	if _, err := c.sess.DecodeResponseHeader(br); err != nil {
		return nil, err
	}
	body, err := c.sess.DecodeResponseBody(c.req, br)
	if err != nil {
		return nil, err
	}
	return &xconn.BufReader{R: body}, nil
}

// uplink ends the stream with the empty chunk the protocol uses for it.
type uplink struct {
	xconn.BufWriter
	bw buf.Writer
}

func (u *uplink) Terminate() error { return u.bw.WriteMultiBuffer(buf.MultiBuffer{}) }
