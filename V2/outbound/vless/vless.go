// Package vless is AppRoute's VLESS outbound over TCP: plain, TLS or Reality underneath, with or without the Vision
// flow. The protocol, the Vision framing and the Reality client handshake are Xray-core's (MPL-2.0); what is ours is
// the glue that drives them without Xray's core instance, pipes, dispatcher or goroutines per connection: a dial that
// is a function call with the caller's context, a stream that is a net.Conn, and a node that owns nothing but the
// connections it opened (docs/specs/V2-R3c-vless-reality.md).
//
// Licenses: the files that adapt Xray-core code (flow.go, secure.go, vision.go) carry the MPL-2.0 notice and an
// "Adapted from" line; THIRD_PARTY.md says where the MPL source of everything linked in comes from.
package vless

import (
	"context"
	"crypto/ecdh"
	gotls "crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport/internet/reality"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
)

var errReset = errors.New("session reset")

type node struct {
	s          settings
	user       *protocol.MemoryUser
	realityCfg *reality.Config
	realityPub *ecdh.PublicKey
	tlsCache   gotls.ClientSessionCache
	utlsCache  utls.ClientSessionCache
	xhttp      *transport.XHTTPClient // nil unless the node rides on XHTTP

	mu      sync.Mutex
	closed  bool
	live    map[*flow]struct{}
	dialing map[*dialOp]struct{}
}

// dialOp is a dial in progress: reset and close cancel it.
type dialOp struct{ cancel context.CancelCauseFunc }

// New checks the configuration; it opens nothing, the first dial connects.
func New(cfg Config) (outbound.Outbound, error) {
	s, err := cfg.check()
	if err != nil {
		return nil, err
	}
	n := &node{
		s:       s,
		live:    map[*flow]struct{}{},
		dialing: map[*dialOp]struct{}{},
		user: &protocol.MemoryUser{Account: &vless.MemoryAccount{
			ID:   protocol.NewID(s.id),
			Flow: s.Flow,
		}},
	}
	switch s.Security {
	case SecurityTLS:
		if s.fp == "" {
			n.tlsCache = gotls.NewLRUClientSessionCache(32)
		} else {
			n.utlsCache = utls.NewLRUClientSessionCache(32)
		}
	case SecurityReality:
		n.realityPub = s.pubKey
		n.realityCfg = &reality.Config{
			Fingerprint: s.fp,
			ServerName:  s.ServerName,
			PublicKey:   s.pub,
			ShortId:     s.shortID[:],
			SpiderY:     make([]int64, 10),
		}
	}
	if s.XHTTP != nil {
		h2 := s.Security == SecurityReality || (s.Security == SecurityTLS && !(len(s.ALPN) == 1 && s.ALPN[0] == "http/1.1"))
		host := s.ServerName
		if strings.Contains(host, ":") { // an IPv6 literal in a URL
			host = "[" + host + "]"
		}
		n.xhttp, err = s.XHTTP.Client(transport.XHTTPLink{
			// The connection is dialed when a request needs it, with a context the request does not own: the node's
			// dial bookkeeping bounds it and a reset or a close ends it.
			Dial:        func(ctx context.Context) (net.Conn, error) { return n.dialSecured(ctx, false, nil) },
			Secure:      s.Security != SecurityNone,
			H2:          h2,
			Reality:     s.Security == SecurityReality,
			DefaultHost: host,
		})
		if err != nil {
			return nil, err
		}
	}
	return n, nil
}

// SupportsUDP is true: UDP rides the connection as XUDP frames (xudp.go).
func (n *node) SupportsUDP() bool { return true }

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	f, err := n.open(ctx, host, port, false)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// open dials the server and returns the stream: a TCP stream to host:port, or the XUDP multiplexer for datagrams.
func (n *node) open(ctx context.Context, host string, port uint16, datagrams bool) (*flow, error) {
	var secured net.Conn
	var err error
	switch {
	case n.xhttp != nil:
		secured, err = n.xhttp.Open(ctx)
	case n.s.ws != nil && n.s.ws.MaxEarlyData() > 0:
		// The dial waits for the first write, which then travels in the upgrade request.
		secured = transport.NewLazy(context.WithoutCancel(ctx), n.s.ws.MaxEarlyData(), func(lctx context.Context, early []byte) (net.Conn, error) {
			return n.dialSecured(lctx, true, early)
		})
	default:
		secured, err = n.dialSecured(ctx, n.s.ws != nil, nil)
	}
	if err != nil {
		return nil, err
	}
	// Vision and Xray's helpers take a context for logging and cancellation of their own work; the dial's must not
	// follow the flow around (it ends when this call returns).
	f, err := newFlow(n, context.WithoutCancel(ctx), secured, host, port, datagrams)
	if err != nil {
		_ = secured.Close()
		return nil, err
	}
	if !n.track(f) {
		_ = secured.Close()
		return nil, outbound.ErrClosed
	}
	return f, nil
}

// dialSecured opens the socket, runs the security handshake and, for a WebSocket node asked to, the upgrade (early is
// the first payload it may carry). It is bound by the node's dial bookkeeping, so a reset or a close ends it.
func (n *node) dialSecured(ctx context.Context, upgrade bool, early []byte) (net.Conn, error) {
	dctx, done, err := n.beginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	c, err := n.connect(dctx)
	if err == nil && upgrade {
		c, err = n.s.ws.Upgrade(dctx, c, early)
	}
	if err != nil {
		if cause := context.Cause(dctx); cause != nil && errors.Is(err, dctx.Err()) {
			return nil, cause
		}
		return nil, err
	}
	return c, nil
}

// beginDial bounds a dial by the node's handshake time and registers it, so that a reset or a close can end it.
func (n *node) beginDial(ctx context.Context) (context.Context, func(), error) {
	dctx, cancelTimeout := context.WithTimeout(ctx, n.s.HandshakeTimeout)
	dctx, cancel := context.WithCancelCause(dctx)
	op := &dialOp{cancel: cancel}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		cancel(nil)
		cancelTimeout()
		return nil, nil, outbound.ErrClosed
	}
	n.dialing[op] = struct{}{}
	n.mu.Unlock()
	return dctx, func() {
		n.mu.Lock()
		delete(n.dialing, op)
		n.mu.Unlock()
		cancel(nil)
		cancelTimeout()
	}, nil
}

func (n *node) track(f *flow) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false
	}
	n.live[f] = struct{}{}
	return true
}

func (n *node) untrack(f *flow) {
	n.mu.Lock()
	delete(n.live, f)
	n.mu.Unlock()
}

// connect opens the socket and runs the transport handshake; a Reality node whose hello was not accepted tries the
// other key exchange form once (RL1).
func (n *node) connect(ctx context.Context) (net.Conn, error) {
	addr := net.JoinHostPort(n.s.Server, strconv.Itoa(int(n.s.Port)))
	attempt := func(keep bool) (net.Conn, error) {
		raw, err := n.s.Dialer.DialServer(ctx, addr)
		if err != nil {
			return nil, err
		}
		return n.secure(ctx, raw, keep)
	}
	if n.s.Security != SecurityReality {
		return attempt(false)
	}
	keep, auto := n.s.KeyExchange == KeyExchangeKeep, n.s.KeyExchange == KeyExchangeAuto
	if auto {
		keep = forms.form(n.s.formKey)
	}
	c, err := attempt(keep)
	var ae *authError
	if err == nil || !auto || !errors.As(err, &ae) || !ae.canTry {
		return c, err
	}
	other, ok := forms.retry(n.s.formKey, keep, formNow())
	if !ok {
		return nil, err
	}
	c, err2 := attempt(other)
	if err2 != nil {
		forms.probeFailed(n.s.formKey)
		return nil, err // the first error: it is the one the node's current form produced
	}
	forms.commit(n.s.formKey, other, n.s.Logf)
	return c, nil
}

// ResetSession ends the dials in progress: one that began on the old network must not complete and be used after the
// change. Established streams are independent connections and stay; the engine closes those whose network is gone.
func (n *node) ResetSession() {
	n.mu.Lock()
	ops := make([]*dialOp, 0, len(n.dialing))
	for op := range n.dialing {
		ops = append(ops, op)
	}
	n.mu.Unlock()
	for _, op := range ops {
		op.cancel(errReset)
	}
	if n.xhttp != nil {
		n.xhttp.Reset()
	}
}

func (n *node) Close() error {
	n.mu.Lock()
	n.closed = true
	flows := make([]*flow, 0, len(n.live))
	for f := range n.live {
		flows = append(flows, f)
	}
	ops := make([]*dialOp, 0, len(n.dialing))
	for op := range n.dialing {
		ops = append(ops, op)
	}
	n.mu.Unlock()
	for _, op := range ops {
		op.cancel(outbound.ErrClosed)
	}
	for _, f := range flows {
		_ = f.Close()
	}
	if n.xhttp != nil {
		_ = n.xhttp.Close()
	}
	return nil
}
