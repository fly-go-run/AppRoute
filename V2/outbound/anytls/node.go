// Package anytls is AppRoute's AnyTLS outbound, written from the protocol document of the AnyTLS project
// (docs/protocol.md and docs/uri_scheme.md of github.com/anytls/anytls-go): a TLS connection per session, the
// client's password and padding at its start, frames for the streams, a pool of idle sessions that streams reuse,
// and UDP as UDP over TCP (version 2) on a stream. No code of any AnyTLS implementation is used; the document and
// the behaviour of real servers are the reference (docs/specs/V2-R3d-anytls.md).
package anytls

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// ackWait is how long a stream's opening may go unanswered before the session is checked (see stream.armAck).
var defaultAckWait = 3 * time.Second

var errReset = errors.New("session reset")

type node struct {
	cfg     settings
	addr    string
	ackWait time.Duration
	padding atomic.Pointer[padScheme]
	udpAddr []byte // the destination of the stream that carries UDP over TCP

	mu      sync.Mutex
	closed  bool
	seq     uint64
	idle    []*session
	all     map[*session]struct{}
	dialing map[*dialOp]struct{}
	timer   *time.Timer
}

type dialOp struct{ cancel context.CancelCauseFunc }

// New checks the configuration; it opens nothing, the first dial connects.
func New(cfg Config) (outbound.Outbound, error) {
	s, err := cfg.check()
	if err != nil {
		return nil, err
	}
	n := &node{
		cfg:     s,
		addr:    net.JoinHostPort(s.Server, strconv.Itoa(int(s.Port))),
		ackWait: defaultAckWait,
		all:     map[*session]struct{}{},
		dialing: map[*dialOp]struct{}{},
	}
	n.padding.Store(defaultPadScheme)
	n.udpAddr, _ = appendSocksAddr(nil, uotMagic, 0)
	return n, nil
}

const uotMagic = "sp.v2.udp-over-tcp.arpa"

func (n *node) logf(s string) {
	if n.cfg.Logf != nil {
		n.cfg.Logf(s)
	}
}

func (n *node) SupportsUDP() bool { return n.cfg.UDP }

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	req, err := appendSocksAddr(nil, host, port)
	if err != nil {
		return nil, err
	}
	st, err := n.openStream(ctx, req)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	if !n.cfg.UDP {
		return nil, outbound.ErrUDPUnsupported
	}
	st, err := n.openStream(ctx, n.udpAddr)
	if err != nil {
		return nil, err
	}
	return newUoT(st), nil
}

// openStream takes an idle session (the newest) or makes one, and opens a stream on it. An idle session that turns
// out dead when the opening is written is dropped and the next one tried; a session made for this dial is not retried.
func (n *node) openStream(ctx context.Context, req []byte) (*stream, error) {
	dctx, done, err := n.beginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	dl, _ := dctx.Deadline()
	for {
		s := n.takeIdle()
		fresh := s == nil
		if fresh {
			if s, err = n.newSession(dctx, dl); err != nil {
				if cause := context.Cause(dctx); cause != nil && errors.Is(err, dctx.Err()) {
					return nil, cause
				}
				return nil, err
			}
		}
		st, err := s.open(req, dl)
		if err == nil {
			return st, nil
		}
		if fresh {
			return nil, err
		}
		if dctx.Err() != nil {
			return nil, context.Cause(dctx)
		}
	}
}

func (n *node) beginDial(ctx context.Context) (context.Context, func(), error) {
	dctx, cancelTimeout := context.WithTimeout(ctx, n.cfg.HandshakeTimeout)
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

// newSession connects, runs the TLS handshake and sends the authentication.
func (n *node) newSession(ctx context.Context, dl time.Time) (*session, error) {
	raw, err := n.cfg.Dialer.DialServer(ctx, n.addr)
	if err != nil {
		return nil, err
	}
	// Whatever blocks from here (the handshake, the first write) ends when the dial does.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	conn, err := n.cfg.secure(ctx, raw)
	if err != nil {
		stop()
		return nil, err
	}
	s := newSession(n, conn)
	if err := s.authenticate(n.cfg.Password, dl); err != nil {
		stop()
		_ = conn.Close()
		return nil, err
	}
	if !stop() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		_ = conn.Close()
		return nil, outbound.ErrClosed
	}
	n.seq++
	s.seq = n.seq
	n.all[s] = struct{}{}
	n.mu.Unlock()
	go s.readLoop()
	return s, nil
}

// takeIdle returns the newest idle session (the highest sequence number), or nil.
func (n *node) takeIdle() *session {
	n.mu.Lock()
	defer n.mu.Unlock()
	best := -1
	for i, s := range n.idle {
		if best < 0 || s.seq > n.idle[best].seq {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	s := n.idle[best]
	n.idle = slices.Delete(n.idle, best, best+1)
	return s
}

// release takes back the session of a stream that is over.
func (n *node) release(s *session) {
	n.mu.Lock()
	if n.closed || s.isClosed() || s.retired.Load() || n.cfg.DisableReuse {
		n.mu.Unlock()
		s.closeWith(nil)
		return
	}
	s.idleSince = time.Now()
	n.idle = append(n.idle, s)
	if n.timer == nil {
		n.timer = time.AfterFunc(n.cfg.IdleCheckInterval, n.cleanup)
	}
	n.mu.Unlock()
}

// forget drops a closed session.
func (n *node) forget(s *session) {
	n.mu.Lock()
	delete(n.all, s)
	if i := slices.Index(n.idle, s); i >= 0 {
		n.idle = slices.Delete(n.idle, i, i+1)
	}
	n.mu.Unlock()
}

// cleanup closes the sessions idle for longer than the timeout, the newest MinIdleSessions excepted, then waits for
// the next check if any idle session is left. There is no timer while the pool is empty.
func (n *node) cleanup() {
	now := time.Now()
	var closing []*session
	n.mu.Lock()
	n.timer = nil
	if n.closed {
		n.mu.Unlock()
		return
	}
	slices.SortFunc(n.idle, func(a, b *session) int { return int(b.seq) - int(a.seq) }) // newest first
	kept := n.idle[:0]
	for _, s := range n.idle {
		switch {
		case now.Sub(s.idleSince) < n.cfg.IdleTimeout:
			kept = append(kept, s)
		case len(kept) < n.cfg.MinIdleSessions:
			s.idleSince = now
			kept = append(kept, s)
		default:
			closing = append(closing, s)
		}
	}
	for i := len(kept); i < len(n.idle); i++ {
		n.idle[i] = nil
	}
	n.idle = kept
	if len(n.idle) > 0 {
		n.timer = time.AfterFunc(n.cfg.IdleCheckInterval, n.cleanup)
	}
	n.mu.Unlock()
	for _, s := range closing {
		s.closeWith(nil)
	}
}

// ResetSession is for a network change: the dials in progress end (one that began on the old network must not complete
// and be used), the idle sessions close, and the sessions with a stream are not reused when it ends. The streams stay;
// the engine closes those whose network is gone.
func (n *node) ResetSession() {
	n.mu.Lock()
	ops := make([]*dialOp, 0, len(n.dialing))
	for op := range n.dialing {
		ops = append(ops, op)
	}
	idle := n.idle
	n.idle = nil
	for s := range n.all {
		s.retired.Store(true)
	}
	n.mu.Unlock()
	for _, op := range ops {
		op.cancel(errReset)
	}
	for _, s := range idle {
		s.closeWith(nil)
	}
}

func (n *node) Close() error {
	n.mu.Lock()
	n.closed = true
	ops := make([]*dialOp, 0, len(n.dialing))
	for op := range n.dialing {
		ops = append(ops, op)
	}
	all := make([]*session, 0, len(n.all))
	for s := range n.all {
		all = append(all, s)
	}
	if n.timer != nil {
		n.timer.Stop()
		n.timer = nil
	}
	n.mu.Unlock()
	for _, op := range ops {
		op.cancel(outbound.ErrClosed)
	}
	for _, s := range all {
		s.closeWith(outbound.ErrClosed)
	}
	return nil
}
