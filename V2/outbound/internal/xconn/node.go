// Package xconn is the part the Shadowsocks, Trojan and VMess outbounds (V2-R8a) have in common: a node's bookkeeping
// of the dials and streams it owns, the TLS client they ride on, and the stream that sends a protocol's request with the
// application's first bytes. The protocols themselves are Xray-core's (MPL-2.0); this package is the glue that drives
// them without Xray's core instance, pipes, dispatcher or goroutines per connection.
package xconn

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// ErrReset is the cause of a dial that a session reset ended.
var ErrReset = errors.New("session reset")

// DefaultHandshakeTimeout bounds a dial that the caller's context does not bound.
const DefaultHandshakeTimeout = 10 * time.Second

// Node is what a node owns: the dials in progress and the connections it opened. Reset ends the dials, Close ends
// everything.
type Node struct {
	HandshakeTimeout time.Duration

	mu      sync.Mutex
	closed  bool
	live    map[io.Closer]struct{}
	dialing map[*dialOp]struct{}
}

type dialOp struct{ cancel context.CancelCauseFunc }

// NewNode makes a node; a timeout of 0 means DefaultHandshakeTimeout.
func NewNode(handshakeTimeout time.Duration) *Node {
	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultHandshakeTimeout
	}
	return &Node{HandshakeTimeout: handshakeTimeout, live: map[io.Closer]struct{}{}, dialing: map[*dialOp]struct{}{}}
}

// BeginDial bounds a dial by the node's handshake time and registers it, so that a reset or a close can end it. The
// caller calls the returned function when the dial is over.
func (n *Node) BeginDial(ctx context.Context) (context.Context, func(), error) {
	dctx, cancelTimeout := context.WithTimeout(ctx, n.HandshakeTimeout)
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

// DialError is the error to report for a failed dial: the cause a reset or a close gave, when that is what ended it.
func DialError(dctx context.Context, err error) error {
	if cause := context.Cause(dctx); cause != nil && errors.Is(err, dctx.Err()) {
		return cause
	}
	return err
}

// Track registers an open connection; false when the node is closed (the caller closes the connection).
func (n *Node) Track(c io.Closer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false
	}
	n.live[c] = struct{}{}
	return true
}

// Untrack forgets a connection that ended.
func (n *Node) Untrack(c io.Closer) {
	n.mu.Lock()
	delete(n.live, c)
	n.mu.Unlock()
}

// Reset ends the dials in progress: one that began on the old network must not complete and be used after the change.
// Established streams are independent connections and stay; the engine closes those whose network is gone.
func (n *Node) Reset() {
	n.mu.Lock()
	ops := make([]*dialOp, 0, len(n.dialing))
	for op := range n.dialing {
		ops = append(ops, op)
	}
	n.mu.Unlock()
	for _, op := range ops {
		op.cancel(ErrReset)
	}
}

// Close ends the node for good: its dials and its connections.
func (n *Node) Close() error {
	n.mu.Lock()
	n.closed = true
	conns := make([]io.Closer, 0, len(n.live))
	for c := range n.live {
		conns = append(conns, c)
	}
	ops := make([]*dialOp, 0, len(n.dialing))
	for op := range n.dialing {
		ops = append(ops, op)
	}
	n.mu.Unlock()
	for _, op := range ops {
		op.cancel(outbound.ErrClosed)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}

// Open wraps a secured connection in a stream of the node's; false when the node is closed (conn is closed then).
func (n *Node) Open(conn net.Conn, codec Codec) (*Stream, bool) {
	s := &Stream{Conn: conn, codec: codec, closed: make(chan struct{}), started: make(chan struct{})}
	s.done = func() { n.Untrack(s) }
	if !n.Track(s) {
		_ = conn.Close()
		return nil, false
	}
	return s, true
}
