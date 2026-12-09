package tailscale

// Inbound port forwarding (docs/specs/TS4-inbound-forward.md): a tailnet device may connect to a TCP port of this node and
// is forwarded to a loopback address of this Mac. Off unless the owner configures a forward; the tailnet's own policy decides
// who may connect at all, and a forward may add a second check (Allow) on the peer's tags or addresses.
//
// Two rules the file exists to keep: the target is a loopback address (a forward is never a way to reach another host), and
// no content is ever logged, only who connected, to which port, how long and how many bytes.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MaxForwards bounds the number of forwarded ports.
const MaxForwards = 16

// Forward is one forwarded port: tailnet TCP Port -> Target on this Mac.
type Forward struct {
	Port uint16
	// Target is a loopback address (127.0.0.0/8 or ::1) and a port. Nothing else is accepted.
	Target netip.AddrPort
	// Allow, when not empty, limits who may use the forward: each entry is "tag:name" (the peer carries that tag) or an
	// address / prefix (the peer's tailnet address is inside it). A peer that matches none is disconnected and logged.
	// Empty: the tailnet policy alone decides.
	Allow []string
}

// Validate checks one forward. The error text never holds more than the offending field's name.
func (f Forward) Validate() error {
	if f.Port == 0 {
		return errors.New("forward: the tailnet port is missing")
	}
	if !f.Target.IsValid() || f.Target.Port() == 0 {
		return errors.New("forward: the target needs an address and a port")
	}
	if !f.Target.Addr().IsLoopback() {
		return errors.New("forward: the target must be a loopback address")
	}
	for _, a := range f.Allow {
		if _, err := parseAllow(a); err != nil {
			return err
		}
	}
	return nil
}

// ValidateForwards checks a set: each forward valid, no tailnet port twice, at most MaxForwards.
func ValidateForwards(fs []Forward) error {
	if len(fs) > MaxForwards {
		return fmt.Errorf("forward: at most %d forwards", MaxForwards)
	}
	seen := map[uint16]bool{}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			return err
		}
		if seen[f.Port] {
			return errors.New("forward: a tailnet port is used twice")
		}
		seen[f.Port] = true
	}
	return nil
}

// allowRule is one parsed Allow entry.
type allowRule struct {
	tag    string // "tag:name"
	prefix netip.Prefix
}

func parseAllow(s string) (allowRule, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "tag:"); ok {
		if rest == "" || strings.ContainsAny(rest, " ,\t") {
			return allowRule{}, errors.New("forward: an allowed tag is not valid")
		}
		return allowRule{tag: s}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return allowRule{prefix: p.Masked()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return allowRule{prefix: netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())}, nil
	}
	return allowRule{}, errors.New("forward: an allowed entry is neither a tag nor an address")
}

// PeerInfo is who a connection comes from, as the node's local API names it.
type PeerInfo struct {
	Name  string // short device name, "" when the node could not tell
	Tags  []string
	Addrs []netip.Addr
}

// Allowed reports whether a peer passes the Allow list. An empty list passes everybody; a peer the node could not identify
// (nil info) passes only through an address entry that holds its remote address.
func Allowed(allow []string, remote netip.Addr, info *PeerInfo) bool {
	if len(allow) == 0 {
		return true
	}
	remote = remote.Unmap()
	for _, s := range allow {
		r, err := parseAllow(s)
		if err != nil {
			continue
		}
		if r.tag != "" {
			if info == nil {
				continue
			}
			for _, t := range info.Tags {
				if t == r.tag {
					return true
				}
			}
			continue
		}
		if r.prefix.Contains(remote) {
			return true
		}
		if info != nil {
			for _, a := range info.Addrs {
				if r.prefix.Contains(a.Unmap()) {
					return true
				}
			}
		}
	}
	return false
}

// ForwardResult says how an inbound connection ended.
const (
	ForwardOK         = "ok"          // the connection was forwarded and ended normally
	ForwardDenied     = "denied"      // the peer is not in the forward's Allow list
	ForwardAsleep     = "asleep"      // the Mac is going to sleep (or sleeps): forwards are suspended
	ForwardDialFailed = "dial-failed" // nothing accepted the connection at the target
	ForwardCut        = "cut"         // the connection was closed by a suspend while it was open
)

// ForwardEvent is the content-free record of one inbound connection: who, which port, how long and how many bytes.
type ForwardEvent struct {
	Peer     string // short device name, "" if unknown
	Remote   netip.Addr
	Port     uint16
	Result   string
	Duration time.Duration
	// FromPeer and ToPeer are the bytes read from the peer and written back to it.
	FromPeer, ToPeer int64
}

// forwarder runs the listeners of a node.
type forwarder struct {
	n *Node

	mu        sync.Mutex
	desired   []Forward
	running   map[uint16]*listening
	suspended bool
	active    map[*inbound]struct{}
	handlers  sync.WaitGroup
	stopped   bool
}

type listening struct {
	f  Forward
	ln net.Listener
}

// inbound is one forwarded connection in flight.
type inbound struct {
	peer         net.Conn
	cutBySuspend bool // guarded by forwarder.mu

	mu     sync.Mutex // a leaf lock: taken by close and publish only
	target net.Conn
	closed bool
}

func (fw *forwarder) init(n *Node) {
	fw.n = n
	fw.running = map[uint16]*listening{}
	fw.active = map[*inbound]struct{}{}
}

// SetForwards replaces the set of forwards. Before Start it is only remembered; once the node runs the listeners follow it
// at once (unchanged forwards keep their listener and their open connections; a removed or changed one closes both). A port
// the node cannot listen on is reported in the returned error, the others still open.
func (n *Node) SetForwards(fs []Forward) error {
	if err := ValidateForwards(fs); err != nil {
		return err
	}
	return n.fwd.set(fs)
}

// SuspendForwards stops the forwards from taking connections and closes the ones open (the Mac is going to sleep: the peer
// learns at once that this device is gone instead of waiting for its own timeout). It waits a moment for the closes to
// reach the wire. ResumeForwards ends it.
func (n *Node) SuspendForwards() { n.fwd.suspend() }

// ResumeForwards lets the forwards take connections again.
func (n *Node) ResumeForwards() { n.fwd.resume() }

func (fw *forwarder) set(fs []Forward) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.desired = append([]Forward(nil), fs...)
	return fw.reconcileLocked()
}

// attach opens the desired listeners; called by Node.Start once the tsnet server exists.
func (fw *forwarder) attach() error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.stopped = false
	return fw.reconcileLocked()
}

func (fw *forwarder) reconcileLocked() error {
	srv := fw.n.srv.Load()
	if srv == nil || fw.stopped {
		return nil
	}
	want := map[uint16]Forward{}
	for _, f := range fw.desired {
		want[f.Port] = f
	}
	for port, l := range fw.running {
		if f, ok := want[port]; ok && sameForward(f, l.f) {
			continue
		}
		_ = l.ln.Close()
		delete(fw.running, port)
		for c := range fw.active {
			if c.port() == port {
				c.close()
			}
		}
	}
	var errs []error
	for _, f := range fw.desired {
		if _, ok := fw.running[f.Port]; ok {
			continue
		}
		ln, err := srv.Listen("tcp", fmt.Sprintf(":%d", f.Port))
		if err != nil {
			errs = append(errs, fmt.Errorf("forward: port %d: %w", f.Port, err))
			continue
		}
		l := &listening{f: f, ln: ln}
		fw.running[f.Port] = l
		go fw.accept(l)
	}
	return errors.Join(errs...)
}

func sameForward(a, b Forward) bool {
	if a.Port != b.Port || a.Target != b.Target || len(a.Allow) != len(b.Allow) {
		return false
	}
	for i := range a.Allow {
		if a.Allow[i] != b.Allow[i] {
			return false
		}
	}
	return true
}

func (fw *forwarder) accept(l *listening) {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		fw.mu.Lock()
		stopped := fw.stopped
		if !stopped {
			fw.handlers.Add(1)
		}
		fw.mu.Unlock()
		if stopped {
			_ = c.Close()
			continue
		}
		go func() {
			defer fw.handlers.Done()
			fw.handle(l, c)
		}()
	}
}

// peerAddr is the remote tailnet address of an accepted connection.
func peerAddr(c net.Conn) netip.Addr {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

// forwardDialTimeout bounds the connect to the loopback target.
var forwardDialTimeout = 5 * time.Second

// whoIsTimeout bounds the node's answer about the peer.
var whoIsTimeout = 3 * time.Second

func (fw *forwarder) handle(l *listening, peer net.Conn) {
	f := l.f
	start := time.Now()
	ev := ForwardEvent{Remote: peerAddr(peer), Port: f.Port}
	finish := func(result string) {
		ev.Result, ev.Duration = result, time.Since(start)
		if log := fw.n.cfg.ForwardLog; log != nil {
			log(ev)
		}
	}
	info := fw.n.whoIs(ev.Remote)
	if info != nil {
		ev.Peer = info.Name
	}
	if !Allowed(f.Allow, ev.Remote, info) {
		_ = peer.Close()
		finish(ForwardDenied)
		return
	}
	in := &inbound{peer: peer}
	fw.mu.Lock()
	if fw.suspended || fw.stopped {
		fw.mu.Unlock()
		_ = peer.Close()
		finish(ForwardAsleep)
		return
	}
	// The forward may have been removed or tightened while the node was being asked who this is: the connection is judged by
	// what is configured now, not by what was when it arrived.
	if fw.running[f.Port] != l {
		fw.mu.Unlock()
		_ = peer.Close()
		finish(ForwardCut)
		return
	}
	fw.active[in] = struct{}{}
	fw.mu.Unlock()
	defer func() {
		fw.mu.Lock()
		delete(fw.active, in)
		fw.mu.Unlock()
	}()

	d := net.Dialer{Timeout: forwardDialTimeout}
	target, err := d.Dial("tcp", f.Target.String())
	if err != nil {
		_ = peer.Close()
		finish(ForwardDialFailed)
		return
	}
	// A suspend, a removal or a stop that ran while the dial was in flight has closed the peer side already: the target is closed
	// at once instead of being published.
	if !in.publish(target) {
		finish(ForwardCut)
		return
	}

	var up, down atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); up.Store(pipe(target, peer)) }()
	go func() { defer wg.Done(); down.Store(pipe(peer, target)) }()
	wg.Wait()
	cutOutside := in.wasClosedFromOutside() // before our own close below
	in.close()
	ev.FromPeer, ev.ToPeer = up.Load(), down.Load()
	if cutOutside {
		finish(ForwardCut)
		return
	}
	finish(ForwardOK)
}

// pipe copies src to dst and then ends the write side of dst, so the other direction can finish; it returns the bytes copied.
func pipe(dst, src net.Conn) int64 {
	n, _ := io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
	return n
}

func (in *inbound) port() uint16 {
	ap, err := netip.ParseAddrPort(in.peer.LocalAddr().String())
	if err != nil {
		return 0
	}
	return ap.Port()
}

// close ends both sides; a target published later is closed by publish.
func (in *inbound) close() {
	in.mu.Lock()
	in.closed = true
	target := in.target
	in.mu.Unlock()
	_ = in.peer.Close()
	if target != nil {
		_ = target.Close()
	}
}

// publish makes target the connection's far side; false (and target closed) when the connection was closed meanwhile.
func (in *inbound) publish(target net.Conn) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.closed {
		_ = target.Close()
		return false
	}
	in.target = target
	return true
}

// wasClosedFromOutside: close was called by a suspend, a removal or a stop (the handler's own close comes after this check).
func (in *inbound) wasClosedFromOutside() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.closed
}

// whoIs asks the node who owns a tailnet address; nil when it cannot tell.
func (n *Node) whoIs(remote netip.Addr) *PeerInfo {
	lc := n.lc.Load()
	if lc == nil || !remote.IsValid() {
		return nil
	}
	ctx, cancel := context.WithTimeout(n.ctx, whoIsTimeout)
	defer cancel()
	resp, err := lc.WhoIs(ctx, remote.String())
	if err != nil || resp == nil || resp.Node == nil {
		return nil
	}
	info := &PeerInfo{Tags: append([]string(nil), resp.Node.Tags...)}
	if label, _, _ := strings.Cut(strings.TrimSuffix(resp.Node.Name, "."), "."); label != "" {
		info.Name = label
	}
	for _, p := range resp.Node.Addresses {
		info.Addrs = append(info.Addrs, p.Addr())
	}
	return info
}

func (fw *forwarder) suspend() {
	fw.mu.Lock()
	fw.suspended = true
	conns := make([]*inbound, 0, len(fw.active))
	for c := range fw.active {
		c.cutBySuspend = true
		conns = append(conns, c)
	}
	fw.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
	if len(conns) == 0 {
		return
	}
	// The closes are packets the node has still to send; the system sleeps as soon as the caller returns.
	done := make(chan struct{})
	go func() { fw.handlers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(suspendDrain):
	}
	time.Sleep(suspendFlush)
}

// suspendDrain bounds the wait for the handlers to end after a suspend; suspendFlush is the pause that lets the node put the
// resulting packets on the wire.
var (
	suspendDrain = 500 * time.Millisecond
	suspendFlush = 150 * time.Millisecond
)

func (fw *forwarder) resume() {
	fw.mu.Lock()
	fw.suspended = false
	fw.mu.Unlock()
}

// ForwardsSuspended reports whether the forwards are suspended.
func (n *Node) ForwardsSuspended() bool {
	n.fwd.mu.Lock()
	defer n.fwd.mu.Unlock()
	return n.fwd.suspended
}

// stop closes every listener and connection for good (the node is closing).
func (fw *forwarder) stop() {
	fw.mu.Lock()
	fw.stopped = true
	for port, l := range fw.running {
		_ = l.ln.Close()
		delete(fw.running, port)
	}
	conns := make([]*inbound, 0, len(fw.active))
	for c := range fw.active {
		conns = append(conns, c)
	}
	fw.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
	fw.handlers.Wait()
}

// ForwardState is whether one configured forward is open on the tailnet.
type ForwardState struct {
	Port      uint16
	Listening bool
}

// ForwardStates lists the configured forwards in port order. A forward that is not listening while the node runs could not
// open its port (taken by something else on this node).
func (n *Node) ForwardStates() []ForwardState {
	fw := &n.fwd
	fw.mu.Lock()
	defer fw.mu.Unlock()
	out := make([]ForwardState, 0, len(fw.desired))
	for _, f := range fw.desired {
		_, ok := fw.running[f.Port]
		out = append(out, ForwardState{Port: f.Port, Listening: ok})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}
