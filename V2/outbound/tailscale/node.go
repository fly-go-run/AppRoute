// Package tailscale is AppRoute's built-in Tailscale: one tsnet node (upstream tailscale.com, a user-space WireGuard
// stack, no TUN, no system route) behind the V2 outbound interface, plus the status, login, logout and reconnect calls
// the app shows. Docs: docs/specs/V2-R7-tailscale.md.
//
// The one rule the package exists to keep: an app's flow that reaches this node leaves through the node's user-space
// stack or fails. tsnet's own Server.Dial, for an address that is not a peer, opens a plain system socket; this package
// never calls it (dial.go checks every destination first).
package tailscale

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// Errors a caller can test for.
var (
	// ErrNotTailnet: the destination is not in the tailnet. Nothing is dialled for it, not even through the system.
	ErrNotTailnet = errors.New("destination is not on the tailnet")
	// ErrNoPeer: the address is in the tailnet's range but no device of this tailnet has it.
	ErrNoPeer = errors.New("no device on the tailnet has this address")
	// ErrNotRunning: the node is not connected to a tailnet (not logged in, stopped, expired, not started, or still
	// starting after the grace time). The wrapped text names the state.
	ErrNotRunning = errors.New("tailscale is not connected")
)

// Timings. They are variables so tests can shorten them.
var (
	// startGrace is how long a dial waits for a node that is still starting (no state yet, or Starting) to reach
	// Running. A node that needs a login or is stopped does not wait at all.
	startGrace = 5 * time.Second
	// minPeerRefresh limits how often a miss in the peer set asks the node for its device list again.
	minPeerRefresh = time.Second
	// nameTimeout bounds one MagicDNS lookup done for a datagram.
	nameTimeout = 5 * time.Second
	// closeTimeout bounds tsnet's Close: it can wait forever on a queue nobody reads (see shortenLingering).
	closeTimeout = 30 * time.Second
)

// Config is what the engine passes in. No field is ever logged.
type Config struct {
	// Dir is the state directory (the node identity); it must be inside the extension's home.
	Dir      string
	Hostname string
	// ControlURL is empty for Tailscale's own control server.
	ControlURL string
	// AuthKey is optional; without it the node waits for a browser login.
	AuthKey   string
	Ephemeral bool
	// UserLog receives the node's own user-facing lines, DebugLog its backend lines; both after redaction. A nil
	// callback drops the lines. DebugEnabled, when set, is asked before a debug line is formatted at all.
	UserLog      func(line string)
	DebugLog     func(line string)
	DebugEnabled func() bool
	// ForwardLog receives one content-free record per inbound connection (inbound.go). A nil callback drops them.
	ForwardLog func(ForwardEvent)
	// Resolve answers the name lookups of the control client, DERP and STUN (the core's own resolver). Process-wide:
	// the first value given before a node starts is installed, a later node only swaps the function.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Node is one tailnet node. The tsnet server inside is created by Start, so a node that failed to start can start
// again, and a node that was never started costs nothing.
type Node struct {
	cfg Config

	life   sync.RWMutex // Start and Close hold it exclusively (tsnet: Close must not run with Start); ResetSession shares it
	srv    atomic.Pointer[tsnet.Server]
	lc     atomic.Pointer[local.Client]
	failed atomic.Bool
	closed atomic.Bool

	ctx       context.Context // ends with Close
	cancel    context.CancelFunc
	watchDone chan struct{} // closed when the IPN-bus watcher has returned

	live  liveState
	peers peerCache
	opens openWindow
	fwd   forwarder // inbound port forwards (inbound.go)
}

// ErrCloseTimeout: tsnet's shutdown did not finish. The node is closed for this package's purposes, but its engine may
// still be running; only a pathological number of open streams does this.
var ErrCloseTimeout = errors.New("tailscale: the node did not shut down")

var _ outbound.Outbound = (*Node)(nil)

// New does not touch the network, the disk or any process-wide setting.
func New(cfg Config) (*Node, error) {
	if cfg.Dir == "" {
		return nil, errors.New("tailscale: state directory required")
	}
	n := &Node{cfg: cfg}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	n.live.changed = make(chan struct{})
	n.fwd.init(n)
	return n, nil
}

// Start brings the node up and returns once tsnet is running, not once the node is connected: a node with a saved
// identity connects by itself, one without waits for Login (or starts the interactive login itself, as tsnet does).
// Safe to call more than once; a failed start is remembered until the next call, which tries again.
func (n *Node) Start() error {
	n.life.Lock()
	defer n.life.Unlock()
	if n.closed.Load() {
		return outbound.ErrClosed
	}
	if n.srv.Load() != nil {
		return nil
	}
	err := n.start()
	n.failed.Store(err != nil)
	return err
}

func (n *Node) start() error {
	if err := prepareStateDir(n.cfg.Dir); err != nil {
		return err
	}
	installProcessSettings(n.cfg.Dir, n.cfg.Resolve)

	redact := func(format string, a ...any) string { return Redact(fmt.Sprintf(format, a...), n.cfg.AuthKey) }
	srv := &tsnet.Server{
		Dir:        n.cfg.Dir,
		Hostname:   n.cfg.Hostname,
		AuthKey:    n.cfg.AuthKey,
		ControlURL: n.cfg.ControlURL,
		Ephemeral:  n.cfg.Ephemeral,
		// UserLogf carries the login link ("go to: https://...") by design; it only ever leaves here redacted.
		UserLogf: func(format string, a ...any) {
			if n.cfg.UserLog != nil {
				n.cfg.UserLog(redact(format, a...))
			}
		},
		Logf: func(format string, a ...any) {
			if n.cfg.DebugLog == nil || (n.cfg.DebugEnabled != nil && !n.cfg.DebugEnabled()) {
				return
			}
			n.cfg.DebugLog(redact(format, a...))
		},
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close() // tsnet: Close is how a failed start is cleaned up
		return err
	}
	tsnetClient, err := srv.LocalClient()
	if err != nil {
		_ = srv.Close()
		return err
	}
	// The local API is in memory. Without OmitAuth every request first looks for the macOS Tailscale app's credentials,
	// which runs lsof (tailscale.com/safesocket) once per request. A client of our own, so tsnet's shared one is not
	// written to while it may be in use.
	lc := &local.Client{Dial: tsnetClient.Dial, OmitAuth: true}
	shortenLingering(srv)
	// tsnet writes a logtail configuration (a private log ID) on every start. Logtail is compiled out of the shipped
	// build, so nothing ever reads it: do not leave it on disk.
	_ = os.Remove(filepath.Join(n.cfg.Dir, "tailscaled.log.conf"))
	n.live.reset()
	n.peers.clear()
	n.lc.Store(lc)
	n.srv.Store(srv)
	n.watchDone = make(chan struct{})
	go n.watch(lc, n.watchDone)
	if err := n.fwd.attach(); err != nil && n.cfg.UserLog != nil {
		n.cfg.UserLog(Redact(err.Error(), n.cfg.AuthKey))
	}
	return nil
}

// watch follows the IPN bus for the life of the node: the backend state and the pending login link. A lost watch is
// re-established.
func (n *Node) watch(lc *local.Client, done chan struct{}) {
	defer close(done)
	for {
		w, err := lc.WatchIPNBus(n.ctx, ipn.NotifyInitialState)
		if err == nil {
			for {
				note, err := w.Next()
				if err != nil {
					break
				}
				if n.live.observe(note) {
					go n.refreshPeers(true) // a node that just reached Running: learn its devices now
				}
			}
			_ = w.Close()
		}
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// Close ends the node for good; its identity stays in the state directory. It waits for tsnet to shut down, so a new
// node on the same directory can start right after.
func (n *Node) Close() error {
	n.closed.Store(true)
	n.cancel()
	n.life.Lock()
	defer n.life.Unlock()
	n.fwd.stop()
	srv := n.srv.Swap(nil)
	n.lc.Store(nil)
	n.peers.clear()
	if srv == nil {
		return nil
	}
	<-n.watchDone
	// tsnet's Close aborts every stream the user-space stack still has, and each abort queues a packet that nothing reads
	// any more; with some 500 of them it never returns (shortenLingering). Streams closed a moment ago still count, so
	// after a burst of them wait until the stack has forgotten them.
	if d := n.opens.settleDelay(); d > 0 {
		time.Sleep(d)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(closeTimeout):
		return ErrCloseTimeout
	}
}

// SupportsUDP: the node carries UDP.
func (n *Node) SupportsUDP() bool { return true }

// ResetSession is for a network change: the node's WireGuard sockets and endpoints belong to the old network, so they
// are re-opened and probed again. Nothing is logged out and no flow inside the stack is closed. Safe before Start and
// after Close.
func (n *Node) ResetSession() {
	n.life.RLock()
	defer n.life.RUnlock()
	if srv := n.srv.Load(); srv != nil && !n.closed.Load() {
		rebindAndRestun(srv)
	}
}

// State names the app shows (core/engine/tailscale.go maps the backend state to them).
const (
	StateStopped       = "stopped"
	StateNeedsLogin    = "needs-login"
	StateNeedsApproval = "needs-approval"
	StateStarting      = "starting"
	StateRunning       = "running"
	StateExpired       = "expired"
)

// Raw is one snapshot of the node, unmapped: the engine turns the backend state into the app's states and decides what
// leaves the core (the login link only in the status call, only while a login is pending).
type Raw struct {
	// Started: tsnet runs (the node exists). False before the first start and after Close.
	Started bool
	// Failed: the last start failed.
	Failed bool
	// BackendState is ipn.State's text: NoState, NeedsLogin, NeedsMachineAuth, Stopped, Starting, Running.
	BackendState string
	// AuthURL is the pending login URL, empty unless the node waits for a login. A one-time secret.
	AuthURL string
	// SelfExpired: the node key expired (the backend then asks for a login again).
	SelfExpired    bool
	Tailnet        string
	MagicDNSSuffix string
	HostName       string
	IPs            []string
	Peers          []PeerRaw
}

// PeerRaw is one device of the tailnet.
type PeerRaw struct {
	HostName string
	DNSName  string // FQDN with a trailing dot, empty when MagicDNS is off
	OS       string
	IPs      []string
	Online   bool
}

// Snapshot reports the node as it is. It never starts the node. The device list (withPeers) comes from the local
// API's status, and refreshes the set of addresses the dial check uses.
func (n *Node) Snapshot(ctx context.Context, withPeers bool) Raw {
	var raw Raw
	lc := n.lc.Load()
	if lc == nil {
		raw.Failed = n.failed.Load()
		return raw
	}
	raw.Started = true
	state, has, authURL := n.live.read()
	if has {
		raw.BackendState = state.String()
	}
	raw.AuthURL = authURL
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var st *ipnstate.Status
	var err error
	if withPeers {
		st, err = lc.Status(ctx)
	} else {
		st, err = lc.StatusWithoutPeers(ctx)
	}
	if err != nil {
		return raw
	}
	if withPeers {
		n.peers.store(peersOf(st))
	}
	if st.BackendState != "" {
		raw.BackendState = st.BackendState
	}
	// lc.Status reads LocalBackend.authURL directly under b.mu, whereas n.live can hold a stale link across resets
	// that emit no IPN-bus notification (such as LocalBackend.Start -> resetAuthURLLocked).
	if raw.BackendState == ipn.NeedsLogin.String() {
		raw.AuthURL = st.AuthURL
	} else {
		raw.AuthURL = ""
	}
	if st.Self != nil {
		// Control marks an expired key by the flag, or only by an expiry time that has passed.
		raw.SelfExpired = st.Self.Expired || (st.Self.KeyExpiry != nil && st.Self.KeyExpiry.Before(time.Now()))
		raw.HostName = st.Self.HostName
	}
	if st.CurrentTailnet != nil {
		raw.Tailnet, raw.MagicDNSSuffix = st.CurrentTailnet.Name, st.CurrentTailnet.MagicDNSSuffix
	}
	for _, ip := range st.TailscaleIPs {
		raw.IPs = append(raw.IPs, ip.String())
	}
	for _, p := range st.Peer {
		peer := PeerRaw{HostName: p.HostName, DNSName: p.DNSName, OS: p.OS, Online: p.Online}
		for _, ip := range p.TailscaleIPs {
			peer.IPs = append(peer.IPs, ip.String())
		}
		raw.Peers = append(raw.Peers, peer)
	}
	return raw
}

// localClient is the local API client of a started node; the actions never start one (the owner turns the node on).
func (n *Node) localClient() (*local.Client, error) {
	if n.closed.Load() {
		return nil, outbound.ErrClosed
	}
	lc := n.lc.Load()
	if lc == nil {
		return nil, fmt.Errorf("%w (not started)", ErrNotRunning)
	}
	return lc, nil
}

// ourPrefs are the preferences tsnet gives the backend when it starts. A logout resets the backend's preferences to the
// defaults (the device name of this Mac, Tailscale's own control server) and nothing puts ours back, so Login does,
// the way tsnet itself does at start.
func (n *Node) ourPrefs() *ipn.Prefs {
	p := ipn.NewPrefs()
	p.Hostname = n.cfg.Hostname
	p.WantRunning = true
	p.ControlURL = n.cfg.ControlURL
	if p.ControlURL == "" {
		p.ControlURL = ipn.DefaultControlURL
	}
	return p
}

func (n *Node) needsStart(ctx context.Context, lc *local.Client) bool {
	want := n.ourPrefs()
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return true
	}
	controlURL := prefs.ControlURL
	if controlURL == "" {
		controlURL = ipn.DefaultControlURL
	}
	return prefs.LoggedOut || !prefs.WantRunning || prefs.Hostname != want.Hostname || controlURL != want.ControlURL
}

// Login asks the backend for an interactive login, like `tailscale up`; the link arrives through Snapshot. A node that
// was logged out or stopped (or whose preferences were reset) is started with our preferences first; one that is already
// waiting for a login keeps its control client and pending link so completing that link brings the node up.
func (n *Node) Login(ctx context.Context) error {
	lc, err := n.localClient()
	if err != nil {
		return err
	}
	if n.needsStart(ctx, lc) {
		if err := lc.Start(ctx, ipn.Options{UpdatePrefs: n.ourPrefs()}); err != nil {
			return err
		}
		n.live.clearAuthURL()
	}
	return lc.StartLoginInteractive(ctx)
}

// Logout logs the node out of the tailnet: the node key is dropped at the control server and the next login registers
// the device again. (Close never does this.)
func (n *Node) Logout(ctx context.Context) error {
	lc, err := n.localClient()
	if err != nil {
		return err
	}
	if err := lc.Logout(ctx); err != nil {
		return err
	}
	n.live.clearAuthURL()
	// Our preferences again, before anything asks a control server for a login (the reset points at Tailscale's own).
	return lc.Start(ctx, ipn.Options{UpdatePrefs: n.ourPrefs()})
}

// Reconnect makes the node drop and re-establish its control and DERP connections.
func (n *Node) Reconnect(ctx context.Context) error {
	lc, err := n.localClient()
	if err != nil {
		return err
	}
	for _, want := range []bool{false, true} {
		if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: want}, WantRunningSet: true}); err != nil {
			return err
		}
	}
	return nil
}

// liveState is what the IPN-bus watch saw last: the backend state and the pending login link (a one-time secret: it
// leaves this package only through Snapshot, and is never logged).
type liveState struct {
	mu      sync.Mutex
	state   ipn.State
	has     bool
	authURL string
	changed chan struct{} // closed and replaced on every change, so waiters wake up
}

func (l *liveState) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.state, l.has, l.authURL = ipn.NoState, false, ""
	l.wake()
}

func (l *liveState) clearAuthURL() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.authURL = ""
	l.wake()
}

// wake releases everyone waiting for a change. l.mu must be held.
func (l *liveState) wake() {
	close(l.changed)
	l.changed = make(chan struct{})
}

// observe records a notification and reports whether the node just reached Running.
func (l *liveState) observe(n ipn.Notify) (nowRunning bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n.State != nil {
		nowRunning = *n.State == ipn.Running && (!l.has || l.state != ipn.Running)
		l.state, l.has = *n.State, true
		if *n.State != ipn.NeedsLogin {
			l.authURL = ""
		}
	}
	if n.BrowseToURL != nil {
		l.authURL = *n.BrowseToURL
	}
	if n.LoginFinished != nil {
		l.authURL = ""
	}
	l.wake()
	return nowRunning
}

func (l *liveState) read() (state ipn.State, has bool, authURL string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state, l.has, l.authURL
}

// get also returns the channel that closes at the next change.
func (l *liveState) get() (state ipn.State, has bool, changed <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state, l.has, l.changed
}

// requireRunning returns nil once the node is connected to a tailnet. A node that needs a login, a machine approval,
// is stopped or not started fails at once; one that is still starting is waited for (startGrace, ctx).
func (n *Node) requireRunning(ctx context.Context) error {
	var grace <-chan time.Time
	for {
		if n.closed.Load() {
			return outbound.ErrClosed
		}
		if n.srv.Load() == nil {
			return fmt.Errorf("%w (not started)", ErrNotRunning)
		}
		state, has, changed := n.live.get()
		if has {
			switch state {
			case ipn.Running:
				return nil
			case ipn.NeedsLogin, ipn.NeedsMachineAuth, ipn.Stopped, ipn.InUseOtherUser:
				return fmt.Errorf("%w (%s)", ErrNotRunning, state)
			}
		}
		if grace == nil {
			t := time.NewTimer(startGrace)
			defer t.Stop()
			grace = t.C
		}
		select {
		case <-changed:
		case <-grace:
			return fmt.Errorf("%w (%s)", ErrNotRunning, state)
		case <-ctx.Done():
			return ctx.Err()
		case <-n.ctx.Done():
			return outbound.ErrClosed
		}
	}
}
