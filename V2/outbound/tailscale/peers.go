package tailscale

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/ipn/ipnstate"
)

// The two ranges Tailscale hands out (core/engine/tailscale.go tailscaleRanges).
var tailnetRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

func inTailnet(a netip.Addr) bool {
	a = a.Unmap()
	if a.Zone() != "" {
		return false
	}
	for _, p := range tailnetRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// peerSet is the node's view of the tailnet: every address a device of it has (the full list, not the display list
// the app shows), and the MagicDNS suffix.
type peerSet struct {
	addrs  map[netip.Addr]struct{}
	suffix string // lower case, no dots at the ends; empty when MagicDNS is off
}

func (s *peerSet) has(a netip.Addr) bool {
	if s == nil {
		return false
	}
	_, ok := s.addrs[a.Unmap()]
	return ok
}

// peersOf reads the set from a status that includes the peers. The node's own addresses are left out: a dial to
// this device itself has nowhere to go.
func peersOf(st *ipnstate.Status) *peerSet {
	s := &peerSet{addrs: map[netip.Addr]struct{}{}}
	for _, p := range st.Peer {
		for _, ip := range p.TailscaleIPs {
			s.addrs[ip.Unmap()] = struct{}{}
		}
	}
	if st.CurrentTailnet != nil {
		s.suffix = strings.ToLower(strings.Trim(st.CurrentTailnet.MagicDNSSuffix, "."))
	}
	return s
}

// peerCache holds the current set. Lookups are one atomic load; the node asks for a new list when it reaches Running
// and when an address in the tailnet's range is not found (a device added since), at most once per minPeerRefresh.
type peerCache struct {
	set  atomic.Pointer[peerSet]
	mu   sync.Mutex // one refresh at a time
	last time.Time
}

func (c *peerCache) store(s *peerSet) { c.set.Store(s) }

func (c *peerCache) clear() {
	c.mu.Lock()
	c.set.Store(nil)
	c.last = time.Time{}
	c.mu.Unlock()
}

// refreshPeers reads the device list from the node. force skips the rate limit (a state change just happened).
func (n *Node) refreshPeers(force bool) {
	lc := n.lc.Load()
	if lc == nil {
		return
	}
	n.peers.mu.Lock()
	defer n.peers.mu.Unlock()
	if !force && time.Since(n.peers.last) < minPeerRefresh {
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	n.peers.last = time.Now()
	if err != nil {
		return
	}
	n.peers.set.Store(peersOf(st))
}

// knownPeer fails fast for an address no device has: without it the user-space stack would wait out the whole dial
// timeout for a packet that goes nowhere.
func (n *Node) knownPeer(ip netip.Addr) error {
	if n.peers.set.Load().has(ip) {
		return nil
	}
	n.refreshPeers(false)
	if n.peers.set.Load().has(ip) {
		return nil
	}
	return ErrNoPeer
}

// magicDNSSuffix is the tailnet's MagicDNS suffix ("" when MagicDNS is off or unknown).
func (n *Node) magicDNSSuffix() string {
	if s := n.peers.set.Load(); s != nil {
		return s.suffix
	}
	n.refreshPeers(false)
	if s := n.peers.set.Load(); s != nil {
		return s.suffix
	}
	return ""
}
