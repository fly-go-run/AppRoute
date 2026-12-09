package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
)

// This file and direct.go are the only places in the engine that open sockets (a source scan, TestOnlyTheDialerOpensSockets,
// keeps it so): DIRECT opens the sockets of the apps' flows (direct.go, through the sockets below); the dialer opens the
// connections of a node to its own server, and the engine's plain exchanges with a resolver. The strict-mode rule hangs
// on that: whatever an app's destination dials, it dials through DIRECT's refusal first.

// sockets is what the exits open sockets with. The production value is netSockets; the strict-refusal tests count the calls
// of a fake one, so "zero dials" is a fact they can assert.
type sockets interface {
	// dial connects to the first of addrs that answers; the attempts run concurrently (see raceDial).
	dial(ctx context.Context, addrs []netip.AddrPort, pref familyPref) (net.Conn, error)
	// listen opens an unconnected UDP socket on the wildcard address; network is "udp4", "udp6" or "udp".
	listen(ctx context.Context, network string) (net.PacketConn, error)
}

// familyPref says which address family goes first when a name has both.
type familyPref uint8

const (
	preferNone familyPref = iota // every address at once, whatever its family
	prefer4
	prefer6
)

const (
	// otherFamilyDelay is the head start of the preferred family when one is asked for: the other one is tried at once if
	// all the preferred attempts failed, else after this long.
	otherFamilyDelay = 300 * time.Millisecond
	// dialWindow bounds the attempts in flight for one dial: a name with dozens of addresses must not open dozens of
	// sockets. A failed attempt gives its place to the next address.
	dialWindow = 6
	// maxAddrs bounds how many addresses of a name are tried at all.
	maxAddrs = 16
)

// netSockets is the production sockets. iface, when set, binds every socket to that interface (a node's interface-name).
type netSockets struct {
	iface string
}

var plainSockets = &netSockets{}

// outboundMark, when non-zero on Linux, is applied as SO_MARK to every outbound socket the engine opens
// (nodes, DIRECT, maintenance downloads, and DNS upstreams) so nftables TPROXY rules never re-intercept them.
var outboundMark atomic.Int32

// SetOutboundMark sets the SO_MARK applied to all outbound sockets on Linux (0 disables).
func SetOutboundMark(mark int) { outboundMark.Store(int32(mark)) }

// OutboundMark returns the configured outbound SO_MARK.
func OutboundMark() int { return int(outboundMark.Load()) }

// defaultOutboundInterface, when non-empty (e.g. on iOS NEPacketTunnelProvider where NWPathMonitor reports the
// active physical interface such as "en0" or "pdp_ip0"), binds every unbound outbound socket via IP_BOUND_IF /
// IPV6_BOUND_IF so core traffic never loops back into the packet tunnel.
var (
	defaultOutboundInterface atomic.Pointer[string]
	cachedIfIndex            atomic.Pointer[cachedIfaceEntry]
)

type cachedIfaceEntry struct {
	name  string
	index int
	until int64 // unix nanos
}

// SetDefaultOutboundInterface sets the default physical interface name for outbound sockets (empty disables).
func SetDefaultOutboundInterface(ifName string) {
	ifName = strings.TrimSpace(ifName)
	cachedIfIndex.Store(nil)
	if ifName == "" {
		defaultOutboundInterface.Store(nil)
		return
	}
	defaultOutboundInterface.Store(&ifName)
	if ifc, err := net.InterfaceByName(ifName); err == nil {
		cachedIfIndex.Store(&cachedIfaceEntry{
			name:  ifName,
			index: ifc.Index,
			until: time.Now().Add(5 * time.Second).UnixNano(),
		})
	}
}

// DefaultOutboundInterface returns the current default outbound interface name, or empty if unset.
func DefaultOutboundInterface() string {
	if p := defaultOutboundInterface.Load(); p != nil {
		return *p
	}
	return ""
}

// tcpKeepAliveIdleNanos overrides tcpKeepAlive.Idle when positive (mobile builds raise this to reduce cellular wakeups).
var tcpKeepAliveIdleNanos atomic.Int64

// SetTCPKeepAliveIdle sets the TCP keepalive idle duration for subsequent dials (<= 0 restores the 60s default).
func SetTCPKeepAliveIdle(d time.Duration) {
	if d <= 0 {
		tcpKeepAliveIdleNanos.Store(0)
		return
	}
	tcpKeepAliveIdleNanos.Store(int64(d))
}

func currentTCPKeepAlive() net.KeepAliveConfig {
	ka := tcpKeepAlive
	if ns := tcpKeepAliveIdleNanos.Load(); ns > 0 {
		ka.Idle = time.Duration(ns)
	}
	return ka
}

// dialPlain is one connection by the system's means to an address "host:port" or "ip:port": the exchange of a DNS
// forwarder with the resolver an app chose. Not a node's and not an app's flow.
func dialPlain(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	mark := OutboundMark()
	if iface := DefaultOutboundInterface(); iface != "" {
		if idx, err := interfaceIndex(iface); err == nil {
			d.ControlContext = bindControl(iface, idx, mark)
		} else if mark != 0 {
			d.ControlContext = func(_ context.Context, _, _ string, c syscall.RawConn) error {
				return applyOutboundMark(c, mark)
			}
		}
	} else if mark != 0 {
		d.ControlContext = func(_ context.Context, _, _ string, c syscall.RawConn) error {
			return applyOutboundMark(c, mark)
		}
	}
	return d.DialContext(ctx, network, address)
}

func (s *netSockets) dial(ctx context.Context, addrs []netip.AddrPort, pref familyPref) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no address to dial")
	}
	attempts := schedule(addrs, pref)
	if len(attempts) == 1 {
		return s.dialOne(ctx, attempts[0].ap)
	}
	return raceDial(ctx, attempts, dialWindow, s.dialOne)
}

// tcpKeepAlive is the keepalive of every outgoing TCP socket (nodes and DIRECT): probing starts after 60 s without
// traffic, every 2 s, and the connection ends after 3 unanswered probes (about 66 s). The values Surge for Mac sets on
// its outgoing sockets (2026-10-11 review, docs/research/2026-10-11-stalled-connections.md); Go's default (15 s, 15 s, 9 probes)
// took about 150 s. Only an idle connection is probed: a stalled one with unacknowledged data is left to TCP itself.
var tcpKeepAlive = net.KeepAliveConfig{Enable: true, Idle: 60 * time.Second, Interval: 2 * time.Second, Count: 3}

func (s *netSockets) dialOne(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{KeepAliveConfig: currentTCPKeepAlive()}
	network := "tcp4"
	if ap.Addr().Is6() {
		network = "tcp6"
	}
	mark := OutboundMark()
	if s.iface != "" {
		idx, err := interfaceIndex(s.iface)
		if err != nil {
			return nil, err
		}
		d.ControlContext = bindControl(s.iface, idx, mark)
	} else if defIface := DefaultOutboundInterface(); defIface != "" {
		if idx, err := interfaceIndex(defIface); err == nil {
			d.ControlContext = bindControl(defIface, idx, mark)
		} else if mark != 0 {
			d.ControlContext = func(_ context.Context, _, _ string, c syscall.RawConn) error {
				return applyOutboundMark(c, mark)
			}
		}
	} else if mark != 0 {
		d.ControlContext = func(_ context.Context, _, _ string, c syscall.RawConn) error {
			return applyOutboundMark(c, mark)
		}
	}
	return d.DialContext(ctx, network, ap.String())
}

func (s *netSockets) listen(ctx context.Context, network string) (net.PacketConn, error) {
	var lc net.ListenConfig
	mark := OutboundMark()
	if s.iface != "" {
		idx, err := interfaceIndex(s.iface)
		if err != nil {
			return nil, err
		}
		// Unconditionally: the address is the wildcard one (not global unicast, which bindControl would skip for a dial's
		// destination), and the socket's family decides which option binds it.
		lc.Control = func(network, _ string, c syscall.RawConn) error {
			if err := applyOutboundMark(c, mark); err != nil {
				return err
			}
			return bindSocket(s.iface, idx, network, c)
		}
	} else if defIface := DefaultOutboundInterface(); defIface != "" {
		if idx, err := interfaceIndex(defIface); err == nil {
			lc.Control = func(network, _ string, c syscall.RawConn) error {
				if err := applyOutboundMark(c, mark); err != nil {
					return err
				}
				return bindSocket(defIface, idx, network, c)
			}
		} else if mark != 0 {
			lc.Control = func(_, _ string, c syscall.RawConn) error {
				return applyOutboundMark(c, mark)
			}
		}
	} else if mark != 0 {
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			return applyOutboundMark(c, mark)
		}
	}
	return lc.ListenPacket(ctx, network, "")
}

func interfaceIndex(name string) (int, error) {
	now := time.Now().UnixNano()
	if c := cachedIfIndex.Load(); c != nil && c.name == name && now < c.until {
		return c.index, nil
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("interface %q: %w", name, err)
	}
	cachedIfIndex.Store(&cachedIfaceEntry{
		name:  name,
		index: ifc.Index,
		until: now + int64(5*time.Second),
	})
	return ifc.Index, nil
}

// bindControl pins a socket to an interface (IP_BOUND_IF / IPV6_BOUND_IF on Darwin, SO_BINDTODEVICE on Linux) and applies
// any configured outbound SO_MARK. A destination that is not a global unicast address (loopback, link-local, multicast) skips
// interface binding: the kernel refuses to bind those to a physical interface, and they never leave it anyway.
func bindControl(iface string, idx int, mark int) func(ctx context.Context, network, address string, c syscall.RawConn) error {
	return func(_ context.Context, network, address string, c syscall.RawConn) error {
		if err := applyOutboundMark(c, mark); err != nil {
			return err
		}
		if ap, err := netip.ParseAddrPort(address); err == nil && !ap.Addr().IsGlobalUnicast() {
			return nil
		}
		return bindSocket(iface, idx, network, c)
	}
}

// attempt is one address to try and how long to hold it back.
type attempt struct {
	ap    netip.AddrPort
	after time.Duration
}

// schedule orders the addresses of a dial: the families alternate, starting with the family of the first address (the
// resolver's own order is the best guess of what answers), or with the preferred family; with a preference, the other family
// waits otherFamilyDelay. Duplicates go, and so does everything past maxAddrs.
func schedule(addrs []netip.AddrPort, pref familyPref) []attempt {
	var v4, v6 []netip.AddrPort
	seen := make(map[netip.AddrPort]bool, len(addrs))
	for _, ap := range addrs {
		if seen[ap] {
			continue
		}
		seen[ap] = true
		if ap.Addr().Is4() {
			v4 = append(v4, ap)
		} else {
			v6 = append(v6, ap)
		}
	}
	first4 := len(v6) == 0 || (len(v4) > 0 && addrs[0].Addr().Is4())
	switch pref {
	case prefer4:
		first4 = len(v4) > 0
	case prefer6:
		first4 = len(v6) == 0
	}
	a, b := v4, v6
	if !first4 {
		a, b = v6, v4
	}
	out := make([]attempt, 0, min(len(v4)+len(v6), maxAddrs))
	for i := 0; (i < len(a) || i < len(b)) && len(out) < maxAddrs; i++ {
		if i < len(a) {
			out = append(out, attempt{ap: a[i]})
		}
		if i < len(b) && len(out) < maxAddrs {
			x := attempt{ap: b[i]}
			if pref != preferNone {
				x.after = otherFamilyDelay
			}
			out = append(out, x)
		}
	}
	return out
}

// raceDial dials the attempts concurrently and returns the first connection that opens; the others are cancelled, and a
// connection that opens too late is closed. At most window are in flight; an attempt with a delay waits for it unless every
// attempt started before it has failed. When all fail, the errors are joined.
func raceDial(ctx context.Context, attempts []attempt, window int, dialOne func(context.Context, netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(attempts)) // buffered: a finished attempt never waits for a reader
	var (
		next, inflight, done int
		errs                 []error
		timer                *time.Timer
		timerC               <-chan time.Time
	)
	t0 := time.Now()
	launch := func() {
		for next < len(attempts) && inflight < window {
			wait := attempts[next].after - time.Since(t0)
			if wait > 0 && inflight > 0 {
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					timer.Reset(wait)
				}
				timerC = timer.C
				return
			}
			ap := attempts[next].ap
			next++
			inflight++
			go func() {
				c, err := dialOne(ctx, ap)
				results <- result{c, err}
			}()
		}
		timerC = nil
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	launch()
	for done < next || next < len(attempts) {
		select {
		case r := <-results:
			inflight--
			done++
			if r.err == nil {
				// Whatever is still running is cancelled by the deferred cancel; a late success is closed.
				if rest := next - done; rest > 0 {
					go func() {
						for ; rest > 0; rest-- {
							if late := <-results; late.conn != nil {
								_ = late.conn.Close()
							}
						}
					}()
				}
				return r.conn, nil
			}
			errs = append(errs, r.err)
			launch()
		case <-timerC:
			launch()
		}
	}
	return nil, errors.Join(errs...)
}

// serverDialer is how a node reaches its own server (the dialer V2's outbounds are given): the server name is resolved by the
// bootstrap resolver, the addresses are dialled concurrently, and the sockets are bound to the node's interface.
type serverDialer struct {
	s       sockets
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	pref    familyPref
}

// dialTCP connects to "host:port".
func (n serverDialer) dialTCP(ctx context.Context, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q", portText)
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = n.resolve(ctx, host); err != nil {
		return nil, fmt.Errorf("dns resolve failed: %w", err)
	}
	addrs := make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, netip.AddrPortFrom(unmapKeepZone(ip), uint16(port)))
	}
	return n.s.dial(ctx, addrs, n.pref)
}

// listenPacket opens the UDP socket for talking to server.
func (n serverDialer) listenPacket(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
	network := "udp4"
	if server.Addr().Unmap().Is6() {
		network = "udp6"
	}
	return n.s.listen(ctx, network)
}

func unmapKeepZone(ip netip.Addr) netip.Addr {
	if ip.Is4In6() {
		return ip.Unmap()
	}
	return ip
}

// resolveNodeServer is how a node's server is found: the proxy-server (bootstrap) resolver, the node's IP version
// preference, IPv4 first unless IPv6 is preferred.
func resolveNodeServer(ctx context.Context, host string, prefer dnsPreference) ([]netip.Addr, error) {
	var ips []netip.Addr
	var err error
	switch prefer {
	case dnsV4:
		ips, err = lookupNative(ctx, "bootstrap", host, V2D.V4)
	case dnsV6:
		ips, err = lookupNative(ctx, "bootstrap", host, V2D.V6)
	default:
		ips, err = lookupNative(ctx, "bootstrap", host, V2D.Any)
	}
	if err != nil {
		return nil, err
	}
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	if prefer == dnsPrefer6 {
		return append(v6, v4...), nil
	}
	return append(v4, v6...), nil
}

// A first-start download has no published exits yet. It uses the system resolver
// and the same bounded multi-address socket dialer as the other native roles.
func dialMaintenanceDirect(ctx context.Context, address string) (net.Conn, error) {
	return (serverDialer{s: plainSockets, resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}}).dialTCP(ctx, address)
}
