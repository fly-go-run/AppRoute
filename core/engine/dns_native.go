package engine

import (
	"context"
	"errors"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var systemDNS struct {
	mu         sync.Mutex
	path, port string
	servers    []string
}
var dnsDial V2D.DialFunc

// SetSystemDNSServers overrides the system resolver list (used on iOS where /etc/resolv.conf is unavailable).
// Accepts bare IPs or host:port strings. Pass nil or empty to restore /etc/resolv.conf discovery.
func SetSystemDNSServers(servers []string) {
	cleaned := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, raw := range servers {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var entry string
		if host, port, err := net.SplitHostPort(raw); err == nil {
			if ip, err := netip.ParseAddr(host); err == nil {
				u := ip.Unmap()
				if port == "" || port == "53" {
					entry = u.String()
				} else {
					entry = net.JoinHostPort(u.String(), port)
				}
			}
		} else if ip, err := netip.ParseAddr(raw); err == nil {
			entry = ip.Unmap().String()
		}
		if entry != "" {
			if _, dup := seen[entry]; !dup {
				seen[entry] = struct{}{}
				cleaned = append(cleaned, entry)
			}
		}
	}
	systemDNS.mu.Lock()
	changed := len(systemDNS.servers) != len(cleaned)
	if !changed {
		for i := range cleaned {
			if systemDNS.servers[i] != cleaned[i] {
				changed = true
				break
			}
		}
	}
	systemDNS.servers = cleaned
	systemDNS.mu.Unlock()
	if changed && running.Load() {
		resetNativeDNS()
	}
}

func systemDNSSource() ([]string, string, error) {
	systemDNS.mu.Lock()
	path, port := systemDNS.path, systemDNS.port
	override := append([]string(nil), systemDNS.servers...)
	systemDNS.mu.Unlock()
	if len(override) > 0 {
		return override, "53", nil
	}
	if path == "" {
		path, port = "/etc/resolv.conf", "53"
	}
	return V2D.ResolvConf(path, port)()
}

// dnsConfig is what the resolvers are built from. Direct and Node fall back to Main when empty; a Policy sends the names
// its pattern matches (`+.example.com`, `*.example.com` or a full name) to its own servers.
type dnsConfig struct {
	Main, Direct, Bootstrap, Node []V2D.Server
	Policy                        []dnsPolicy
}

type dnsPolicy struct {
	Pattern string
	Servers []V2D.Server
}

// Tests replace only the configured endpoints before any resolver is constructed.
var prepareDNSTestHook func(*dnsConfig)

type dnsSet struct {
	plain, direct, bootstrap *V2D.Resolver
	// domestic is the Main servers without the policy: DIRECT's second lookup for Apple names (DNS6).
	domestic *V2D.Resolver
	names    *nameTables
}

func (s *dnsSet) all() []*V2D.Resolver {
	return []*V2D.Resolver{s.plain, s.direct, s.bootstrap, s.domestic}
}
func (s *dnsSet) clear() {
	for _, r := range s.all() {
		r.ClearCache()
	}
}
func (s *dnsSet) reset() {
	// Reset first: a lookup that was in flight is not cached once the generation changed, so nothing stale can land after the clear.
	for _, r := range s.all() {
		r.Reset()
	}
	s.clear()
}
func (s *dnsSet) close() {
	for _, r := range s.all() {
		r.Close()
	}
}
func currentDNSSet() *dnsSet {
	if s := cur.Load(); s != nil {
		return s.dns
	}
	return nil
}

var clearNativeDNS = func() {
	if s := currentDNSSet(); s != nil {
		s.clear()
	}
	resetDoHResolvers()
}
var resetNativeDNS = func() {
	if s := currentDNSSet(); s != nil {
		s.reset()
	}
	resetDoHResolvers()
}

// nativeDNSConfig is the resolvers' configuration: non-rate-limited domestic UDP servers for public/domestic lookups, the
// system's for DIRECT, UDP IP literals for bootstrap, and the system's resolvers for the profile's systemDNSDomains.
func nativeDNSConfig(ns nodeSet) dnsConfig {
	plain := func(ip string) V2D.Server { return V2D.Server{Kind: V2D.UDP, Addr: net.JoinHostPort(ip, "53")} }
	system := V2D.Server{Kind: V2D.System}
	c := dnsConfig{
		Main:      []V2D.Server{plain("119.29.29.29"), plain("180.76.76.76")},
		Direct:    []V2D.Server{system},
		Bootstrap: []V2D.Server{plain("119.29.29.29"), plain("180.76.76.76")},
	}
	seen := map[string]bool{}
	for _, d := range ns.dnsDomains {
		if !seen[d] {
			seen[d] = true
			c.Policy = append(c.Policy, dnsPolicy{Pattern: d, Servers: []V2D.Server{system}})
		}
	}
	return c
}

// nativeDNSConfigFor builds dnsConfig from ns and router-level overrides in o.
// When o.DirectDNS is empty and !o.DisableSystemDNS, it matches nativeDNSConfig(ns) identically.
func nativeDNSConfigFor(ns nodeSet, o Options) dnsConfig {
	c := nativeDNSConfig(ns)
	if len(o.DirectDNS) > 0 {
		var servers []V2D.Server
		for _, raw := range o.DirectDNS {
			addr := strings.TrimSpace(raw)
			if addr == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			servers = append(servers, V2D.Server{Kind: V2D.UDP, Addr: addr})
		}
		if len(servers) > 0 {
			c.Main = servers
			c.Bootstrap = servers
		}
	}
	if o.DisableSystemDNS {
		c.Direct = c.Main
		for i := range c.Policy {
			c.Policy[i].Servers = c.Main
		}
	}
	setConfiguredRemoteDoH(o.RemoteDoH)
	return c
}

var configuredRemoteDoH struct {
	mu      sync.RWMutex
	servers []V2D.Server
}

func setConfiguredRemoteDoH(urls []string) {
	var list []V2D.Server
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.HasPrefix(raw, "tcp://") {
			addr := strings.TrimPrefix(raw, "tcp://")
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			list = append(list, V2D.Server{Kind: V2D.TCP, Addr: addr})
			continue
		}
		list = append(list, V2D.Server{Kind: V2D.HTTPS, Addr: raw})
	}
	configuredRemoteDoH.mu.Lock()
	configuredRemoteDoH.servers = list
	configuredRemoteDoH.mu.Unlock()
}

func newDNSSetFromConfig(c dnsConfig) (*dnsSet, error) {
	if prepareDNSTestHook != nil {
		prepareDNSTestHook(&c)
	}
	main := c.Main
	if len(main) == 0 {
		return nil, V2D.ErrNoServers
	}
	direct := c.Direct
	if len(direct) == 0 {
		direct = main
	}
	boot := c.Bootstrap
	for _, s := range boot {
		if _, e := netip.ParseAddrPort(s.Addr); s.Kind != V2D.UDP || e != nil {
			return nil, errors.New("DNS bootstrap must be UDP IP literals")
		}
	}
	nodes := c.Node
	if len(nodes) == 0 {
		nodes = main
	}
	// The longest pattern first, then lexical: the first match wins.
	pols := slices.Clone(c.Policy)
	sort.Slice(pols, func(i, j int) bool {
		if len(pols[i].Pattern) != len(pols[j].Pattern) {
			return len(pols[i].Pattern) > len(pols[j].Pattern)
		}
		return pols[i].Pattern < pols[j].Pattern
	})
	var policy []V2D.Policy
	for _, pol := range pols {
		p := cleanName(pol.Pattern)
		policy = append(policy, V2D.Policy{Servers: pol.Servers, Match: func(h string) bool {
			if strings.HasPrefix(p, "+.") {
				s := p[2:]
				return h == s || strings.HasSuffix(h, "."+s)
			}
			if strings.HasPrefix(p, "*.") {
				return strings.HasSuffix(h, p[1:])
			}
			return h == p
		}})
	}
	dialFn := dnsDial
	if dialFn == nil {
		// dialPlain dynamically honors DefaultOutboundInterface() (iOS IP_BOUND_IF) and OutboundMark() (Linux SO_MARK),
		// degrading to a plain net.Dialer when neither is configured.
		dialFn = dialPlain
	}
	mk := func(role string, servers []V2D.Server, pol []V2D.Policy) *V2D.Resolver {
		return V2D.New(V2D.Options{
			Servers:        servers,
			Policy:         pol,
			Bootstrap:      boot,
			System:         systemDNSSource,
			SystemExchange: systemDNSExchange,
			Dial:           dialFn,
			Observe:        observeDNS(role),
		})
	}
	return &dnsSet{plain: mk("plain", main, policy), direct: mk("direct", direct, nil), bootstrap: mk("bootstrap", nodes, policy),
		domestic: mk("domestic", main, nil), names: newNames()}, nil
}

func lookupNative(ctx context.Context, role, host string, f V2D.Family) ([]netip.Addr, error) {
	if ip, e := netip.ParseAddr(host); e == nil {
		ip = ip.Unmap()
		if f == V2D.V4 && !ip.Is4() || f == V2D.V6 && !ip.Is6() {
			return nil, V2D.ErrNoAddress
		}
		return []netip.Addr{ip}, nil
	}
	s := cur.Load()
	if s == nil || s.dns == nil {
		return nil, V2D.ErrClosed
	}
	return s.lookup(ctx, role, host, f)
}
func (s *snapshot) lookup(ctx context.Context, role, host string, f V2D.Family) ([]netip.Addr, error) {
	if s.names != nil {
		if ips := s.names.Addresses(host); len(ips) > 0 {
			var out []netip.Addr
			for _, ip := range ips {
				if f == V2D.Any || f == V2D.V4 && ip.Is4() || f == V2D.V6 && ip.Is6() {
					out = append(out, ip)
				}
			}
			if len(out) == 0 {
				return nil, V2D.ErrNoAddress
			}
			return out, nil
		}
	}
	r := s.dns.plain
	switch role {
	case "direct":
		r = s.dns.direct
	case "bootstrap":
		r = s.dns.bootstrap
	case "domestic":
		r = s.dns.domestic
	}
	return r.LookupIP(ctx, host, f)
}

type snapshotResolver struct{ s *snapshot }

func (r snapshotResolver) Lookup(ctx context.Context, h string) (netip.Addr, error) {
	ips, e := r.s.lookup(ctx, "plain", h, V2D.Any)
	if e != nil {
		return netip.Addr{}, e
	}
	if len(ips) == 0 {
		return netip.Addr{}, V2D.ErrNoAddress
	}
	return ips[0], nil
}

var strictDoHServers = func() []V2D.Server {
	configuredRemoteDoH.mu.RLock()
	custom := configuredRemoteDoH.servers
	configuredRemoteDoH.mu.RUnlock()
	if len(custom) > 0 {
		return slices.Clone(custom)
	}
	return []V2D.Server{{Kind: V2D.HTTPS, Addr: "https://1.1.1.1/dns-query"}, {Kind: V2D.HTTPS, Addr: "https://8.8.8.8/dns-query"}}
}
var errStrictExit = errors.New("dns exit is not available")

type strictKey struct {
	node  V2X.Exit
	entry V2X.Exit
}

var strictPool struct {
	mu     sync.Mutex
	byExit map[strictKey]*V2D.Resolver
}

// A policy is resolved anew before every cache access. The concrete node and its
// concrete chain entry are the identity; reusing a name cannot reuse old answers.
func strictIdentity(s *snapshot, name string) (strictKey, error) {
	if s == nil {
		return strictKey{}, errStrictExit
	}
	x, ok := s.Exit(name)
	if !ok || x == nil {
		return strictKey{}, errStrictExit
	}
	x = exitTouching(x, V2X.TCP)
	if x == nil || x.Kind() != V2X.KindProxy {
		return strictKey{}, errStrictExit
	}
	k := strictKey{node: x}
	if n, ok := x.(*nodeExit); ok && n.def.DialerProxy != "" {
		en, ok := s.Exit(n.def.DialerProxy)
		if !ok || en == nil {
			return strictKey{}, errStrictExit
		}
		k.entry = exitTouching(en, V2X.TCP)
		if k.entry == nil || k.entry.Kind() != V2X.KindProxy {
			return strictKey{}, errStrictExit
		}
	}
	return k, nil
}
func strictResolver(name string) (*V2D.Resolver, error) { return strictResolverFor(cur.Load(), name) }
func strictResolverFor(s *snapshot, name string) (*V2D.Resolver, error) {
	k, e := strictIdentity(s, name)
	if e != nil {
		return nil, e
	}
	strictPool.mu.Lock()
	defer strictPool.mu.Unlock()
	if r := strictPool.byExit[k]; r != nil {
		return r, nil
	}
	servers := strictDoHServers()
	for _, srv := range servers {
		switch srv.Kind {
		case V2D.HTTPS:
			u, e := url.Parse(srv.Addr)
			if e != nil {
				return nil, errStrictExit
			}
			if _, e := netip.ParseAddr(u.Hostname()); e != nil {
				return nil, errStrictExit
			}
		case V2D.TCP:
			if _, e := netip.ParseAddrPort(srv.Addr); e != nil {
				return nil, errStrictExit
			}
		default:
			return nil, errStrictExit
		}
	}
	r := V2D.New(V2D.Options{Servers: servers, CacheSize: 1024, Timeout: 5 * time.Second, Observe: observeDNS("proxy"), Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		// A pooled connection cannot be newly opened for a removed/replaced identity.
		now, e := strictIdentity(cur.Load(), k.node.Name())
		if e != nil || now != k || network != "tcp" {
			return nil, errStrictExit
		}
		ap, e := netip.ParseAddrPort(address)
		if e != nil {
			return nil, errStrictExit
		}
		res, e := k.node.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{IP: ap.Addr().Unmap(), Port: ap.Port(), Strict: true}})
		return res.Conn, e
	}})
	if strictPool.byExit == nil {
		strictPool.byExit = map[strictKey]*V2D.Resolver{}
	}
	strictPool.byExit[k] = r
	return r, nil
}
func resetDoHResolvers() {
	strictPool.mu.Lock()
	old := strictPool.byExit
	strictPool.byExit = nil
	strictPool.mu.Unlock()
	for _, r := range old {
		r.Close()
	}
}
