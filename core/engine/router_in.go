package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	D "github.com/miekg/dns"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// ServeTCPConn hands an already-accepted TCP connection (e.g. from Linux TPROXY or SOCKS5) directly to V2's dispatcher
// without going through macOS's Unix socketpair. src carries the real LAN client address so SRC-IP-CIDR rules apply;
// host, when non-empty (e.g. SOCKS5 domain target), sets the destination hostname directly, otherwise dst is used.
func ServeTCPConn(conn net.Conn, src netip.AddrPort, host string, dst netip.AddrPort, id Identity, flags Flags) error {
	return ServeTCPConnContext(context.Background(), conn, src, host, dst, id, flags)
}

// ServeTCPConnContext is ServeTCPConn bound to a caller cancellation context (e.g. iOS gVisor TUN stack context)
// so stopping the TUN stack immediately cancels in-flight TCP dials instead of waiting for directDialTimeout.
func ServeTCPConnContext(parent context.Context, conn net.Conn, src netip.AddrPort, host string, dst netip.AddrPort, id Identity, flags Flags) error {
	life := theRun.Load()
	if life == nil || !running.Load() {
		_ = conn.Close()
		return errors.New("core is not running")
	}
	if flags&FlagStrict != 0 && flags&FlagDirect != 0 {
		_ = conn.Close()
		return ErrStrictDirect
	}
	targetHost := host
	targetPort := dst.Port()
	if targetHost == "" {
		if !dst.IsValid() || targetPort == 0 {
			_ = conn.Close()
			return errors.New("missing destination")
		}
		targetHost = dst.Addr().Unmap().String()
	}
	if targetPort == 0 {
		_ = conn.Close()
		return errors.New("missing destination port")
	}
	if flags&FlagStrict == 0 && (isNodeBypassTarget(targetHost) || (dst.IsValid() && IsNodeBypassIP(dst.Addr().Unmap()))) {
		flags |= FlagDirect
	}
	meta := destinationMeta(targetHost, targetPort, id, flags)
	if host == "" && dst.IsValid() {
		// Preserve the client's original real destination IP as SystemAddr so non-HTTP/TLS ports
		// that recover a domain via NameMapping still have an IP fallback on DIRECT if DNS fails.
		if ip := dst.Addr().Unmap(); ip.IsValid() && !syntheticAddr(ip) {
			meta.SystemAddr = ip
		}
	}
	if src.IsValid() {
		meta.SrcIP = src.Addr().Unmap()
		meta.SrcPort = src.Port()
	}
	md := &flowMetadata{Network: "tcp", Meta: meta}
	st := &flowState{
		port:        meta.SrcPort,
		diagnostics: life.diagnostics.Load(),
		strict:      flags&FlagStrict != 0,
		md:          md,
		openHost:    md.OpenHost,
	}
	if md.IP.IsValid() {
		st.openIP = md.IP.String()
	}
	flowCtx := life.ctx
	var cancelFlow context.CancelFunc
	var stopParent func() bool
	if parent != nil && parent.Done() != nil {
		flowCtx, cancelFlow = context.WithCancel(life.ctx)
		stopParent = context.AfterFunc(parent, cancelFlow)
	}
	defer func() {
		if stopParent != nil {
			stopParent()
		}
		if cancelFlow != nil {
			cancelFlow()
		}
	}()
	st.pending = st.diagnostics.beginPendingTCP()
	serveV2(conn, md, st, flowCtx)
	st.finish()
	return nil
}

// ErrRouteUndecidable indicates PreviewRouteFromNoLookup hit a resolving IP rule (such as geoip-cn)
// without an IP on the flow and therefore refused to guess without network I/O.
var ErrRouteUndecidable = V2D.ErrUndecidable

// PreviewRouteFrom is PreviewRoute with an explicit source IP (for router-mode SRC-IP-CIDR rule preview).
func PreviewRouteFrom(srcIP netip.Addr, host string, port uint16, network string, flags Flags) (RoutePreview, error) {
	return previewRouteFrom(srcIP, host, port, network, flags, false)
}

// PreviewRouteFromNoLookup is a non-blocking variant of PreviewRouteFrom that never performs DNS lookups
// (suitable for the TUN packet ingress hot path, e.g. QUIC UDP/443 fast refusal). In-memory Fake-IP / reverse
// hostname restoration still runs without network I/O.
func PreviewRouteFromNoLookup(srcIP netip.Addr, host string, port uint16, network string, flags Flags) (RoutePreview, error) {
	return previewRouteFrom(srcIP, host, port, network, flags, true)
}

func previewRouteFrom(srcIP netip.Addr, host string, port uint16, network string, flags Flags, noLookup bool) (RoutePreview, error) {
	if !running.Load() {
		return RoutePreview{}, errors.New("core is not running")
	}
	if host == "" || port == 0 {
		return RoutePreview{}, errors.New("missing destination")
	}
	if flags&FlagStrict != 0 && flags&FlagDirect != 0 {
		return RoutePreview{}, ErrStrictDirect
	}
	if flags&FlagStrict == 0 && isNodeBypassTarget(host) {
		return RoutePreview{
			Rule:           "NodeBypass",
			Payload:        host,
			CandidateChain: []string{"DIRECT"},
			Outcome:        "direct",
			Mode:           "direct",
		}, nil
	}
	nw, en := V2R.TCP, V2X.TCP
	switch strings.ToLower(network) {
	case "tcp":
	case "udp":
		nw, en = V2R.UDP, V2X.UDP
	default:
		return RoutePreview{}, errors.New("network must be tcp or udp")
	}
	meta := destinationMeta(host, port, Identity{}, flags)
	if srcIP.IsValid() {
		meta.SrcIP = srcIP.Unmap()
	}
	if noLookup && meta.Host == "" && meta.IP.IsValid() {
		if names := liveNames(); names != nil {
			if restored, ok := names.HostByIP(meta.IP); ok && restored != "" {
				meta.Host = restored
				meta.OpenHost = restored
				if names.IsFake(meta.IP) {
					meta.IP = netip.Addr{}
				}
			}
		}
	}
	d, err := theV2Dispatcher().Decide(&V2D.Flow{Meta: meta, NoLookup: noLookup}, nw)
	if err != nil {
		return RoutePreview{}, err
	}
	out := RoutePreview{Rule: d.Rule.Type, Payload: d.Rule.Payload}
	if d.Exit != nil {
		out.CandidateChain = V2X.PredictChain(d.Exit, en)
	}
	out.Mode = modeOf(out.Rule, out.CandidateChain)
	switch {
	case d.NoUDP:
		out.Outcome = "udp-unsupported"
	default:
		switch V2X.Leaf(d.Exit, en).Kind() {
		case V2X.KindDirect:
			if d.Dest.Strict {
				out.Outcome = "strict-direct"
			} else {
				out.Outcome = "direct"
			}
		case V2X.KindReject:
			out.Outcome = "reject"
		default:
			if nw == V2R.UDP && port == udpQUICPort {
				out.Outcome = "quic-blocked"
			} else {
				out.Outcome = "proxy"
			}
		}
	}
	return out, nil
}

// routerUDPSessions tracks live RouterUDPSession instances so network-change events (closeUDPAssociations)
// and core shutdown close their upstream UDP associations cleanly.
var routerUDPSessions sync.Map

// RouterUDPSession wraps V2's UDP dispatcher session for transparent UDP sockets (e.g. Linux TPROXY and iOS gVisor TUN).
type RouterUDPSession struct {
	sess       *V2D.UDPSession
	cancel     context.CancelFunc
	stopMu     sync.Mutex
	closed     bool
	stopLife   func() bool
	stopParent func() bool
	once       sync.Once
}

// NewRouterUDPSession starts a V2 UDP session bound to a LAN client source address.
// Replies from remote peers are handed to deliver(origDst, payload).
// flags should reflect device-level policy only; per-destination strictness and node-bypass
// are evaluated individually for every destination inside V2's dispatcher via PrepareFlow.
func NewRouterUDPSession(parent context.Context, src, initialDst netip.AddrPort, id Identity, flags Flags, deliver func(origDst netip.AddrPort, payload []byte), touch func()) (*RouterUDPSession, error) {
	life := theRun.Load()
	if life == nil || !running.Load() {
		return nil, errors.New("core is not running")
	}
	if flags&FlagStrict != 0 && flags&FlagDirect != 0 {
		return nil, ErrStrictDirect
	}
	ctx, cancel := context.WithCancel(life.ctx)
	strict := flags&FlagStrict != 0
	srcIP := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	var srcPort uint16
	if src.IsValid() {
		srcIP = src.Addr().Unmap()
		srcPort = src.Port()
	}
	diag := life.diagnostics.Load()
	rs := &RouterUDPSession{cancel: cancel}
	obs := routerUDPObserver{
		ctx:      ctx,
		srcIP:    srcIP,
		strict:   strict,
		deliver:  deliver,
		inflight: new(atomic.Int32),
	}
	sess := theV2Dispatcher().NewUDPSession(V2D.UDPSessionOptions{
		Context:     ctx,
		InitialPeer: netip.AddrPortFrom(initialDst.Addr().Unmap(), initialDst.Port()),
		Diagnostic:  diag.udpObservation,
		MaxDest:     2048,
		Base: V2D.UDPMeta{
			SrcIP:       srcIP,
			SrcPort:     srcPort,
			InName:      inNameFor(strict),
			InUser:      id.User,
			Process:     id.Process,
			ProcessPath: id.ProcessPath,
			Strict:      strict,
			Direct:      flags&FlagDirect != 0,
		},
		Ext: func(fl *V2D.Flow) any {
			m := &fl.Meta
			md := &flowMetadata{Network: "udp", Meta: V2D.Meta{
				SrcIP: m.SrcIP, SrcPort: m.SrcPort, Port: m.Port, Zone: m.Zone,
				InName: m.InName, InUser: m.InUser, Strict: m.Strict,
				Process: m.Process, ProcessPath: m.ProcessPath, Direct: m.Direct,
			}}
			x := &v2Flow{flow: fl, md: md}
			x.sync()
			return x
		},
		Observer: obs,
		Deliver:  deliver,
		Touch: func() {
			if touch != nil {
				touch()
			}
		},
		Count: func(k V2D.DropKind, n int64) {
			diag.udpDrop(k, n)
			switch k {
			case V2D.DropRejected:
				udpDrops.rejected.Add(n)
			case V2D.DropNoRoute:
				udpDrops.noRoute.Add(n)
			case V2D.DropOversize:
				udpDrops.oversize.Add(n)
			case V2D.DropQueueFull:
				udpDrops.queueFull.Add(n)
			case V2D.DropWriteError:
				udpDrops.writeError.Add(n)
			case V2D.DropQUIC:
				udpDrops.quic.Add(n)
			}
		},
	})
	rs.sess = sess
	routerUDPSessions.Store(rs, struct{}{})
	stopLife := context.AfterFunc(life.ctx, rs.Close)
	var stopParent func() bool
	if parent != nil {
		stopParent = context.AfterFunc(parent, rs.Close)
	}
	rs.stopMu.Lock()
	if rs.closed {
		rs.stopMu.Unlock()
		stopLife()
		if stopParent != nil {
			stopParent()
		}
	} else {
		rs.stopLife = stopLife
		rs.stopParent = stopParent
		rs.stopMu.Unlock()
	}
	return rs, nil
}

// Send dispatches one UDP datagram from the client to dst through V2's rule/exit engine.
func (s *RouterUDPSession) Send(dst netip.AddrPort, payload []byte) {
	if s == nil || s.sess == nil {
		return
	}
	s.sess.Send(V2D.UDPAddr{IP: dst.Addr().Unmap(), Port: dst.Port()}, payload)
}

// Close tears down all upstream UDP associations for this client session.
func (s *RouterUDPSession) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		routerUDPSessions.Delete(s)
		s.stopMu.Lock()
		s.closed = true
		sl, sp := s.stopLife, s.stopParent
		s.stopLife, s.stopParent = nil, nil
		s.stopMu.Unlock()
		if sl != nil {
			sl()
		}
		if sp != nil {
			sp()
		}
		s.cancel()
		if s.sess != nil {
			s.sess.Close()
		}
	})
}

type routerUDPObserver struct {
	ctx      context.Context
	srcIP    netip.Addr
	strict   bool
	deliver  func(origDst netip.AddrPort, payload []byte)
	inflight *atomic.Int32
}

func (routerUDPObserver) RouteFailed(*V2D.Flow, V2D.UDPAddr, V2D.UDPRouteInfo, string, string) {}
func (routerUDPObserver) QUICBlocked(*V2D.Flow, V2D.UDPAddr, V2D.UDPRouteInfo)                 {}
func (o routerUDPObserver) Hijack(_ *V2D.Flow, _ V2D.UDPAddr, _ V2D.UDPRouteInfo, _ V2X.Exit) V2D.UDPQueryHandler {
	if o.deliver == nil {
		return nil
	}
	return func(dst V2D.UDPAddr, payload []byte) {
		var req D.Msg
		if err := req.Unpack(payload); err != nil {
			return
		}
		if o.inflight != nil {
			if o.inflight.Add(1) > dnsMaxInflight {
				o.inflight.Add(-1)
				return
			}
		}
		qctx, cancel := context.WithTimeout(o.ctx, 5*time.Second)
		go func() {
			defer cancel()
			if o.inflight != nil {
				defer o.inflight.Add(-1)
			}
			resp, _ := AnswerRouterDNS(qctx, &req, o.srcIP, RouterDNSOptions{
				FakeIP:         fakeIssuing.Load(),
				BlockHTTPSSVCB: true,
				FilterAAAA:     routerDNSFilterAAAA.Load(),
				CNIPSet:        "geoip-cn",
				Strict:         o.strict,
			})
			if resp == nil {
				return
			}
			resp.Truncate(dnsEDNSSize)
			if raw, err := resp.Pack(); err == nil {
				o.deliver(netip.AddrPortFrom(dst.Scoped(), dst.Port), raw)
			}
		}()
	}
}
func (routerUDPObserver) Associated(fl *V2D.Flow, _ V2D.UDPAddr, a *V2D.UDPAssoc) V2D.Tracker {
	flw := fl.Ext.(*v2Flow)
	flw.sync()
	md := flw.md.Clone()
	var local func() net.Addr
	if c, ok := a.Conn.(interface{ LocalAddr() net.Addr }); ok {
		local = c.LocalAddr
	}
	return theConns.Join(ConnInfo{
		Network: "udp", SrcPort: md.SrcPort, Host: md.Host, DstIP: md.IP, DstPort: md.Port,
		Rule: a.Rule.Type, RulePayload: a.Rule.Payload, Chain: append([]string(nil), a.Chain...),
		InUser: md.InUser, Process: md.Process, ProcessPath: md.ProcessPath,
	}, local, a.Kill)
}

// RouterDNSOptions controls Smart DNS behavior for standalone router mode.
type RouterDNSOptions struct {
	// FakeIP enables answering A queries from the core's Fake-IP pool (when EnhancedOn is active).
	FakeIP bool
	// BlockHTTPSSVCB answers HTTPS (Type 65) and SVCB (Type 64) queries with an empty NOERROR
	// to eliminate upstream timeout storms and prevent ECH from hiding TLS SNI.
	BlockHTTPSSVCB bool
	// FilterAAAA answers AAAA queries with an empty NOERROR (useful when IPv6 proxy is disabled).
	FilterAAAA bool
	// CNIPSet names an ipcidr rule set (e.g. "geoip-cn") used for CN-IP fallback on unknown MATCH domains:
	// when a non-strict query hits MATCH, domestic DNS is checked first and kept only if every returned IPv4
	// belongs to CNIPSet (or the local network); otherwise the query is resolved cleanly via proxy DoH.
	CNIPSet string
	// Strict disables domestic fallback for this query (fail-closed proxy DoH for proxy/MATCH domains).
	Strict bool
	// ReverseMapTTL is how long resolved IPs stay in the IP->domain reverse table for TPROXY fallback.
	ReverseMapTTL time.Duration
}

// RouterDNSStatsSnapshot reports cumulative counters for standalone router Smart DNS.
type RouterDNSStatsSnapshot struct {
	Total        int64 `json:"total"`
	Direct       int64 `json:"direct"`
	ProxyDoH     int64 `json:"proxyDoH"`
	CNFallback   int64 `json:"cnFallback"`
	FakeIP       int64 `json:"fakeIP"`
	BlockedHTTPS int64 `json:"blockedHTTPS"`
	FilteredAAAA int64 `json:"filteredAAAA"`
	Rejected     int64 `json:"rejected"`
	Hosts        int64 `json:"hosts"`
	Errors       int64 `json:"errors"`
}

var routerDNSStats struct {
	total        atomic.Int64
	direct       atomic.Int64
	proxyDoH     atomic.Int64
	cnFallback   atomic.Int64
	fakeIP       atomic.Int64
	blockedHTTPS atomic.Int64
	filteredAAAA atomic.Int64
	rejected     atomic.Int64
	hosts        atomic.Int64
	errors       atomic.Int64
}

// RouterDNSStats returns the current Smart DNS counters.
func RouterDNSStats() RouterDNSStatsSnapshot {
	return RouterDNSStatsSnapshot{
		Total:        routerDNSStats.total.Load(),
		Direct:       routerDNSStats.direct.Load(),
		ProxyDoH:     routerDNSStats.proxyDoH.Load(),
		CNFallback:   routerDNSStats.cnFallback.Load(),
		FakeIP:       routerDNSStats.fakeIP.Load(),
		BlockedHTTPS: routerDNSStats.blockedHTTPS.Load(),
		FilteredAAAA: routerDNSStats.filteredAAAA.Load(),
		Rejected:     routerDNSStats.rejected.Load(),
		Hosts:        routerDNSStats.hosts.Load(),
		Errors:       routerDNSStats.errors.Load(),
	}
}

// routerDNSFilterAAAA records whether the active TUN / router DNS responder filters AAAA queries
// so hijacked external UDP/53 queries honor the same setting.
var routerDNSFilterAAAA atomic.Bool

// SetRouterDNSFilterAAAA configures whether hijacked external UDP/53 queries filter AAAA records.
func SetRouterDNSFilterAAAA(enabled bool) { routerDNSFilterAAAA.Store(enabled) }

// AnswerRouterDNS answers a single DNS query for a LAN client using the running core's rules,
// domestic UDP resolver (cached), CN-IP fallback on unknown MATCH domains, and per-exit proxy DoH
// resolver (cached), while populating the core's reverse IP->domain table so subsequent TPROXY
// connections recover the hostname.
func AnswerRouterDNS(ctx context.Context, req *D.Msg, srcIP netip.Addr, opts RouterDNSOptions) (resp *D.Msg, path string) {
	routerDNSStats.total.Add(1)
	if req == nil || len(req.Question) != 1 || req.Opcode != D.OpcodeQuery || req.Question[0].Qclass != D.ClassINET {
		routerDNSStats.errors.Add(1)
		return servfail(req), "invalid"
	}
	q := req.Question[0]
	qname := ruleHost(q.Name)

	// Switch off Firefox's automatic DoH so browser queries follow router rules.
	if qname == "use-application-dns.net" {
		routerDNSStats.rejected.Add(1)
		return emptyReply(req, D.RcodeNameError), "nxdomain"
	}
	if opts.BlockHTTPSSVCB && (q.Qtype == D.TypeHTTPS || q.Qtype == D.TypeSVCB) {
		routerDNSStats.blockedHTTPS.Add(1)
		return emptyReply(req, D.RcodeSuccess), "block-https"
	}

	s := cur.Load()
	if s == nil || s.dns == nil || !running.Load() {
		routerDNSStats.errors.Add(1)
		return servfail(req), "down"
	}

	// Built-in Tailscale MagicDNS: answer peer and self hostnames with their real 100.x / fd7a: addresses
	// BEFORE FilterAAAA and Fake-IP so IPv6 tailnet addresses (fd7a:115c:a1e0::/48) still work when FilterAAAA is on.
	if tsIPs, matched, inSuffix := lookupTailscaleDNS(qname); matched || inSuffix {
		if !matched {
			routerDNSStats.rejected.Add(1)
			return emptyReply(req, D.RcodeNameError), "tailscale-nxdomain"
		}
		m := emptyReply(req, D.RcodeSuccess)
		if q.Qtype == D.TypeA || q.Qtype == D.TypeAAAA {
			for _, ip := range tsIPs {
				ip = ip.Unmap()
				h := D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: D.ClassINET, Ttl: 60}
				if q.Qtype == D.TypeA && ip.Is4() {
					a := ip.As4()
					m.Answer = append(m.Answer, &D.A{Hdr: h, A: a[:]})
				} else if q.Qtype == D.TypeAAAA && ip.Is6() {
					a := ip.As16()
					m.Answer = append(m.Answer, &D.AAAA{Hdr: h, AAAA: a[:]})
				}
			}
		}
		routerDNSStats.hosts.Add(1)
		return m, "tailscale"
	}

	if opts.FilterAAAA && q.Qtype == D.TypeAAAA {
		routerDNSStats.filteredAAAA.Add(1)
		return emptyReply(req, D.RcodeSuccess), "filter-aaaa"
	}

	// Upgrade queries targeting strict destinations so Smart DNS never falls back to domestic resolvers.
	if !opts.Strict && IsStrictDestination(qname, netip.Addr{}) {
		opts.Strict = true
	}

	// Fake-IP mode delegates directly to the core's enhanced-mode responder when enabled.
	if opts.FakeIP && fakeIssuing.Load() {
		if raw, err := req.Pack(); err == nil {
			if outRaw, err := DNSExchange(raw); err == nil {
				var out D.Msg
				if out.Unpack(outRaw) == nil {
					routerDNSStats.fakeIP.Add(1)
					return &out, DNSPathFake
				}
			}
		}
	}

	// Local hosts table check first.
	if s.names != nil && (q.Qtype == D.TypeA || q.Qtype == D.TypeAAAA) {
		if ips := s.names.Addresses(qname); len(ips) > 0 {
			m := emptyReply(req, D.RcodeSuccess)
			for _, ip := range ips {
				ip = ip.Unmap()
				h := D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: D.ClassINET, Ttl: 30}
				if q.Qtype == D.TypeA && ip.Is4() {
					a := ip.As4()
					m.Answer = append(m.Answer, &D.A{Hdr: h, A: a[:]})
				} else if q.Qtype == D.TypeAAAA && ip.Is6() {
					a := ip.As16()
					m.Answer = append(m.Answer, &D.AAAA{Hdr: h, AAAA: a[:]})
				}
			}
			routerDNSStats.hosts.Add(1)
			return m, "hosts"
		}
	}

	// Decide routing without triggering a DNS lookup.
	meta := V2D.Meta{
		SrcIP:    srcIP.Unmap(),
		Host:     qname,
		OpenHost: qname,
		Port:     443,
		InName:   inNameFor(opts.Strict),
		Strict:   opts.Strict,
	}
	if !meta.SrcIP.IsValid() {
		meta.SrcIP = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	d, err := theV2Dispatcher().Decide(&V2D.Flow{Meta: meta, NoLookup: true}, V2R.TCP)
	undecidable := false
	if errors.Is(err, V2D.ErrUndecidable) {
		// An IP rule without no-resolve (e.g. default RULE-SET,geoip-cn,DIRECT) was hit before MATCH.
		// Re-evaluate skipping IP-rule DNS lookups (Strict=true suppresses matchState.resolve without I/O
		// while preserving meta.InName) so we resolve the fallback exit (e.g. MATCH,节点选择) and then
		// verify domestic replies against CNIPSet (or go straight to Proxy DoH for strict queries).
		undecidable = true
		probe := meta
		probe.Strict = true
		d, err = theV2Dispatcher().Decide(&V2D.Flow{Meta: probe}, V2R.TCP)
	}

	var up *D.Msg
	if err == nil && d.Exit != nil {
		var leaf V2X.Exit
		if opts.Strict {
			leaf = exitTouching(d.Exit, V2X.TCP)
		} else {
			leaf = V2X.Leaf(d.Exit, V2X.TCP)
		}
		switch {
		case leaf == nil:
			if opts.Strict {
				routerDNSStats.errors.Add(1)
				return servfail(req), "strict-err"
			}
			up, err = s.dns.direct.Exchange(ctx, upstreamQuery(req))
			path = "direct"
		case leaf.Kind() == V2X.KindReject:
			routerDNSStats.rejected.Add(1)
			return emptyReply(req, D.RcodeNameError), "reject"
		case leaf.Kind() == V2X.KindDirect:
			if opts.Strict {
				routerDNSStats.errors.Add(1)
				return servfail(req), "strict-direct"
			}
			up, err = s.dns.direct.Exchange(ctx, upstreamQuery(req))
			path = "direct"
		default:
			// Unknown domain fell through to MATCH or an unresolved IP rule (e.g. geoip-cn): probe domestic DNS
			// first and keep it ONLY if every returned IPv4 is genuinely inside the CN IP rule-set (or LAN).
			// Strict queries skip domestic DNS completely.
			if !opts.Strict && (undecidable || d.Rule.Type == "Match") && opts.CNIPSet != "" && q.Qtype == D.TypeA {
				if cnSet := s.sets[opts.CNIPSet]; cnSet != nil {
					if dom, derr := s.dns.direct.Exchange(ctx, upstreamQuery(req)); derr == nil && dom != nil && allIPv4InSet(dom, cnSet) {
						up, err = dom, nil
						path = "cn-fallback"
					}
				}
			}
			if up == nil {
				sr, serr := strictResolverFor(s, d.Exit.Name())
				if serr == nil {
					up, err = sr.Exchange(ctx, upstreamQuery(req))
					path = DNSPathDoH
				} else {
					err = serr
					path = DNSPathDoH
				}
			}
		}
	} else {
		if opts.Strict {
			routerDNSStats.errors.Add(1)
			return servfail(req), "strict-err"
		}
		up, err = s.dns.direct.Exchange(ctx, upstreamQuery(req))
		path = "direct"
	}
	if err != nil || up == nil {
		routerDNSStats.errors.Add(1)
		return servfail(req), path + "-err"
	}

	switch path {
	case "direct":
		routerDNSStats.direct.Add(1)
	case "cn-fallback":
		routerDNSStats.cnFallback.Add(1)
	case DNSPathDoH:
		routerDNSStats.proxyDoH.Add(1)
	}

	// Populate IP -> domain reverse table so TPROXY connections recover the domain even without SNI.
	if s.names != nil && qname != "" {
		ttl := opts.ReverseMapTTL
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		for _, rr := range up.Answer {
			switch a := rr.(type) {
			case *D.A:
				if ip, ok := netip.AddrFromSlice(a.A); ok {
					s.names.RememberFor(ip.Unmap(), qname, ttl)
				}
			case *D.AAAA:
				if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
					s.names.RememberFor(ip.Unmap(), qname, ttl)
				}
			}
		}
	}
	return buildReply(req, up), path
}

// allIPv4InSet returns true iff msg contains at least one A record and every A record matches cnSet or localNetwork.
func allIPv4InSet(msg *D.Msg, cnSet *ruleSet) bool {
	if msg == nil || msg.Rcode != D.RcodeSuccess {
		return false
	}
	count := 0
	for _, rr := range msg.Answer {
		a, ok := rr.(*D.A)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.A)
		if !ok {
			return false
		}
		ip = ip.Unmap()
		if !localNetwork(ip) && !cnSet.Match(&V2R.Meta{DstIP: ip}) {
			return false
		}
		count++
	}
	return count > 0
}

func emptyReply(req *D.Msg, rcode int) *D.Msg {
	out := new(D.Msg)
	if req != nil {
		out.SetReply(req)
		if opt := req.IsEdns0(); opt != nil {
			out.SetEdns0(dnsEDNSSize, opt.Do())
		}
	}
	out.RecursionAvailable = true
	out.Rcode = rcode
	return out
}

type nodeBypassSnapshot struct {
	ips   map[netip.Addr]struct{}
	hosts map[string]struct{}
	list  []netip.Addr
}

var (
	nodeBypassState     atomic.Pointer[nodeBypassSnapshot]
	routerStrictMatcher atomic.Pointer[func(host string, ip netip.Addr) bool]
)

// SetStrictDestinationMatcher registers a lock-free predicate used by V2's dispatcher after name restoration
// and sniffing to mark flows targeting strict_destinations (domains or CIDRs) as fail-closed Strict.
func SetStrictDestinationMatcher(fn func(host string, ip netip.Addr) bool) {
	if fn == nil {
		routerStrictMatcher.Store(nil)
		return
	}
	routerStrictMatcher.Store(&fn)
}

// prepareRouterFlow applies destination-based Strict and NodeBypass policies once a flow's hostname and IP
// are known (after reverse-mapping and TLS/HTTP sniffing, and independently for each UDP destination).
func prepareRouterFlow(m *V2D.Meta) {
	if m == nil || m.Direct {
		return
	}
	host := m.RuleHost()
	if !m.Strict && !subscriptionsDormant.Load() {
		if fn := routerStrictMatcher.Load(); fn != nil {
			match := (*fn)(host, m.OpenIP)
			if !match && m.IP.IsValid() && m.IP != m.OpenIP {
				match = (*fn)("", m.IP)
			}
			if match {
				m.Strict = true
				m.InName = inNameFor(true)
			}
		}
	}
	if !m.Strict {
		if isNodeBypassTarget(host) ||
			(m.OpenIP.IsValid() && IsNodeBypassIP(m.OpenIP)) ||
			(m.IP.IsValid() && IsNodeBypassIP(m.IP)) {
			m.Direct = true
		}
	}
}

// ActiveNodeServers returns the deduplicated, sorted list of server addresses (IPs or domains)
// for all currently loaded proxy nodes (manual share links, subscriptions, and local YAML sources).
func ActiveNodeServers() []string {
	mu.RLock()
	nodes := currentNode.nodes
	seen := make(map[string]struct{}, len(nodes))
	out := make([]string, 0, len(nodes))
	for i := range nodes {
		srv := strings.TrimSpace(nodes[i].Server)
		if srv == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSuffix(srv, "."))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	mu.RUnlock()
	sort.Strings(out)
	return out
}

// ResolveDirectIPs resolves a node server host (literal IP or domain) using the engine's direct DNS servers
// without going through proxy nodes (preventing bootstrap/anti-loop recursion).
func ResolveDirectIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	h := strings.TrimSpace(strings.TrimSuffix(host, "."))
	if h == "" {
		return nil, nil
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	s := cur.Load()
	if s == nil || s.dns == nil || s.dns.direct == nil {
		return nil, errors.New("direct dns not ready")
	}
	fqdn := D.Fqdn(h)
	var ips []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for _, qtype := range []uint16{D.TypeA, D.TypeAAAA} {
		q := new(D.Msg)
		q.SetQuestion(fqdn, qtype)
		q.RecursionDesired = true
		resp, err := s.dns.direct.Exchange(ctx, q)
		if err != nil || resp == nil || resp.Rcode != D.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			var ip netip.Addr
			var ok bool
			switch v := rr.(type) {
			case *D.A:
				ip, ok = netip.AddrFromSlice(v.A)
			case *D.AAAA:
				ip, ok = netip.AddrFromSlice(v.AAAA)
			}
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if _, dup := seen[ip]; !dup {
				seen[ip] = struct{}{}
				ips = append(ips, ip)
			}
		}
	}
	return ips, nil
}

// SetNodeBypass publishes an atomic snapshot of active proxy node server IPs and domains
// that should automatically route DIRECT to prevent double-encapsulation and self-loops.
func SetNodeBypass(ips []netip.Addr, hosts []string) {
	snap := &nodeBypassSnapshot{
		ips:   make(map[netip.Addr]struct{}, len(ips)),
		hosts: make(map[string]struct{}, len(hosts)),
		list:  make([]netip.Addr, 0, len(ips)),
	}
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		u := ip.Unmap()
		if _, dup := snap.ips[u]; !dup {
			snap.ips[u] = struct{}{}
			snap.list = append(snap.list, u)
		}
	}
	sort.Slice(snap.list, func(i, j int) bool { return snap.list[i].Less(snap.list[j]) })
	for _, h := range hosts {
		k := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if k != "" {
			snap.hosts[k] = struct{}{}
		}
	}
	nodeBypassState.Store(snap)
}

// IsNodeBypassIP reports whether ip belongs to a currently configured proxy node server.
func IsNodeBypassIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	snap := nodeBypassState.Load()
	if snap == nil {
		return false
	}
	_, ok := snap.ips[ip.Unmap()]
	return ok
}

func isNodeBypassTarget(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return false
	}
	snap := nodeBypassState.Load()
	if snap == nil {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		_, ok := snap.ips[ip.Unmap()]
		return ok
	}
	_, ok := snap.hosts[h]
	return ok
}

// NodeBypassIPs returns a copy of the currently bypassed node server IPs.
func NodeBypassIPs() []netip.Addr {
	snap := nodeBypassState.Load()
	if snap == nil {
		return nil
	}
	out := make([]netip.Addr, len(snap.list))
	copy(out, snap.list)
	return out
}

// NodeBypassCount returns the number of currently bypassed node server IPs.
func NodeBypassCount() int {
	snap := nodeBypassState.Load()
	if snap == nil {
		return 0
	}
	return len(snap.list)
}
