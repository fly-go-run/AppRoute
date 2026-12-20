package engine

import (
	"net"
	"net/netip"
	"strconv"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// UDP through V2's dispatcher (docs/specs/V2-R4b-udp-dispatcher.md). The flow itself (the datagram socket pair, its address
// header, the idle timer, the events and the final event) stays in udp.go; what V2 handles is the part that decides
// and carries: the rules per destination, one association per exit, the timeouts, the reply mapping. This file wires
// the engine's exits into V2/dispatch and feeds its results back into the flow's events and the connection registry.

// v2UDPConfig is what the dispatcher needs for UDP besides what TCP needs. The timings are read when used because tests
// change them.
func v2UDPConfig() V2D.UDPConfig {
	return V2D.UDPConfig{
		Params: func() V2D.UDPParams {
			return V2D.UDPParams{
				AssocTimeout: udpAssocTimeout, FailedTTL: udpFailedTTL, DialTimeout: defaultUDPTimeout,
				ResolveTimeout: udpDialTimeout, QUICPort: udpQUICPort,
			}
		},
		IsDNS:        func(a V2D.UDPAddr) bool { return a.Port == dnsPort && a.IP.IsValid() },
		DNSQueryHost: dnsQueryHost,
		HostName:     ruleHost,
		BeforeDial: func(key string) {
			if hook := beforeUDPDial; hook != nil {
				hook(key)
			}
		},
	}
}

// newV2UDPSession starts the session of one flow.
func newV2UDPSession(f *udpFlow, initialPeer netip.AddrPort, hostname string) *V2D.UDPSession {
	strict := f.flags&FlagStrict != 0
	return theV2Dispatcher().NewUDPSession(V2D.UDPSessionOptions{
		Context:     f.ctx,
		InitialPeer: initialPeer, InitialHostname: hostname,
		Diagnostic: f.diagnostics.udpObservation,
		Base: V2D.UDPMeta{
			SrcIP: netip.AddrFrom4([4]byte{127, 0, 0, 1}), SrcPort: f.port,
			InName: inNameFor(strict), InUser: f.id.User, Process: f.id.Process, ProcessPath: f.id.ProcessPath,
			Strict: strict, Direct: f.flags&FlagDirect != 0,
		},
		Ext: func(fl *V2D.Flow) any {
			m := &fl.Meta
			md := &flowMetadata{Network: "udp", Meta: V2D.Meta{
				SrcIP: m.SrcIP, SrcPort: m.SrcPort, Port: m.Port, Zone: m.Zone,
				InName: m.InName, InUser: m.InUser, Strict: m.Strict, Process: m.Process, ProcessPath: m.ProcessPath, Direct: m.Direct,
			}}
			x := &v2Flow{flow: fl, md: md}
			x.sync()
			return x
		},
		Observer: &v2UDPObserver{f: f},
		Deliver: func(src netip.AddrPort, data []byte) {
			f.deliverReply(src, data)
		},
		Touch: f.touch,
		Count: func(k V2D.DropKind, n int64) {
			f.diagnostics.udpDrop(k, n)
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
}

// --- results ---

// v2UDPObserver takes the session's results into the flow: events, the best decision so far, the end of a flow that
// cannot go on.
type v2UDPObserver struct{ f *udpFlow }

// event is what the events say about a destination: the rule and where it would go, also when it fails.
func (o *v2UDPObserver) event(fl *V2D.Flow, addr V2D.UDPAddr, r V2D.UDPRouteInfo) Event {
	flw := fl.Ext.(*v2Flow)
	flw.sync()
	ev := Event{Token: o.f.token, Port: o.f.port, HasDecision: r.HasExit, Chain: r.Chain, Rule: r.Rule.Type, RulePayload: r.Rule.Payload}
	ev.Mode = modeOf(ev.Rule, ev.Chain)
	ev.Host, ev.DstIP = udpSniffed(flw.md, udpAddr{ip: addr.IP})
	ev.Target = udpTarget(addr)
	return ev
}

// noteFailure records a failed destination: the flow keeps it, and shows it while nothing worked yet.
func (o *v2UDPObserver) noteFailure(ev Event) {
	f := o.f
	ev.At = time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	copied := ev
	f.bad = &copied
	if f.good == nil {
		emit(ev)
	}
}

func (o *v2UDPObserver) RouteFailed(fl *V2D.Flow, addr V2D.UDPAddr, r V2D.UDPRouteInfo, kind, reason string) {
	ev := o.event(fl, addr, r)
	ev.Failure, ev.Reason = kind, reason
	o.noteFailure(ev)
	if kind == V2D.KindStrictDirect {
		// A strict flow whose policy resolves to DIRECT is cut, as a strict TCP flow is.
		o.f.close(udpCloseUnreachable, "")
	}
}

func (o *v2UDPObserver) QUICBlocked(fl *V2D.Flow, addr V2D.UDPAddr, r V2D.UDPRouteInfo) {
	f := o.f
	ev := o.event(fl, addr, r)
	ev.Failure = FailureQUICBlocked
	ev.At = time.Now()
	f.mu.Lock()
	copied := ev
	f.bad, f.quic = &copied, true
	f.mu.Unlock()
	f.close(udpCloseRefused, FailureQUICBlocked)
}

func (o *v2UDPObserver) Hijack(fl *V2D.Flow, addr V2D.UDPAddr, r V2D.UDPRouteInfo, x V2D.Exit) V2D.UDPQueryHandler {
	f := o.f
	if x == nil {
		return nil
	}
	rt := &dnsRoute{
		name: x.Name(), exit: x, nw: V2X.UDP, strict: f.flags&FlagStrict != 0,
		byQuery: fl.Meta.Host != "" && f.flags&FlagStrict == 0, meta: fl.Meta,
		dest: netip.AddrPortFrom(addr.Scoped(), addr.Port), rule: r.Rule.Type, payld: r.Rule.Payload,
	}
	ev := f.dns.first(rt)
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return func(V2D.UDPAddr, []byte) {}
	}
	copied := ev
	f.good = &copied
	f.hijacked = append(f.hijacked, rt)
	f.mu.Unlock()
	emit(ev)
	return func(dst V2D.UDPAddr, payload []byte) {
		f.dnsQuery(rt, udpAddr{host: dst.Host, ip: dst.IP, zone: dst.Zone, port: dst.Port}, payload)
	}
}

// Associated registers the association in the connection registry (the connection list, today's traffic, network-change and
// close-by-chain paths all read it from there) and reports the decision.
func (o *v2UDPObserver) Associated(fl *V2D.Flow, addr V2D.UDPAddr, a *V2D.UDPAssoc) V2D.Tracker {
	f := o.f
	flw := fl.Ext.(*v2Flow)
	flw.sync()
	// The metadata gets its own copy: the destination's is completed (ResolveUDP) while the registry's readers look at it.
	md := flw.md.Clone()
	var local func() net.Addr
	switch c := a.Conn.(type) {
	case interface{ LocalAddr() net.Addr }: // a native exit's: DIRECT has no remote server to name
		local = c.LocalAddr
	}
	t := theConns.Join(ConnInfo{
		Network: "udp", SrcPort: f.port, Host: md.Host, DstIP: md.IP, DstPort: md.Port,
		Rule: a.Rule.Type, RulePayload: a.Rule.Payload, Chain: append([]string(nil), a.Chain...),
		InUser: md.InUser, Process: md.Process, ProcessPath: md.ProcessPath,
	}, local, a.Kill)

	ev := Event{Token: f.token, Port: f.port, HasDecision: true, Rule: a.Rule.Type, RulePayload: a.Rule.Payload, Chain: a.Chain}
	ev.Mode = modeOf(ev.Rule, ev.Chain)
	ev.Host, ev.DstIP = udpSniffed(md, udpAddr{ip: addr.IP})
	ev.Target = udpTarget(addr)
	ev.At = time.Now()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return t
	}
	copied := ev
	f.good = &copied
	f.mu.Unlock()
	emit(ev)
	return t
}

// udpTarget is the destination of one UDP datagram path (Event.Target): its name, or its address, and port.
func udpTarget(a V2D.UDPAddr) string {
	h := a.Host
	if h == "" && a.IP.IsValid() {
		h = a.IP.String()
	}
	if h == "" {
		return ""
	}
	return net.JoinHostPort(h, strconv.Itoa(int(a.Port)))
}
