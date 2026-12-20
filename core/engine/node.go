package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2G "github.com/fly-go-run/AppRoute/V2/group"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

var errUnsupportedNode = errors.New("node options are unsupported")

type nodeExit struct {
	def V2N.Def
	// tailscale is the config the built-in Tailscale exit was made from (nil for every other node): the next apply keeps
	// the exit while it is equal.
	tailscale *tailscaleConfig
	ob        V2O.Outbound
	record    V2X.Record
	once      sync.Once
}

func (n *nodeExit) Name() string                      { return n.def.Name }
func (n *nodeExit) Kind() V2X.Kind                    { return V2X.KindProxy }
func (n *nodeExit) SupportsUDP() bool                 { return n.ob != nil && n.def.UDP && n.ob.SupportsUDP() }
func (n *nodeExit) Unwrap(V2X.Network, bool) V2X.Exit { return nil }
func (n *nodeExit) ResetSession() {
	if n.ob != nil {
		n.ob.ResetSession()
	}
}
func (n *nodeExit) ResetIdleSession() {
	if r, ok := n.ob.(interface{ ResetIdleSession() }); ok {
		r.ResetIdleSession()
	}
}
func (n *nodeExit) Close() error {
	n.once.Do(func() {
		if n.ob != nil {
			_ = n.ob.Close()
		}
	})
	return nil
}
func (n *nodeExit) Info() V2X.Info {
	typ := n.def.Type
	if typ == "ss" {
		typ = "shadowsocks"
	}
	return V2X.Info{Name: n.Name(), Type: typ, UDP: n.SupportsUDP(), History: n.record.History(), Unsupported: append([]string(nil), n.def.Unsupported...)}
}
func (n *nodeExit) Health(url string) V2X.Health {
	if n.ob == nil {
		return V2X.Health{Delay: 0xffff}
	}
	return n.record.Health(url)
}
func (n *nodeExit) Probe(ctx context.Context, url, expected string, generation uint64) (uint16, error) {
	duration, pass, err := V2G.Probe(ctx, url, func(ctx context.Context, address string) (net.Conn, error) {
		d, e := nodeDest(address)
		if e != nil {
			return nil, e
		}
		r, e := n.DialTCP(ctx, &V2X.Dial{Dest: d})
		return r.Conn, e
	}, probeStatus(expected))
	delay := uint16(min(duration.Milliseconds(), 0xfffe))
	if !errors.Is(ctx.Err(), context.Canceled) && generation == currentCheckGeneration() {
		n.record.Add(url, delay, pass && err == nil)
	}
	return delay, err
}

type nodeAttemptKey struct{}
type nodeAttempt struct {
	strict bool
	entry  []string
}

func nodeDest(address string) (V2X.Dest, error) {
	h, p, e := net.SplitHostPort(address)
	if e != nil {
		return V2X.Dest{}, e
	}
	port, e := strconv.ParseUint(p, 10, 16)
	if e != nil {
		return V2X.Dest{}, e
	}
	d := V2X.Dest{Host: h, Port: uint16(port)}
	if ip, e := netip.ParseAddr(h); e == nil {
		d.Host = ""
		d.IP = ip
	}
	return d, nil
}
func (n *nodeExit) DialTCP(ctx context.Context, d *V2X.Dial) (result V2X.TCPResult, failure error) {
	defer func() {
		if failure != nil {
			var refusal *V2X.PolicyRefusal
			if !errors.As(failure, &refusal) {
				failure = classifyFailure(failure, V2X.KindProxy)
			}
		}
	}()
	if n.ob == nil {
		return V2X.TCPResult{}, &V2X.PolicyRefusal{Err: &V2X.DialError{Kind: V2X.FailRefused, Reason: "unsupported-node", Final: true, Err: errUnsupportedNode}}
	}
	if d.Dest.Zone != "" {
		return V2X.TCPResult{}, &V2X.PolicyRefusal{Err: V2X.ErrLinkLocalViaProxy}
	}
	attempt := &nodeAttempt{strict: d.Dest.Strict}
	if fl, ok := d.Ext.(*v2Flow); ok && !d.Raced {
		fl.st.mu.Lock()
		fl.st.entry = nil
		fl.st.mu.Unlock()
		defer func() { fl.st.mu.Lock(); fl.st.entry = append([]string(nil), attempt.entry...); fl.st.mu.Unlock() }()
	}
	ctx = context.WithValue(ctx, nodeAttemptKey{}, attempt)
	host := d.Dest.Host
	if host != "" {
		if names := liveNames(); names != nil {
			if ip, ok := names.HostAddr(host); ok && !names.IsFake(ip) {
				host = ip.String()
			}
		}
	}
	if host == "" {
		host = d.Dest.IP.String()
	}
	conn, err := n.ob.DialTCP(ctx, host, d.Dest.Port)
	if err != nil {
		return V2X.TCPResult{}, err
	}
	res := V2X.TCPResult{Conn: conn, Chain: []string{n.Name()}}
	if h, ok := conn.(interface{ NeedHandshake() bool }); ok && h.NeedHandshake() && d.First != nil {
		b := d.First.View()
		if d.Raced {
			b = d.First.Bytes()
		}
		res.Consumed, err = writeNativeFirst(ctx, conn, b)
		if err != nil {
			_ = conn.Close()
			return V2X.TCPResult{}, err
		}
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return V2X.TCPResult{}, ctx.Err()
	}
	res.Entry = append([]string(nil), attempt.entry...)
	return res, nil
}
func writeNativeFirst(ctx context.Context, c net.Conn, b []byte) (int, error) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	n, err := c.Write(b)
	if err == nil && n != len(b) {
		err = errors.New("short first write")
	}
	return n, err
}
func (n *nodeExit) ListenUDP(ctx context.Context, d *V2X.Dial) (result V2X.UDPResult, failure error) {
	defer func() {
		if failure != nil {
			var refusal *V2X.PolicyRefusal
			if !errors.As(failure, &refusal) {
				failure = classifyFailure(failure, V2X.KindProxy)
			}
		}
	}()
	if n.ob == nil {
		return V2X.UDPResult{}, &V2X.PolicyRefusal{Err: &V2X.DialError{Kind: V2X.FailRefused, Reason: "unsupported-node", Final: true, Err: errUnsupportedNode}}
	}
	if !n.SupportsUDP() {
		return V2X.UDPResult{}, &V2X.PolicyRefusal{Err: V2X.ErrNoUDP}
	}
	if d.Dest.Zone != "" {
		return V2X.UDPResult{}, &V2X.PolicyRefusal{Err: V2X.ErrLinkLocalViaProxy}
	}
	attempt := &nodeAttempt{strict: d.Dest.Strict}
	ctx = context.WithValue(ctx, nodeAttemptKey{}, attempt)
	pc, err := n.ob.ListenUDP(ctx)
	if err != nil {
		return V2X.UDPResult{}, err
	}
	return V2X.UDPResult{Conn: &nodePacket{PacketConn: pc, node: n}, Chain: []string{n.Name()}}, nil
}

type nodePacket struct {
	net.PacketConn
	node *nodeExit
}

func (p *nodePacket) WriteTo(b []byte, to netip.AddrPort) (int, error) {
	return p.PacketConn.WriteTo(b, net.UDPAddrFromAddrPort(to))
}
func (p *nodePacket) ReadFrom() ([]byte, func(), netip.AddrPort, error) {
	bp, n, a, err := p.readPacket()
	if err != nil {
		if bp != nil {
			udpBufs.Put(bp)
		}
		return nil, nil, netip.AddrPort{}, err
	}
	u, ok := a.(*net.UDPAddr)
	if !ok {
		udpBufs.Put(bp)
		return nil, nil, netip.AddrPort{}, errors.New("invalid packet address")
	}
	return (*bp)[:n], func() { udpBufs.Put(bp) }, u.AddrPort(), nil
}

func (p *nodePacket) readPacket() (*[]byte, int, net.Addr, error) {
	if mobileUDPReads.Load() {
		if reader, ok := p.PacketConn.(V2O.LazyPacketReader); ok {
			return readLazyPacket(reader)
		}
	}
	bp := udpBufs.Get().(*[]byte)
	n, a, err := p.PacketConn.ReadFrom(*bp)
	return bp, n, a, err
}

// A framed or queued transport can wait for data without reserving 64 KiB.
func readLazyPacket(reader V2O.LazyPacketReader) (*[]byte, int, net.Addr, error) {
	r := udpReadStates.Get().(*udpReadState)
	n, a, err := reader.ReadFromLazy(r.acquire)
	bp := r.bp
	r.recycle()
	if err == nil && bp == nil {
		err = errors.New("packet reader returned without a buffer")
	}
	return bp, n, a, err
}

func (p *nodePacket) Resolve(ctx context.Context, d *V2X.Dest) (netip.AddrPort, error) {
	ip := d.IP
	if d.Host != "" {
		var ips []netip.Addr
		var err error
		if ts, ok := p.node.ob.(*V2T.Node); ok {
			ips, err = ts.ResolveName(ctx, d.Host)
		} else if d.Strict {
			var r *V2D.Resolver
			r, err = strictResolver(p.node.Name())
			if err == nil {
				ips, err = r.LookupIP(ctx, d.Host, V2D.Any)
			}
		} else {
			// Proxy-routed UDP targeting a hostname (e.g., restored from Fake-IP): prefer DoH through
			// the proxy node so GFW-poisoned domains never leak to domestic UDP DNS, falling back to
			// plain DNS only if DoH is unavailable (e.g., offline environments / unit tests).
			if r, rerr := strictResolver(p.node.Name()); rerr == nil {
				ips, err = r.LookupIP(ctx, d.Host, V2D.Any)
			}
			if err != nil || len(ips) == 0 {
				ips, err = lookupNative(ctx, "plain", d.Host, V2D.Any)
			}
		}
		if err != nil {
			return netip.AddrPort{}, err
		}
		if len(ips) == 0 {
			return netip.AddrPort{}, errors.New("dns resolve failed")
		}
		ip = ips[0]
	}
	return netip.AddrPortFrom(ip, d.Port), nil
}

// tfo, mptcp and routing-mark are hints, not guarantees: no outbound implements TCP Fast Open or MPTCP, and a routing
// mark did nothing on macOS even before. A node that carries them dials normally instead of being marked unusable.

// nativeOpen is the constructor seam for first-write failure integration tests.
var nativeOpen = func(d V2N.Def, dial V2O.Dialer) (V2O.Outbound, error) { return d.Open(dial, nil) }

// newNativeNode builds the exit of a node whose definition was read once at its source; it does not read it again.
func newNativeNode(d V2N.Def) (*nodeExit, error) {
	n := &nodeExit{def: d}
	if len(d.Unsupported) > 0 {
		return n, nil
	}
	pref, cp := preferNone, dnsAny
	switch d.Dial.IPVersion {
	case "ipv4":
		cp = dnsV4
	case "ipv6":
		cp = dnsV6
	case "ipv4-prefer":
		pref, cp = prefer4, dnsPrefer4
	case "ipv6-prefer":
		pref, cp = prefer6, dnsPrefer6
	}
	resolve := func(ctx context.Context, h string) ([]netip.Addr, error) { return resolveNodeServer(ctx, h, cp) }
	sd := serverDialer{s: &netSockets{iface: d.Dial.Interface}, resolve: resolve, pref: pref}
	dial := V2O.Dialer{Resolve: resolve, DialTCP: sd.dialTCP, ListenPacket: sd.listenPacket}
	if d.DialerProxy != "" {
		dial.DialTCP = func(ctx context.Context, address string) (net.Conn, error) {
			x, ok := exitNamed(d.DialerProxy)
			if !ok {
				return nil, errors.New("chain entry unavailable")
			}
			dest, err := nodeDest(address)
			if err != nil {
				return nil, err
			}
			attempt, _ := ctx.Value(nodeAttemptKey{}).(*nodeAttempt)
			if attempt != nil {
				dest.Strict = attempt.strict
			}
			r, err := x.DialTCP(ctx, &V2X.Dial{Dest: dest, First: nodeHandshakeOnly{}})
			if err == nil && attempt != nil {
				attempt.entry = append([]string(nil), r.Chain...)
			}
			return r.Conn, err
		}
		dial.ListenPacket = func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
			x, ok := exitNamed(d.DialerProxy)
			if !ok {
				return nil, errors.New("chain entry unavailable")
			}
			dest := V2X.Dest{IP: server.Addr(), Port: server.Port()}
			attempt, _ := ctx.Value(nodeAttemptKey{}).(*nodeAttempt)
			if attempt != nil {
				dest.Strict = attempt.strict
			}
			r, err := x.ListenUDP(ctx, &V2X.Dial{Dest: dest})
			if err != nil {
				return nil, err
			}
			if attempt != nil {
				attempt.entry = append([]string(nil), r.Chain...)
			}
			return &nodeEntryPacket{pc: r.Conn}, nil
		}

	}
	var err error
	n.ob, err = nativeOpen(d, dial)
	return n, err
}

var liveNodes = map[string]*nodeExit{}

type nodePlan struct {
	nodes map[string]*nodeExit
	fresh []*nodeExit
}

// sameNode says two definitions build the same exit: everything but the source's own fields, which the exit never reads
// (an edit of a key no outbound reads changes nothing).
func sameNode(a, b V2N.Def) bool {
	a.Fields, b.Fields = nil, nil
	return reflect.DeepEqual(a, b)
}

// sameNodes is sameNode over two node lists: the same names in the same order.
func sameNodes(a, b []V2N.Def) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameNode(a[i], b[i]) {
			return false
		}
	}
	return true
}

// prepareNodes keeps the live exit of a node whose definition is unchanged and builds the others, the Tailscale exit
// (ts, nil when it is off) included; the old ones that are not kept are closed when the plan commits.
func prepareNodes(defs []V2N.Def, ts *tailscaleConfig) (*nodePlan, error) {
	p := &nodePlan{nodes: map[string]*nodeExit{}}
	for _, d := range defs {
		if old := liveNodes[d.Name]; old != nil && old.tailscale == nil && sameNode(old.def, d) {
			p.nodes[d.Name] = old
			continue
		}
		n, err := newNativeNode(d)
		if err != nil {
			p.discard()
			return nil, errors.New("a node could not be built")
		}
		p.nodes[d.Name] = n
		p.fresh = append(p.fresh, n)
	}
	if ts != nil {
		if old := liveNodes[TailscaleName]; old != nil && old.tailscale != nil && *old.tailscale == *ts {
			p.nodes[TailscaleName] = old
			return p, nil
		}
		n, err := newTailscaleNode(*ts)
		if err != nil {
			p.discard()
			return nil, errors.New("a node could not be built")
		}
		p.nodes[TailscaleName] = n
		p.fresh = append(p.fresh, n)
	}
	return p, nil
}
func (p *nodePlan) discard() {
	for _, n := range p.fresh {
		_ = n.Close()
	}
}
func (p *nodePlan) commit() {
	old := liveNodes
	liveNodes = p.nodes
	for name, n := range old {
		if p.nodes[name] != n {
			_ = n.Close()
		}
	}
}

// nodeEntryPacket adapts the entry's native packet association for a landing protocol's transport.
type nodeEntryPacket struct{ pc V2X.PacketConn }

func (p *nodeEntryPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	data, done, from, err := p.pc.ReadFrom()
	if done != nil {
		defer done()
	}
	return copy(b, data), net.UDPAddrFromAddrPort(from), err
}
func (p *nodeEntryPacket) WriteTo(b []byte, a net.Addr) (int, error) {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("invalid packet address")
	}
	return p.pc.WriteTo(b, u.AddrPort())
}
func (p *nodeEntryPacket) Close() error                      { return p.pc.Close() }
func (p *nodeEntryPacket) LocalAddr() net.Addr               { return &net.UDPAddr{} }
func (p *nodeEntryPacket) SetReadDeadline(t time.Time) error { return p.pc.SetReadDeadline(t) }
func (p *nodeEntryPacket) SetWriteDeadline(time.Time) error  { return nil }
func (p *nodeEntryPacket) SetDeadline(t time.Time) error     { return p.SetReadDeadline(t) }

// An entry race completes only the entry protocol handshake before choosing its winner.
// The landing's protocol writes its own bytes after this returns.
type nodeHandshakeOnly struct{}

func (nodeHandshakeOnly) View() []byte  { return nil }
func (nodeHandshakeOnly) Bytes() []byte { return nil }
