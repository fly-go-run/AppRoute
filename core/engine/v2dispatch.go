package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	log "github.com/fly-go-run/AppRoute/core/internal/corelog"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// This file is the seam to V2's dispatcher (docs/specs/V2-R4-dispatcher.md): TCP flows are served by V2/dispatch. The
// dispatcher owns the life of a connection (names, sniffing, rules, retries, the first packet, the relay); this adapter
// gives it the published snapshot's rules and exits, its name tables and resolver, and takes its results back into the flow
// state, the event queue and the connection registry the rest of the engine reads (connreg.go): the connection list, the
// daily traffic, the network-change handling and the close-by-chain paths. UDP is v2udp.go; the port-53 hijack stays in
// dns.go.

var (
	v2DispatcherOnce sync.Once
	v2Dispatcher     *V2D.Dispatcher
)

func theV2Dispatcher() *V2D.Dispatcher {
	v2DispatcherOnce.Do(func() { v2Dispatcher = V2D.New(v2DispatchOptions()) })
	return v2Dispatcher
}

// v2DispatchOptions are the dispatcher's options, read from the budgets as they are now (a test shortens them and makes
// a dispatcher of its own).
func v2DispatchOptions() V2D.Options {
	// A tailnet destination is never sniffed: the sniffer would replace it with the Host or SNI the app sent and clear the
	// address, so the built-in Tailscale rules (no-resolve IP rules above everything) would miss it and the data would go
	// wherever a later rule sends that domain. The ranges are listed whether or not Tailscale is on. Link-local IPv6 (L1)
	// is skipped for the same reason: an override would drop the zone and the LAN peer. The local network (LAN1)
	// likewise: the built-in 本地网络 rules match its IPs, and a strict flow is exempt from the DIRECT refusal only
	// while it keeps the IP literal (a sniffed host name would take both away).
	var skip []netip.Prefix
	for _, s := range append(append([]string(nil), tailscaleRanges...), V2X.LocalNetworkRanges...) {
		skip = append(skip, netip.MustParsePrefix(s))
	}
	return V2D.Options{
		Source:   snapSource{},
		Classify: classifyDial,
		Observer: v2Observer{},
		Sniff: V2D.Sniffing{
			Active: func() bool { return true },
			Skip: func(ip netip.Addr) bool {
				ip = ip.WithZone("").Unmap()
				for _, p := range skip {
					if p.Contains(ip) {
						return true
					}
				}
				return false
			},
		},
		UDP:           v2UDPConfig(),
		IsLocal:       localNetwork,
		PrepareFlow:   prepareRouterFlow,
		DialTimeout:   nodeDialTimeout,
		DirectTimeout: directDialTimeout,
		LookupTimeout: 5 * time.Second,
		Hangup:        watchHangup,
	}
}

// serveV2 runs one flow through the dispatcher; the caller reports the end (flowState.finish) afterwards. run is the
// context of the run that admitted the flow (OpenTCPWithHint), never the one current when the goroutine got here: a Stop in
// between has ended it, and the dial ends at once.
func serveV2(conn net.Conn, md *flowMetadata, st *flowState, run context.Context) {
	if !running.Load() {
		_ = conn.Close()
		return
	}
	fl := &v2Flow{md: md, st: st}
	// The dispatcher's copy starts as the flow was opened and is its own from here on (sync brings its results back).
	fl.flow = &V2D.Flow{Conn: conn, Meta: md.Meta, Ext: fl, Context: run}
	theV2Dispatcher().Serve(fl.flow)
}

// v2Flow is what the adapter keeps for one flow: the metadata the engine's components and hooks see (the same pointer the
// flow was registered with), kept in step with the dispatcher's.
type v2Flow struct {
	flow *V2D.Flow
	md   *flowMetadata
	st   *flowState
}

// sync copies what the dispatcher decided about the destination into the flow metadata.
func (f *v2Flow) sync() {
	m, md := &f.flow.Meta, &f.md.Meta
	// Field by field and only when it changes (never md.Meta = *m): a candidate of a race may still be reading the fields the
	// dispatcher did not touch while the winner's observer syncs again.
	if md.Host != m.Host {
		md.Host = m.Host
	}
	if md.IP != m.IP {
		md.IP = m.IP
	}
	if md.SniffHost != m.SniffHost {
		md.SniffHost = m.SniffHost
	}
	if md.Via != m.Via {
		md.Via = m.Via
	}
	if md.Strict != m.Strict {
		md.Strict = m.Strict
	}
	if md.Direct != m.Direct {
		md.Direct = m.Direct
	}
	if md.InName != m.InName {
		md.InName = m.InName
	}
	if f.st != nil && f.st.strict != m.Strict {
		f.st.strict = m.Strict
	}
}

// --- exits ---

// classifyDial turns the error of a failed attempt at the exit a rule named into the dispatcher's *DialError (its kind and
// reason as the events carry them, and whether another attempt can help) and logs it. Native exits return typed errors
// already; other errors (the resolver's sentinels) are typed here, and a group's own refusals are mapped back first.
func classifyDial(nw V2X.Network, f *V2D.Flow, x V2X.Exit, err error) error {
	fl := f.Ext.(*v2Flow)
	fl.sync()
	tag := "[TCP]"
	if nw == V2X.UDP {
		tag = "[UDP]"
	}
	log.Warnln("%s dial %s %s --> %s error: %s", tag, x.Name(), fl.md.SourceDetail(), fl.md.RemoteAddress(), err.Error())
	return classifyFailure(err, x.Kind())
}

// --- names and lookups ---

// --- results ---

type v2Observer struct{}

// Established registers the connection in the registry: the connection list, today's traffic, the network-change and
// close-by-chain paths all read it from there, and the hook that reports the decision runs now, before the first byte moves.
func (v2Observer) Established(f *V2D.Flow, e *V2D.Established) V2D.Tracker {
	// REJECT returns an EOF connection and reaches Established without dialing.
	// A policy decision is not evidence that the network recovered.
	if n := len(e.Chain); n == 0 || (e.Chain[n-1] != "REJECT" && e.Chain[n-1] != "REJECT-DROP") {
		streakEstablished()
	}
	fl := f.Ext.(*v2Flow)
	fl.sync()
	fl.st.mu.Lock()
	if e.Entry != nil {
		fl.st.entry = e.Entry
	}
	entry := fl.st.entry
	fl.st.mu.Unlock()
	chain := append([]string(nil), e.Chain...)
	t := theConns.Join(ConnInfo{
		Network: "tcp", SrcPort: fl.st.port, Host: fl.md.Host, DstIP: fl.md.IP, DstPort: fl.md.Port,
		Rule: e.Rule, RulePayload: e.Payload, Chain: chain, Entry: entryOf(entry, chain), Upload: e.Initial, flow: fl.st,
		InUser: fl.md.InUser, Process: fl.md.Process, ProcessPath: fl.md.ProcessPath,
	}, e.Remote.LocalAddr, e.Kill)
	if !running.Load() {
		// The core stopped while this flow was dialling: its Stop closed the connections that existed then.
		_ = t.Close()
	}
	return t
}

// Failed reports a flow that never reached its destination through the same hook a dial failure of the tunnel uses.
func (v2Observer) Failed(f *V2D.Flow, e *V2D.Failed) {
	streakFailed(e)
	fl := f.Ext.(*v2Flow)
	fl.sync()
	onDialFailed(fl.st, dialFailure{
		Metadata: fl.md, Rule: e.Rule, RulePayload: e.Payload, Chain: e.Chain, Elapsed: e.Elapsed,
		Kind: e.Kind, Reason: e.Reason,
	})
}
