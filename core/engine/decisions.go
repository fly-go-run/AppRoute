package engine

import (
	"encoding/json"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

// Event is the core's side of one app flow, reported to the extension (which joins it to the flow's FlowRecord by
// Port, the synthetic source port it gave the connection). At most two events per connection: one when the rule match
// is known (Closed false, sent when the connection joins the registry) and one when it ends (Closed true); a connection whose
// dial failed has only the end event.
type Event struct {
	// Token is the caller's flow token (OpenTCPFrom); events are joined to flows by it. Port is the synthetic source
	// port of the connection, which only has to be unique among live connections.
	Token uint64
	Port  uint16
	At    time.Time
	// Rule, RulePayload and Chain are set when the connection was registered, or on a
	// failed dial from what the tunnel knew (HasDecision). Chain is ordered outermost group first, final node (or DIRECT / REJECT) last.
	HasDecision bool
	Rule        string
	RulePayload string
	Chain       []string
	// Mode is ModeGlobal or ModeDirect when the rule that decided the flow is the outbound mode's MATCH (ModeHeader), stamped
	// from the published config when the decision was made; empty for every other decision.
	Mode string
	// Upload and Download are the connection's final byte counts (end event, HasBytes) as the registry saw them.
	HasBytes bool
	Upload   int64
	Download int64
	// Failure is the dial-failure kind ("offline", "refused", "timeout", "auth", "dns", "rejected", "strict-direct",
	// "unknown") when the
	// connection never reached its destination (end event only). ElapsedMs is the time spent dialing (HasElapsed).
	Failure    string
	HasElapsed bool
	ElapsedMs  int64
	Closed     bool
	// Host is the destination name the core ended up with when it differs from the one the flow was opened with: the
	// TLS SNI / HTTP Host it sniffed for a flow that arrived with an IP only. DstIP is that flow's original IP. Both
	// are empty when nothing changed.
	Host  string
	DstIP string
	// Reason is a fixed token for a failure the kind alone does not explain: "fake-ip-missing" (kind "dns": the
	// destination was a fake IP of enhanced mode whose domain is gone, so nothing was dialled).
	Reason string
	// Entry is the entry a chained node (C1) really dialled through: the hidden entry group, if any, then the node,
	// reported by the dial itself (patch 19), never read later from the groups' current choice. Empty for a flow that
	// went through no chain.
	Entry []string
	// DNS says how a hijacked port-53 flow was answered (docs/specs/DNS1-port53-hijack.md): "core" (the core's resolver),
	// "doh" (DoH through the route; Chain is the route's chain at the latest query), "fake" (enhanced mode) or "forward" (a
	// non-strict query for an intranet name or split-DNS zone sent unchanged to the resolver the app chose, IN1). Empty for
	// every other flow. DNSAnswered and DNSFailed count the queries (HasDNSCounts, end event only); a failed one got SERVFAIL.
	DNS          string
	HasDNSCounts bool
	DNSAnswered  int64
	DNSFailed    int64

	// Target is the destination the app opened, "host:port" with the name it used or, without one, the address. Set on a
	// connection's events; the C callback leaves it out (the extension joins events to its own flow by Token).
	Target string

	// MissingTargetsChanged marks the one event that is no connection's: the app-policy targets that name no group or
	// node changed after a publish nobody asked for (a subscription refresh, SUB1). Token and Port are 0 and
	// MissingTargets is the new set; the extension re-reads the core's current set, so a late event never carries stale data.
	MissingTargetsChanged bool
	MissingTargets        []string

	// Diagnostic is content-free network evidence, never a flow event.
	Diagnostic          *NetworkDiagnostic
	diagnosticDelivered chan struct{} // optional shutdown delivery barrier

	reserved bool // the end event holds an admission reservation (see reserveEnd)
}

// wireEvent is the JSON the C callback receives. Fields that are unknown are omitted, never zero-filled.
type wireEvent struct {
	Token       uint64    `json:"token"`
	Port        uint16    `json:"port"`
	At          int64     `json:"at"` // Unix milliseconds
	Rule        *string   `json:"rule,omitempty"`
	RulePayload *string   `json:"rulePayload,omitempty"`
	Chain       *[]string `json:"chain,omitempty"`
	Mode        string    `json:"mode,omitempty"`
	Upload      *int64    `json:"upload,omitempty"`
	Download    *int64    `json:"download,omitempty"`
	Failure     string    `json:"failure,omitempty"`
	ElapsedMs   *int64    `json:"elapsedMs,omitempty"`
	Closed      bool      `json:"closed,omitempty"`
	Host        string    `json:"host,omitempty"`
	DstIP       string    `json:"dstIP,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Entry       []string  `json:"entry,omitempty"`
	DNS         string    `json:"dns,omitempty"`
	DNSAnswered *int64    `json:"dnsAnswered,omitempty"`
	DNSFailed   *int64    `json:"dnsFailed,omitempty"`
	// Kind is "missing-targets" for the event that is no connection's (see Event.MissingTargetsChanged); absent otherwise.
	Kind           string             `json:"kind,omitempty"`
	MissingTargets *[]string          `json:"missingTargets,omitempty"`
	Diagnostic     *NetworkDiagnostic `json:"diagnostic,omitempty"`
}

// JSON encodes the event for the Swift side.
func (e Event) JSON() string {
	if e.Diagnostic != nil {
		data, _ := json.Marshal(wireEvent{At: e.At.UnixMilli(), Kind: "network-diagnostic", Diagnostic: e.Diagnostic})
		return string(data)
	}
	w := wireEvent{Token: e.Token, Port: e.Port, At: e.At.UnixMilli(), Closed: e.Closed}
	if e.HasDecision {
		w.Rule, w.RulePayload, w.Chain = &e.Rule, &e.RulePayload, &e.Chain
	}
	if e.HasBytes {
		w.Upload, w.Download = &e.Upload, &e.Download
	}
	w.Mode = e.Mode
	w.Failure = e.Failure
	w.Host, w.DstIP, w.Reason = e.Host, e.DstIP, e.Reason
	w.Entry = e.Entry
	w.DNS = e.DNS
	if e.HasDNSCounts {
		w.DNSAnswered, w.DNSFailed = &e.DNSAnswered, &e.DNSFailed
	}
	if e.MissingTargetsChanged {
		targets := append([]string{}, e.MissingTargets...)
		w.Kind, w.MissingTargets = "missing-targets", &targets
	}
	if e.HasElapsed {
		w.ElapsedMs = &e.ElapsedMs
	}
	data, _ := json.Marshal(w)
	return string(data)
}

// Delivery. Events go through one ordered queue drained by a dedicated goroutine, so the tunnel never waits for the
// handler. The two kinds are treated differently:
//
//   - rule events are best effort: dropped once ruleEventLimit events are queued;
//   - end events are never dropped. Each admitted connection reserves one (reserveEnd) and the reservation is released
//     when the end event has been delivered, so the queue holds at most maxPendingEnds end events plus
//     ruleEventLimit rule events, and a connection that cannot reserve is refused instead (a handler stalled for that
//     many connections is a bug; refusing then fails closed in the extension).
//
// The source-port registry (livePorts) does not depend on delivery: a port is free as soon as its connection ends.
const ruleEventLimit = 2048

var (
	maxPendingEnds int64 = 65536
	pendingEnds    atomic.Int64

	eventMu   sync.RWMutex
	eventSink *eventBus
)

type eventBus struct {
	mu          sync.Mutex
	cond        *sync.Cond
	queue       []Event
	diagnostics int
	closed      bool
}

func newEventBus(h func(Event)) *eventBus {
	b := &eventBus{}
	b.cond = sync.NewCond(&b.mu)
	go b.run(h)
	return b
}

func (b *eventBus) run(h func(Event)) {
	for {
		b.mu.Lock()
		for len(b.queue) == 0 && !b.closed {
			b.cond.Wait()
		}
		if len(b.queue) == 0 {
			b.mu.Unlock()
			return // closed and drained
		}
		// One at a time, so the queue length is the true backlog (the limit below counts what the handler holds too).
		ev := b.queue[0]
		if ev.Diagnostic != nil {
			b.diagnostics--
		}
		b.queue[0] = Event{}
		b.queue = b.queue[1:]
		if len(b.queue) == 0 {
			b.queue = nil // let a long burst's backing array go
		}
		b.mu.Unlock()
		h(ev)
		if ev.diagnosticDelivered != nil {
			close(ev.diagnosticDelivered)
		}
		if ev.reserved {
			pendingEnds.Add(-1)
		}
	}
}

func (b *eventBus) push(ev Event) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ev.Diagnostic != nil {
		if b.diagnostics >= diagnosticQueueLimit {
			return false
		}
		b.diagnostics++
	} else if !ev.Closed && !ev.MissingTargetsChanged && len(b.queue) >= ruleEventLimit {
		return false
	}
	b.queue = append(b.queue, ev)
	b.cond.Signal()
	return true
}

func (b *eventBus) close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Signal()
	b.mu.Unlock()
}

// SetEventHandler delivers events to h, one at a time on a dedicated goroutine. nil stops delivery (events are then
// discarded without being queued). A previous handler first receives the events already queued for it.
func SetEventHandler(h func(Event)) {
	eventMu.Lock()
	defer eventMu.Unlock()
	if eventSink != nil {
		eventSink.close()
		eventSink = nil
	}
	if h != nil {
		eventSink = newEventBus(h)
	}
}

func emitDiagnostic(ev Event) bool {
	eventMu.RLock()
	defer eventMu.RUnlock()
	return eventSink != nil && eventSink.push(ev)
}

func emit(ev Event) {
	eventMu.RLock()
	sink := eventSink
	delivered := sink != nil && sink.push(ev)
	eventMu.RUnlock()
	if !delivered && ev.reserved {
		pendingEnds.Add(-1)
	}
}

// reserveEnd runs at admission: it reserves the slot for the connection's end event. ok is false when too many end
// events are undelivered; reserved is false when nobody listens (no event will be queued, nothing to reserve).
func reserveEnd() (reserved, ok bool) {
	eventMu.RLock()
	listening := eventSink != nil
	eventMu.RUnlock()
	if !listening {
		return false, true
	}
	if pendingEnds.Add(1) > maxPendingEnds {
		pendingEnds.Add(-1)
		return false, false
	}
	return true, true
}

// livePorts holds the synthetic source ports of connections that have not ended yet. A port is the join key between
// a flow and its events, so two live connections never share one.
var livePorts sync.Map

func claimPort(want uint16) (uint16, bool) {
	if want != 0 {
		_, loaded := livePorts.LoadOrStore(want, struct{}{})
		return want, !loaded
	}
	for range 60000 {
		p := nextSrcPort()
		if _, loaded := livePorts.LoadOrStore(p, struct{}{}); !loaded {
			return p, true
		}
	}
	return 0, false
}

type flowState struct {
	diagnostics *networkDiagnosticRun // the run that admitted this flow; never replaced
	pending     *diagnosticPendingTCP
	token       uint64
	port        uint16
	reserved    bool
	strict      bool
	// What the flow was opened with: the hostname the app used, or its destination IP when it used none. Sniffing
	// replaces the destination (clearing the IP), so the events report what changed against these.
	openHost string
	openIP   string

	// md is the flow's metadata, which the sniffed name is read from.
	md *flowMetadata

	mu     sync.Mutex
	info   *ConnInfo // set when the connection joins the registry
	closed bool      // the connection was closed; upload/download are final
	up     int64
	down   int64
	fail   *dialFailure  // set when the dial failed (no connection is registered then)
	entry  []string      // the last entry a chained dial reported (patch 19)
	mode   string        // the outbound mode of the decision, read when the connection joined or the dial failed
	dns    *dnsFlowStats // set for a hijacked TCP 53 flow (no connection is registered then)
}

func init() {
	theConns.SetHooks(onConnAdded, onConnClosed)
}

// liveMode is the outbound mode of the published rules (ModeGlobal, ModeDirect or "" for 规则), replaced by every start and
// apply with the rules they publish. With a mode block the text holds no other MATCH, so a decision whose rule is a MATCH
// is the mode's.
var liveMode atomic.Value // string

func setLiveMode(rules string) { liveMode.Store(ModeOfRules(rules)) }

// modeOf is the mode a decision made by rule (rule type name) with chain (outermost first) is to carry, read when the
// decision is made. The chain has to agree with the live mode: a switch while a connection was still being set up must not
// label a proxied connection 直连 (nor a direct one 全局), so a decision that does not fit gets no mode.
func modeOf(rule string, chain []string) string {
	if rule != "Match" {
		return ""
	}
	m, _ := liveMode.Load().(string)
	switch {
	case m == ModeDirect && len(chain) == 1 && chain[0] == "DIRECT":
		return m
	case m == ModeGlobal && len(chain) > 0 && chain[0] == SelectGroup:
		return m
	}
	return ""
}

// chainedLandings are the landing nodes the running configuration chains (C1), replaced by every start and apply.
var chainedLandings atomic.Pointer[map[string]bool]

func setChainedLandings(chains []ChainStatus) {
	m := map[string]bool{}
	for _, c := range chains {
		m[c.Node] = true
	}
	chainedLandings.Store(&m)
}

// entryOf keeps a reported entry only for a flow whose final node is a chained landing node. The entry is reported when
// the entry connection comes up, so a flow whose landing node then failed and fell back to another exit (a non-strict
// app: landing, then 自动选择, then DIRECT) must not show the failed attempt's entry on the exit it really used.
// chain is outermost first, final node last.
func entryOf(entry, chain []string) []string {
	if len(entry) == 0 || len(chain) == 0 {
		return nil
	}
	if m := chainedLandings.Load(); m == nil || !(*m)[chain[len(chain)-1]] {
		return nil
	}
	return entry
}

// onConnAdded runs when a TCP flow's connection joins the registry: the rule match is known. A UDP association has no
// flowState and reports its own events.
func onConnAdded(info *ConnInfo) {
	st := info.flow
	if st == nil {
		return
	}
	st.mu.Lock()
	// Join publishes the row before this hook; a concurrent stop can close it first.
	// Serialize both observations on the flow so an already closed row cannot stay active.
	st.pending.end()
	st.diagnostics.tcpEstablished(info.Chain, !st.closed)
	st.info = info
	entry := st.entry
	ev := decision(st.token, st.port, info)
	st.mode = modeOf(info.Rule, ev.Chain)
	st.mu.Unlock()
	ev.Mode = st.mode
	ev.Entry = entryOf(entry, ev.Chain)
	ev.Host, ev.DstIP = st.sniffed(st.md)
	ev.Target = st.target()
	ev.At = time.Now()
	emit(ev)
}

// onConnClosed runs once, when a connection leaves the registry (the relay ended or the engine closed it): final counters.
func onConnClosed(info *ConnInfo) {
	traffic.finish(info)
	st := info.flow
	if st == nil {
		return
	}
	st.mu.Lock()
	if len(info.Chain) == 0 || (info.Chain[len(info.Chain)-1] != "REJECT" && info.Chain[len(info.Chain)-1] != "REJECT-DROP") {
		st.diagnostics.tcpClosed(info.Download, st.info != nil)
	}
	st.closed, st.up, st.down = true, info.Upload, info.Download
	st.mu.Unlock()
}

// onDialFailed records why a flow never reached its destination (no connection is registered then).
func onDialFailed(st *flowState, f dialFailure) {
	st.pending.end()
	st.diagnostics.tcpFailed(f.Chain, string(f.Kind))
	st.mu.Lock()
	st.fail = &f
	st.mode = modeOf(f.Rule, f.Chain)
	st.mu.Unlock()
}

// finish runs when the dispatcher has returned: the connection is over. It reports the end event: the decision and
// final bytes if the connection was registered, otherwise (the dial failed, the destination could not be resolved) the failure
// kind or just that it ended.
func (st *flowState) finish() {
	st.pending.end()
	ev := Event{Token: st.token, Port: st.port}
	st.mu.Lock()
	if st.dns != nil {
		ev = st.dns.eventSnapshot()
		st.dns.finalize(&ev)
	} else if info := st.info; info != nil {
		ev = decision(st.token, st.port, info)
		ev.Mode = st.mode
		ev.Host, ev.DstIP = st.sniffed(st.md)
		ev.Entry = entryOf(st.entry, ev.Chain)
		ev.HasBytes = true
		if st.closed {
			ev.Upload, ev.Download = st.up, st.down
		} else {
			ev.Upload, ev.Download = info.Upload, info.Download
		}
		if n := len(ev.Chain); n > 0 && (ev.Chain[n-1] == "REJECT" || ev.Chain[n-1] == "REJECT-DROP") {
			ev.Failure = string("rejected")
		}
	} else if f := st.fail; f != nil {
		ev = Event{Token: st.token, Port: st.port, HasDecision: f.Rule != "" || len(f.Chain) > 0,
			Rule: f.Rule, RulePayload: f.RulePayload, Chain: f.Chain, Mode: st.mode,
			Failure: string(f.Kind), HasElapsed: true, ElapsedMs: f.Elapsed.Milliseconds(), Reason: f.Reason, Entry: entryOf(st.entry, f.Chain)}
		ev.Host, ev.DstIP = st.sniffed(f.Metadata)
	}
	st.mu.Unlock()
	ev.Target = st.target()
	ev.At = time.Now()
	ev.Closed = true
	ev.reserved = st.reserved
	// The port is free the moment the connection ends, whether or not anyone ever reads the event.
	livePorts.Delete(st.port)
	emit(ev)
}

// target is the destination the flow was opened with (Event.Target).
func (st *flowState) target() string {
	h := st.openHost
	if h == "" {
		h = st.openIP
	}
	if h == "" || st.md == nil {
		return ""
	}
	return net.JoinHostPort(h, strconv.Itoa(int(st.md.Port)))
}

// sniffed returns the host the core sniffed for the flow (TLS SNI / HTTP Host) and the IP the flow was opened with, or
// empty strings when the destination name is what the app gave.
func (st *flowState) sniffed(md *flowMetadata) (host, ip string) {
	// A fake IP the core turned back into its domain (enhanced mode) is reported like a sniffed name.
	if md != nil && md.Via == V2D.NameFake && md.Host != "" && st.openIP != "" {
		return md.Host, st.openIP
	}
	if md == nil || md.SniffHost == "" || md.SniffHost == st.openHost {
		return "", ""
	}
	return md.SniffHost, st.openIP
}

// decision reads what the registry recorded. The row's chain is ordered as the event's: outermost group first, node last.
func decision(token uint64, port uint16, info *ConnInfo) Event {
	return Event{Token: token, Port: port, HasDecision: true, Rule: info.Rule, RulePayload: info.RulePayload, Chain: append([]string(nil), info.Chain...)}
}
