package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	D "github.com/miekg/dns"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// DNS on port 53 (docs/specs/DNS1-port53-hijack.md). A query that would leave through a proxy (a captured app asking its
// router or its ISP's resolver, which a node cannot reach) is answered by the core instead of being sent anywhere:
//
//   - enhanced mode issuing fakes: the same answer the DNS proxy gives (fake);
//   - a strict flow: DoH through the exit its route currently resolves to, never anywhere else (doh);
//   - any other flow: the core's own resolvers (core).
//
// Both transports (UDP datagrams below, TCP streams further down) hand raw messages to dnsRoute.answer.

// dnsPort is the port of a DNS server address. A variable so tests can use a port they may bind (as udpQUICPort).
var dnsPort uint16 = 53

// DNS answer paths, the Event.DNS values.
const (
	DNSPathCore = "core"
	DNSPathDoH  = "doh"
	DNSPathFake = "fake"
	// DNSPathForward: a non-strict query for an intranet name or a split-DNS zone, sent unchanged to the resolver the app chose (IN1).
	DNSPathForward = "forward"
)

// ReasonDNSAnswerFailed is the Event.Reason of a flow whose every query failed (failure kind "dns").
const ReasonDNSAnswerFailed = "dns-answer-failed"

// dnsEDNSSize is the UDP size this hop advertises in the OPT of a reply.
const dnsEDNSSize = 1232

var (
	// dnsReplyTimeout bounds what an app waits for one answer; SERVFAIL after it.
	dnsReplyTimeout = 5 * time.Second
	// dnsMaxInflight bounds the queries one flow has in flight; the rest are dropped.
	dnsMaxInflight int32 = 32
	// dnsTCPIdle closes a TCP 53 connection without traffic.
	dnsTCPIdle = 10 * time.Second
	// dnsTCPWrite bounds one reply written to the app.
	dnsTCPWrite = 5 * time.Second
)

// ---- the route of a DNS destination ----

// dnsRoute is what one hijacked destination remembers of its route decision. The exit is computed again for every query:
// a group switched meanwhile must neither answer from the old exit's resolver nor let a strict flow reach DIRECT.
type dnsRoute struct {
	// name is the policy the rule named; exit is what it was when the flow was routed, for the chain of a route whose
	// target is gone. Every query looks the name up again in the published configuration.
	name   string
	exit   V2X.Exit
	nw     V2X.Network
	strict bool
	// byQuery: the resolver address routed DIRECT (e.g. a system resolver for a 跟随默认 app), so each query is
	// matched by its own question name (NoLookup) and proxy-routed domains resolve via DoH through their matched exit.
	byQuery bool
	meta    V2D.Meta
	rule    string
	payld   string
	// dest is the resolver the app sent its queries to and stream says they came over TCP: where a forwarded query (IN1) goes.
	dest   netip.AddrPort
	stream bool
}

// dnsOutcome is what one query came to, for the flow's events.
type dnsOutcome struct {
	path         string
	chain        []string // the route's chain
	rule, payld  string   // optional per-query matched rule (byQuery)
	answered     bool     // an answer (NXDOMAIN and NODATA count); false for SERVFAIL after a failure
	strictDirect bool     // a strict flow whose route resolves to DIRECT
}

// predictedPath is what the flow's first event says before any query was answered.
func (rt *dnsRoute) predictedPath() string {
	if rt.strict || rt.byQuery {
		return DNSPathDoH
	}
	return DNSPathCore
}

// chainFor is the route's chain (outermost first) for every path, so the policy's target shows on the flow's row. Only
// doh is carried by the exit; for core and fake the app shows the chain as the route, not as a connection.
func (rt *dnsRoute) chainFor(string) []string {
	x := rt.current()
	if x == nil {
		x = rt.exit // the target is gone: the last known route is all there is to show
	}
	return V2X.PredictChain(x, rt.nw)
}

// current is the route's target in the published configuration, by name. An apply rebuilds the groups, so the object the
// flow was routed to may be a stale one (still pointing at a member that was replaced or removed); nil when the target is
// gone.
func (rt *dnsRoute) current() V2X.Exit {
	x, _ := exitNamed(rt.name)
	return x
}

// exitTouching is the leaf the groups below x currently resolve to, counting every group on the way as used (lazy
// url-test and fallback groups health-check only while something uses them; a strict DNS lookup is a use).
func exitTouching(x V2X.Exit, nw V2X.Network) V2X.Exit {
	last := x
	for i := 0; i < 16; i++ {
		next := last.Unwrap(nw, true)
		if next == nil {
			break
		}
		last = next
	}
	return last
}

// answer returns the reply to one raw query (nil when there is nothing to send: not even a header, or a response). req is
// the parsed query, nil when it could not be parsed.
func (rt *dnsRoute) answer(ctx context.Context, raw []byte) (reply, req *D.Msg, out dnsOutcome) {
	snapshot := cur.Load()
	req, reply = parseDNSQuery(raw)
	if reply != nil || req == nil {
		return reply, nil, out // FORMERR / NOTIMP / dropped
	}
	// An intranet name or a split-DNS zone (IN1): the resolver the app chose answers it, before any fake or public answer. Per
	// query, never per destination: the next public name on the same resolver keeps the core's answer.
	if rt.wantsForward(req) {
		return rt.forward(ctx, raw, req)
	}
	// Enhanced mode issuing: the DNS proxy's answer. Whatever it declines (ErrNotFake, an unparsable answer) goes on.
	if fakeIssuing.Load() {
		if raw2, err := DNSExchange(raw); err == nil {
			var up D.Msg
			if up.Unpack(raw2) == nil {
				return buildReply(req, &up), req, dnsOutcome{path: DNSPathFake, chain: rt.chainFor(DNSPathFake), answered: true}
			}
		}
	}
	if rt.byQuery {
		return rt.answerByQuery(ctx, snapshot, raw, req)
	}

	// The route's target as published now, not the object from when the flow was routed.
	var leaf V2X.Exit
	if current, ok := snapshotExit(snapshot, rt.name); ok {
		if rt.strict {
			leaf = exitTouching(current, rt.nw)
		} else {
			leaf = V2X.Leaf(current, rt.nw)
		}
	}
	var isReject, isDirect bool
	if leaf != nil {
		kind := leaf.Kind()
		isReject = kind == V2X.KindReject
		isDirect = kind == V2X.KindDirect
	}

	if rt.strict {
		out = dnsOutcome{path: DNSPathDoH, chain: rt.chainFor(DNSPathDoH)}
		switch {
		case isDirect:
			out.strictDirect = true
			return servfail(req), req, out
		case leaf == nil || isReject:
			return servfail(req), req, out
		}
		sr, err := strictResolverFor(snapshot, rt.name)
		if err != nil {
			return servfail(req), req, out
		}
		up, err := sr.Exchange(ctx, upstreamQuery(req))
		if err != nil || up == nil {
			return servfail(req), req, out
		}
		out.answered = true
		return buildReply(req, up), req, out
	}

	out = dnsOutcome{path: DNSPathCore, chain: rt.chainFor(DNSPathCore)}
	if isReject {
		return servfail(req), req, out
	}
	// A plain exchange, not ServeMsg: in EnhancedRestoreOnly the service still has the fake-ip middleware.
	if snapshot == nil || snapshot.dns == nil {
		return servfail(req), req, out
	}
	up, err := snapshot.dns.plain.Exchange(ctx, upstreamQuery(req))
	if err != nil || up == nil {
		return servfail(req), req, out
	}
	out.answered = true
	return buildReply(req, up), req, out
}

// answerByQuery routes a single DNS query by its question name (without doing a lookup) so a 跟随默认 app's
// proxy-routed domains resolve via DoH through their matched proxy exit while direct or undecidable domains forward
// unchanged to the app's resolver.
func (rt *dnsRoute) answerByQuery(ctx context.Context, snapshot *snapshot, raw []byte, req *D.Msg) (*D.Msg, *D.Msg, dnsOutcome) {
	qname := ruleHost(req.Question[0].Name)
	if qname == "" {
		return rt.forward(ctx, raw, req)
	}
	m := rt.meta
	m.Host, m.OpenHost = qname, qname
	m.IP, m.OpenIP, m.Zone = netip.Addr{}, netip.Addr{}, ""
	if m.Port == 0 {
		m.Port = dnsPort
	}
	rn := V2R.UDP
	if rt.stream {
		rn = V2R.TCP
	}
	d, err := theV2Dispatcher().Decide(&V2D.Flow{Meta: m, NoLookup: true}, rn)
	if err != nil || d.Exit == nil {
		return rt.forward(ctx, raw, req)
	}
	chain := V2X.PredictChain(d.Exit, rt.nw)
	leaf := V2X.Leaf(d.Exit, rt.nw)
	if leaf == nil {
		return servfail(req), req, dnsOutcome{path: DNSPathDoH, chain: chain, rule: d.Rule.Type, payld: d.Rule.Payload}
	}
	switch leaf.Kind() {
	case V2X.KindDirect:
		reply, req, out := rt.forward(ctx, raw, req)
		out.rule, out.payld = d.Rule.Type, d.Rule.Payload
		out.chain = chain
		return reply, req, out
	case V2X.KindReject:
		return servfail(req), req, dnsOutcome{path: DNSPathCore, chain: chain, rule: d.Rule.Type, payld: d.Rule.Payload}
	}
	out := dnsOutcome{path: DNSPathDoH, chain: chain, rule: d.Rule.Type, payld: d.Rule.Payload}
	sr, err := strictResolverFor(snapshot, d.Exit.Name())
	if err != nil {
		return servfail(req), req, out
	}
	up, err := sr.Exchange(ctx, upstreamQuery(req))
	if err != nil || up == nil {
		return servfail(req), req, out
	}
	out.answered = true
	return buildReply(req, up), req, out
}

// wantsForward: a non-strict query for an intranet name or a split-DNS zone, to a real resolver address, on a route that is
// not blocked. A strict query never takes this path (it is DoH through the route, never plaintext).
func (rt *dnsRoute) wantsForward(req *D.Msg) bool {
	if rt.strict || !rt.dest.IsValid() || syntheticAddr(rt.dest.Addr()) || !forwardsDNS(req.Question[0].Name) {
		return false
	}
	if cur := rt.current(); cur != nil && V2X.Leaf(cur, rt.nw).Kind() == V2X.KindReject {
		return false
	}
	return true
}

// forward sends the query unchanged to the resolver the app chose, from the core's own socket (the extension's pid guard
// leaves it alone), and answers with its reply under this query's ID. A failure or the 5 s deadline is SERVFAIL.
func (rt *dnsRoute) forward(ctx context.Context, raw []byte, req *D.Msg) (*D.Msg, *D.Msg, dnsOutcome) {
	out := dnsOutcome{path: DNSPathForward, chain: rt.chainFor(DNSPathForward)}
	up, err := forwardExchange(ctx, rt.dest, raw, rt.stream)
	if err != nil || up == nil {
		return servfail(req), req, out
	}
	out.answered = true
	reply := buildReply(req, up)
	reply.Truncated = up.Truncated // buildReply clears it; a cut reply from the resolver must make the client retry over TCP
	return reply, req, out
}

// forwardExchange is one query and its reply over a fresh socket to dest. The reply must be a response to this query
// (same ID, one matching question); anything else is ignored until the deadline.
func forwardExchange(ctx context.Context, dest netip.AddrPort, raw []byte, stream bool) (*D.Msg, error) {
	network := "udp"
	if stream {
		network = "tcp"
	}
	conn, err := dialPlain(ctx, network, dest.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Unblock a read when the context ends before the deadline (the flow was closed).
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	id := binary.BigEndian.Uint16(raw[:2])
	var asked D.Question
	var q D.Msg
	if q.Unpack(raw) == nil && len(q.Question) == 1 {
		asked = q.Question[0]
	}
	matches := func(m *D.Msg) bool {
		return m.Response && m.Id == id && len(m.Question) == 1 && strings.EqualFold(m.Question[0].Name, asked.Name) && m.Question[0].Qtype == asked.Qtype
	}
	if stream {
		framed := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(raw)), uint16(len(raw)))
		if _, err := conn.Write(append(framed, raw...)); err != nil {
			return nil, err
		}
		br := bufio.NewReader(conn)
		for {
			var head [2]byte
			if _, err := io.ReadFull(br, head[:]); err != nil {
				return nil, err
			}
			msg := make([]byte, binary.BigEndian.Uint16(head[:]))
			if _, err := io.ReadFull(br, msg); err != nil {
				return nil, err
			}
			var m D.Msg
			if m.Unpack(msg) == nil && matches(&m) {
				return &m, nil
			}
		}
	}
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		var m D.Msg
		if m.Unpack(buf[:n]) == nil && matches(&m) {
			return &m, nil
		}
	}
}

// ---- the messages ----

// dnsQueryHost extracts the normalized question domain from a raw DNS query datagram, or "" when raw is not a valid query.
func dnsQueryHost(raw []byte) string {
	req, reply := parseDNSQuery(raw)
	if reply != nil || req == nil || len(req.Question) == 0 {
		return ""
	}
	return ruleHost(req.Question[0].Name)
}

// parseDNSQuery returns the parsed query, or the error reply to send (FORMERR / NOTIMP). Both nil: drop it (not even a
// header, or a response).
func parseDNSQuery(raw []byte) (req, errReply *D.Msg) {
	if len(raw) < 12 {
		return nil, nil
	}
	if raw[2]&0x80 != 0 { // QR: a response is not a query
		return nil, nil
	}
	rd := raw[2]&0x01 != 0
	opcode := int(raw[2]>>3) & 0xF
	bare := func(rcode int) *D.Msg {
		m := new(D.Msg)
		m.Id = binary.BigEndian.Uint16(raw[:2])
		m.Response, m.Opcode, m.Rcode = true, opcode, rcode
		m.RecursionDesired, m.RecursionAvailable = rd, true
		return m
	}
	if opcode != D.OpcodeQuery {
		return nil, bare(D.RcodeNotImplemented)
	}
	m := new(D.Msg)
	if err := m.Unpack(raw); err != nil || len(m.Question) != 1 {
		return nil, bare(D.RcodeFormatError)
	}
	if m.Question[0].Qclass != D.ClassINET {
		return nil, bare(D.RcodeNotImplemented)
	}
	return m, nil
}

// upstreamQuery is the question alone, with a fresh ID: the client's ID, flags and options belong to the client's hop.
func upstreamQuery(req *D.Msg) *D.Msg {
	q := req.Question[0]
	m := new(D.Msg)
	m.SetQuestion(q.Name, q.Qtype)
	m.RecursionDesired = true
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		m.SetEdns0(dnsEDNSSize, true)
	}
	return m
}

// buildReply makes the reply of this query from an upstream answer, which may be shared or cached and carry another
// query's ID, question and options: the ID and question are the query's, the RCODE is the upstream's, RA is set and this
// hop's OPT is rebuilt from the query's.
func buildReply(req, up *D.Msg) *D.Msg {
	out := up.Copy()
	do := false
	if opt := req.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	out.Id = req.Id
	out.Response, out.Opcode = true, D.OpcodeQuery
	out.Authoritative, out.Truncated = false, false
	out.RecursionDesired, out.RecursionAvailable = req.RecursionDesired, true
	out.CheckingDisabled = req.CheckingDisabled
	out.AuthenticatedData = out.AuthenticatedData && do
	out.Question = []D.Question{req.Question[0]}
	extra := out.Extra[:0:0]
	for _, rr := range out.Extra {
		if rr.Header().Rrtype != D.TypeOPT {
			extra = append(extra, rr)
		}
	}
	out.Extra = extra
	if req.IsEdns0() != nil {
		out.SetEdns0(dnsEDNSSize, do)
	} else if out.Rcode > 0xF {
		out.Rcode = D.RcodeServerFailure // an extended RCODE needs an OPT the client did not ask for
	}
	return out
}

func servfail(req *D.Msg) *D.Msg {
	m := new(D.Msg)
	m.SetRcode(req, D.RcodeServerFailure)
	m.RecursionAvailable = true
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(dnsEDNSSize, opt.Do())
	}
	return m
}

// udpSize is the size a UDP reply may have: the client's EDNS0 size clamped to 512..1232, else 512.
func udpSize(req *D.Msg) int {
	if req != nil {
		if opt := req.IsEdns0(); opt != nil {
			return min(max(int(opt.UDPSize()), 512), 1232)
		}
	}
	return 512
}

// packUDP cuts the reply to the client's size (TC set when something had to go, so the client retries over TCP).
func packUDP(reply, req *D.Msg) []byte {
	reply.Truncate(udpSize(req))
	b, err := reply.Pack()
	if err != nil {
		return packServfail(reply)
	}
	return b
}

// packStream packs a reply for TCP: no truncation.
func packStream(reply *D.Msg) []byte {
	reply.Compress = true
	b, err := reply.Pack()
	if err != nil {
		return packServfail(reply)
	}
	return b
}

func packServfail(reply *D.Msg) []byte {
	m := new(D.Msg)
	m.Id, m.Response, m.Rcode = reply.Id, true, D.RcodeServerFailure
	m.Question = reply.Question
	m.RecursionAvailable = true
	b, _ := m.Pack()
	return b
}

// ---- events and counters of a flow's queries ----

// dnsFlowStats are the DNS facts of one flow, shared by its destinations and its in-flight queries.
type dnsFlowStats struct {
	token uint64
	port  uint16

	mu           sync.Mutex
	rule, payld  string
	mode         string
	path         string
	chain        []string
	reported     string // path + chain of the last event
	answered     int64
	failed       int64
	strictDirect bool
	up, down     int64
}

func (s *dnsFlowStats) key() string {
	k := s.path + "\x00" + s.rule + "\x00" + s.payld
	for _, c := range s.chain {
		k += "\x00" + c
	}
	return k
}

// first records the route decision before any query (the row appears at once).
func (s *dnsFlowStats) first(rt *dnsRoute) Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rule, s.payld = rt.rule, rt.payld
	s.path, s.chain = rt.predictedPath(), rt.chainFor(rt.predictedPath())
	s.mode = modeOf(s.rule, s.chain)
	s.reported = s.key()
	return s.eventLocked()
}

// record counts one query. changed says the flow's decision (path or chain) differs from the last event, which is
// returned to be emitted.
func (s *dnsFlowStats) record(rt *dnsRoute, out dnsOutcome, in, reply int) (ev Event, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if out.path != "" {
		if out.rule != "" {
			s.rule, s.payld = out.rule, out.payld
		} else {
			s.rule, s.payld = rt.rule, rt.payld
		}
		s.path, s.chain = out.path, out.chain
		s.mode = modeOf(s.rule, s.chain)
		if out.answered {
			s.answered++
		} else {
			s.failed++
		}
		s.strictDirect = out.strictDirect
	}
	s.up += int64(in)
	s.down += int64(reply)
	if k := s.key(); k != s.reported {
		s.reported = k
		return s.eventLocked(), true
	}
	return Event{}, false
}

func (s *dnsFlowStats) eventSnapshot() Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eventLocked()
}

func (s *dnsFlowStats) eventLocked() Event {
	return Event{Token: s.token, Port: s.port, At: time.Now(), HasDecision: true, Rule: s.rule, RulePayload: s.payld, Mode: s.mode,
		Chain: append([]string{}, s.chain...), DNS: s.path}
}

// finalize completes the end event of a flow whose decision is a DNS one: the counters, the bytes, and the failure of a
// flow that never got an answer.
func (s *dnsFlowStats) finalize(ev *Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.DNS, ev.HasDNSCounts = s.path, true
	ev.DNSAnswered, ev.DNSFailed = s.answered, s.failed
	ev.HasBytes = true
	ev.Upload += s.up
	ev.Download += s.down
	ev.Failure, ev.Reason = "", ""
	if s.answered == 0 && s.failed > 0 {
		if s.strictDirect {
			ev.Failure = string("strict-direct")
		} else {
			ev.Failure, ev.Reason = string("dns"), ReasonDNSAnswerFailed
		}
	}
}

// ---- UDP port 53 ----

// dnsQuery answers one datagram on its own goroutine. The slot is taken before the goroutine starts, so a flood cannot
// start more than dnsMaxInflight of them; a query over the bound is dropped and counted.
func (f *udpFlow) dnsQuery(rt *dnsRoute, dst udpAddr, payload []byte) {
	if f.dnsSlots.Add(1) > dnsMaxInflight {
		f.dnsSlots.Add(-1)
		udpDrops.queueFull.Add(1)
		return
	}
	query := append([]byte(nil), payload...) // the read buffer is reused
	go func() {
		defer f.dnsSlots.Add(-1)
		ctx, cancel := context.WithTimeout(f.ctx, dnsReplyTimeout)
		reply, req, out := rt.answer(ctx, query)
		cancel()
		if reply == nil {
			udpDrops.malformed.Add(1)
			return
		}
		b := packUDP(reply, req)
		if ev, changed := f.dns.record(rt, out, len(query), len(b)); changed {
			f.mu.Lock()
			live := !f.closed
			if live {
				copied := ev
				f.good = &copied
			}
			f.mu.Unlock()
			if live {
				emit(ev)
			}
		}
		f.touch()
		// The reply comes from the address the app asked, as from the resolver itself.
		f.deliverReply(netip.AddrPortFrom(dst.ip, dst.port), b)
	}()
}

// ---- TCP port 53 ----

// dnsStreams are the open hijacked TCP connections; Stop closes them (they are no rows of the connection registry).
var dnsStreams sync.Map // net.Conn -> struct{}

func closeAllDNSStreams() {
	dnsStreams.Range(func(k, _ any) bool {
		_ = k.(net.Conn).Close()
		return true
	})
}

// dnsStreamRoute decides whether a TCP flow to port 53 is hijacked: a proxy outcome, a strict flow that resolves to
// DIRECT (each query then gets SERVFAIL), or a FlagDNSByQuery flow whose queries are routed per domain. Anything else,
// errors included, goes to the dispatcher as before.
func dnsStreamRoute(md *flowMetadata, flags Flags, ownerContext ...context.Context) *dnsRoute {
	strict := flags&FlagStrict != 0
	// The decision reports nothing and the rules never read the flow's own state (Flow.Ext), so the metadata is all it takes.
	flow := &V2D.Flow{Meta: md.Meta}
	if len(ownerContext) > 0 {
		flow.Context = ownerContext[0]
	}
	d, err := theV2Dispatcher().Decide(flow, V2R.TCP)
	if err != nil || d.Exit == nil {
		return nil
	}
	rt := &dnsRoute{name: d.Exit.Name(), exit: d.Exit, nw: V2X.TCP, strict: strict, stream: true, rule: d.Rule.Type, payld: d.Rule.Payload}
	if ip := d.Meta.IP; ip.IsValid() {
		if d.Meta.Zone != "" {
			ip = ip.WithZone(d.Meta.Zone)
		}
		rt.dest = netip.AddrPortFrom(ip, d.Meta.Port)
	}
	switch V2X.Leaf(d.Exit, V2X.TCP).Kind() {
	case V2X.KindProxy:
		return rt
	case V2X.KindDirect:
		if strict {
			return rt
		}
		if flags&FlagDNSByQuery != 0 && !md.Direct {
			rt.byQuery = true
			rt.meta = md.Meta
			return rt
		}
	}
	return nil
}

// serveDNSStream answers length-prefixed queries on the socket pair until the app closes it, it is idle for dnsTCPIdle
// or the core stops. Queries are answered concurrently (up to dnsMaxInflight); replies are written one at a time.
func serveDNSStream(conn net.Conn, rt *dnsRoute, stats *dnsFlowStats, owner ...*networkDiagnosticRun) {
	diagnostic := activeDiagnostics.Load()
	if len(owner) > 0 {
		diagnostic = owner[0]
	}
	// Keep this stream's observation owner across Stop/Start, without changing the existing per-query timeout or
	// cancellation semantics (the run context intentionally does not cancel DNS stream queries).
	queryBase := withDiagnosticOwner(context.Background(), diagnostic)
	dnsStreams.Store(conn, struct{}{})
	defer dnsStreams.Delete(conn)
	defer conn.Close()

	if running.Load() && !rt.byQuery {
		emit(stats.first(rt))
	}
	var (
		wmu      sync.Mutex
		inflight atomic.Int32
		wg       sync.WaitGroup
	)
	defer wg.Wait()
	br := bufio.NewReader(conn)
	for running.Load() {
		_ = conn.SetReadDeadline(time.Now().Add(dnsTCPIdle))
		var head [2]byte
		if _, err := io.ReadFull(br, head[:]); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && inflight.Load() > 0 {
				continue
			}
			return
		}
		n := int(binary.BigEndian.Uint16(head[:]))
		if n == 0 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(br, msg); err != nil {
			return
		}
		if inflight.Add(1) > dnsMaxInflight {
			inflight.Add(-1)
			udpDrops.queueFull.Add(1)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer inflight.Add(-1)
			ctx, cancel := context.WithTimeout(queryBase, dnsReplyTimeout)
			reply, _, out := rt.answer(ctx, msg)
			cancel()
			if reply == nil {
				udpDrops.malformed.Add(1)
				return
			}
			b := packStream(reply)
			if ev, changed := stats.record(rt, out, len(msg), len(b)); changed && running.Load() {
				emit(ev)
			}
			framed := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(b)), uint16(len(b)))
			framed = append(framed, b...)
			wmu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(dnsTCPWrite))
			_, err := conn.Write(framed)
			wmu.Unlock()
			if err != nil {
				_ = conn.Close()
			}
		}()
	}
}

func snapshotExit(s *snapshot, name string) (V2X.Exit, bool) {
	if s == nil {
		return nil, false
	}
	return s.Exit(name)
}
