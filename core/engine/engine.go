package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

const Version = "AppRoute core 2"

var (
	// Held for writing by Start, Stop, Reload, UpdateNodes and Apply, and for reading by Status, MissingTargets,
	// PreviewRoute, prefetchRuleSets and catchUpRuleSets: readers observe the process-wide tables a start or an apply
	// replaces (hosts, resolver, rules) without interrupting MatchDirect's TryRLock. MatchDirect (BP1, asked at flow
	// entry) only tries the read lock and answers no when it is not free.
	mu          sync.RWMutex
	running     atomic.Bool
	portCounter atomic.Uint32
	// The running core's options (rules replaced by each reload) and imported nodes, guarded by mu.
	current     Options
	currentNode nodeSet
	// Policy targets reported missing by the last Start or Reload, guarded by mu.
	lastMissing []string
	// The running rule-set providers by set name and the definitions they were built from, guarded by mu.
	liveSets map[string]*liveRuleSet
	// The systemDNSDomains the running resolver was started with (mihomo reads nameserver-policy at start only).
	appliedDNS []string
	// Redacted reason the last Start failed ("" after a successful one), guarded by mu. Reported by Status.
	lastStartError string
)

// beforeServeHook, for tests, runs in an admitted TCP flow's goroutine before it is served: a test holds it there across a
// Stop and a Start.
var beforeServeHook func()

// beforeRunningHook, for tests, runs after the configuration is applied and before the core is marked running: the moment a cold
// start spends downloading geodata, in which the providers' first checks may already run.
var beforeRunningHook func()

// Start builds the configuration from o, applies it and waits until the REST controller answers.
// It is idempotent: a running core is stopped first. On error nothing keeps running.
func Start(o Options) (BuildInfo, error) {
	return StartOwned(ReserveGeneration(), o)
}

func startLocked(o Options) (info BuildInfo, err error) {
	return startLockedCtx(context.Background(), o)
}

func startLockedCtx(startCtx context.Context, o Options) (info BuildInfo, err error) {
	defer dropParsedRuleSets()
	stopLocked()
	// What Status reports: the error text of the failed start (a rule error carries a line number only), cut to 300 bytes.
	defer func() {
		if err == nil {
			lastStartError = ""
			return
		}
		lastStartError = err.Error()
		if len(lastStartError) > 300 {
			lastStartError = lastStartError[:300]
		}
	}()
	if o.HomeDir == "" {
		return info, errors.New("home directory is empty")
	}
	if err := os.MkdirAll(o.HomeDir, 0o700); err != nil {
		return info, fmt.Errorf("create home directory: %w", err)
	}
	selectionTxn.Lock()
	defer selectionTxn.Unlock()
	store := loadSelections(o.HomeDir)
	prof, err := ParseProfile(o.Profile)
	if err != nil {
		return info, err
	}
	o = tailscaleOnlyOptions(o, prof)
	o, _, err = migrateRawGEO(o, prof)
	if err != nil {
		return info, err
	}
	// Subscriptions start from their caches (no network); an empty or unreadable cache starts that source empty and its
	// first download runs in the background once the core is up.
	sources := loadSubscriptions(o)
	ns, info, err := buildNodeSet(o, subNodesOf(sources))
	if err != nil {
		for _, s := range sources {
			s.stop()
		}
		return info, err
	}
	stopSources := func() {
		for _, s := range sources {
			s.stop()
		}
	}
	// Rule sets start on local files only: a missing or unparsable cache file is replaced from the bundled snapshot
	// (built-in sets), so a start never waits for the network and never runs with an empty set.
	prefetchStartSetsCtx(startCtx, ns.sets, o)
	if err := prepareRuleSets(ns.sets, nil, o); err != nil {
		stopSources()
		return info, err
	}

	candidate, err := prepareCandidate(o, ns, nil, nil)
	if err != nil {
		stopSources()
		return info, err
	}
	defer candidate.discard()
	info = candidate.info
	resetNetworkState()
	dnsResources, err := newDNSSetFromConfig(nativeDNSConfigFor(ns, o))
	if err != nil {
		stopSources()
		return info, err
	}
	defer func() {
		if err != nil {
			dnsResources.close()
			if dnsResources.names.pool != nil {
				_ = dnsResources.names.pool.Close()
			}
		}
	}()
	dnsResources.names.pool, err = openFakeState(o.HomeDir)
	if err != nil {
		stopSources()
		return info, err
	}
	next := candidate.next
	next.dns, next.names = dnsResources, dnsResources.names
	exits, sets := next.exits, next.sets
	live := map[string]*liveRuleSet{}
	for _, d := range ns.sets {
		live[d.Name] = &liveRuleSet{def: d, provider: sets[d.Name]}
	}
	stagedSelections := restoreNativeSelections(exits, nil, ns, store.values, pendingSelections(), nil)
	publishNative(next)
	// Listening is synchronous: a caller that sees Start succeed can connect, and a port that is taken fails the start.
	// Standalone daemons (DeferController) bind their data-plane listeners first and call StartController afterward so
	// readiness probes never observe an open controller before DNS/REDIRECT/TPROXY are listening.
	if !o.DeferController {
		if err := startRESTAddr(o.ControllerAddr, o.ControllerPort, o.ControllerSecret); err != nil {
			stopLocked()
			stopSources()
			return info, err
		}
	}
	var wantMixedPort int
	if prof != nil {
		wantMixedPort = prof.MixedPort
	}
	mixed, err := prepareMixedPort(wantMixedPort, o.ControllerPort)
	if err != nil {
		stopLocked()
		stopSources()
		return info, err
	}
	defer mixed.discard()
	if err := store.save(stagedSelections); err != nil {
		stopLocked()
		stopSources()
		return info, err
	}
	selections = store
	candidate.committed = true
	candidate.nodes.commit()
	mixed.commit()
	startNativeGroups(exits)
	setIntranetUser(ns.intranet)
	current, currentNode, lastMissing, liveSets, appliedDNS = o, ns, info.MissingTargets, live, ns.dnsDomains
	setChainedLandings(ns.chains)
	setLiveMode(o.Rules)
	for _, src := range sources {
		src.groupDrops = ns.subDropped[src.id]
	}
	subscriptionsDormant.Store(tailscaleOnly(prof))
	installSubscriptions(sources, o.HomeDir)
	traffic.start(o.HomeDir)
	if hook := beforeRunningHook; hook != nil {
		hook()
	}
	startNetworkDiagnostics()
	running.Store(true)
	for _, s := range sets {
		s.Start()
	}
	logV2Summary("start", o.HomeDir, ns)
	// The pending choices were applied by this start: a later start inside the run (a retry, a restart) must not replay them
	// over choices made since. A start that failed above leaves them for its retry.
	SetPendingSelections(nil)
	resetFailureStreak()
	networkStarted()
	startRecheckWatch()
	startChoiceWatch()
	enhancedStarted()
	if ns.tailscale != nil {
		startTailscale(o.HomeDir)
	}
	applyTailscaleForwards(ns.tailscaleForwards)
	return info, nil
}

// StartController binds and starts the REST controller for a core started with Options.DeferController.
func StartController() error {
	mu.Lock()
	defer mu.Unlock()
	if !running.Load() {
		return errors.New("core is not running")
	}
	return startRESTAddr(current.ControllerAddr, current.ControllerPort, current.ControllerSecret)
}

// MissingTargets returns the app-policy targets that named no group or node in the last Start or Reload.
// Their rules route to REJECT.
func MissingTargets() []string {
	mu.RLock()
	defer mu.RUnlock()
	return append([]string(nil), lastMissing...)
}

// Reload replaces the routing rules of the running core. Proxies, groups (and the Selector's choice), rule-set
// providers, the controller, DNS and every open connection are left alone: hub/executor.ApplyConfig is deliberately
// not used, because it rebuilds all proxy objects (dropping the selection), resets the DNS resolver connections and
// suspends the tunnel, while this only swaps the rule list that new connections are matched against. The new rules
// are parsed first; on error the previous rules stay active. It is Apply with the nodes and the profile unchanged.
func Reload(rules string) (missing []string, err error) {
	mu.Lock()
	defer mu.Unlock()
	if !running.Load() {
		return nil, errors.New("core is not running")
	}
	res, err := applyLocked(current.ShareLinks, rules, current.Profile)
	return res.MissingTargets, err
}

// Status is a small JSON object for the extension's status query: {"running":bool} plus "error" (the redacted reason
// of the last failed Start; absent when none) and, while running, "ruleSets" (RuleSetStatus per set: entries, last update,
// last error kind; never a URL), "groupIssues" (profile groups without members), "chains" (ChainStatus per chain: node, entry, hidden entry group, problem; never an address) and "dnsAtNextStart" (the profile's
// systemDNSDomains differ from what the running resolver was started with) and "fakeIPPersistFailing" / "fakeIPPersistErrors" (only while saving the fake-IP pool fails, enhanced.go) and "traffic" (today's bytes through the core, TrafficToday: the local day, proxy and direct) and "v2" (the
// content-free V2 summary line of the last start or apply, v2summary.go). It never holds share links, rule text or
// credentials.
func Status() string {
	// Before the lock: it asks the node, which must never wait for a start or an apply that holds the lock.
	summary := tailscaleSummary()
	mu.RLock()
	defer mu.RUnlock()
	out := map[string]any{"running": running.Load(), "network": NetworkStatus()}
	if lastStartError != "" {
		out["error"] = lastStartError
	}
	if running.Load() {
		if sets := ruleSetStatuses(liveSets, currentNode.sets); len(sets) > 0 {
			out["ruleSets"] = sets
		}
		if len(currentNode.info.GroupIssues) > 0 {
			out["groupIssues"] = currentNode.info.GroupIssues
		}
		if len(currentNode.chains) > 0 {
			out["chains"] = currentNode.chains
		}
		if len(subList) > 0 || len(currentNode.localStates) > 0 {
			out["subscriptions"] = subscriptionStatuses()
		}
		if !reflect.DeepEqual(nonNil(appliedDNS), nonNil(currentNode.dnsDomains)) {
			out["dnsAtNextStart"] = true
		}
		if summary != nil {
			out["tailscale"] = summary
		}
		if len(current.geoMigrations) > 0 {
			out["geoMigrations"] = current.geoMigrations
		}
		if failing, count := fakePersistStatus(); failing {
			out["fakeIPPersistFailing"] = true
			out["fakeIPPersistErrors"] = count
		}
		out["traffic"] = trafficTodayStatus()
		if line := lastSummary.Load(); line != nil {
			out["v2"] = *line
		}
	}
	data, _ := json.Marshal(out)
	return string(data)
}

// UpdateNodes replaces the imported nodes of the running core in place. The share links are re-imported with the same
// validation as Start; a node whose definition did not change keeps its proxy object (so its open connections, health
// state and everything that points at it stay as they are), new and changed nodes get new objects, and the groups are
// rebuilt over the result (a select group's choice survives when its node still exists). Nodes that disappeared stay
// registered until the new rules are in, then they are removed and their connections closed. It is Apply with the
// rules and the profile unchanged; everything that can fail runs before anything is swapped, so on error the previous
// nodes and rules stay active. It returns the policy targets that name no group or node any more (those policies route
// to REJECT, as in Reload).
func UpdateNodes(shareLinks string) (missing []string, err error) {
	mu.Lock()
	defer mu.Unlock()
	if !running.Load() {
		return nil, errors.New("core is not running")
	}
	res, err := applyLocked(shareLinks, current.Rules, current.Profile)
	return res.MissingTargets, err
}

// connsThrough returns the ids of the open connections whose chain or chained-node entry passes through one of the named nodes. The ids are taken
// now so a later close catches these connections and not what a new object of the same name carries afterwards.
func connsThrough(names map[string]bool) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	rows, _ := theConns.Connections()
	out := map[string]bool{}
	for i := range rows {
		if chainHasAny(rows[i].Chain, names) || chainHasAny(rows[i].Entry, names) {
			out[rows[i].ID] = true
		}
	}
	return out
}

// closeConns closes the connections with these ids and returns how many it closed.
func closeConns(ids map[string]bool) int {
	if len(ids) == 0 {
		return 0
	}
	return theConns.CloseWhere(func(c *ConnInfo) bool { return ids[c.ID] })
}

func chainHasAny(chain []string, names map[string]bool) bool {
	for _, n := range chain {
		if names[n] {
			return true
		}
	}
	return false
}

// Stop shuts the core down: no new flows, open connections closed, controller closed.
func Stop() {
	requestedGeneration.Add(1)
	mu.Lock()
	diagnosticRun := activeDiagnostics.Load()
	stopLocked()
	// A stop is for good (a restart is Start, which stops first by itself): the extension applies the connectivity again
	// before the next start.
	resetNetworkAfterStop()
	mu.Unlock()
	diagnosticRun.waitStopped()
}

func copyMap[K comparable, V any](m map[K]V) map[K]V {
	out := make(map[K]V, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func stopLocked() {
	previous := cur.Load()
	stopMixedProxy()   // release loopback mixed port immediately on stop/restart
	stopREST()         // first: nothing asks the controller while the rest is torn down, and an immediate Start can rebind the port
	running.Store(false)
	endRun()           // every pending dial ends now: nobody waits for it any more (A1)
	enhancedStopping() // saves the fake pool's cursor while the pool still exists; running is already false
	unpublish()        // a flow that is still dialling gets no configuration and fails
	stopRecheckWatch()
	stopChoiceWatch()
	theConns.CloseAll() // close all active streams BEFORE closeTailscale / node Close so tsnet does not linger
	closeAllUDPFlows()
	if previous != nil {
		closeNativeGroups(previous.exits, nil)
	}
	for _, l := range liveSets {
		_ = l.provider.Close()
	}
	liveSets = nil
	setLiveMode("")
	stopSubscriptions()
	closeTailscale()
	subscriptionsDormant.Store(false)
	for _, n := range liveNodes {
		_ = n.Close()
	}
	liveNodes = map[string]*nodeExit{}
	traffic.stop() // after every connection closed and reported its final bytes
	closeAllDNSStreams()
	resetDoHResolvers()
	if previous != nil && previous.dns != nil {
		previous.dns.close()
	}
	stopNetworkDiagnostics()
}

// ErrPortInUse: the requested source port belongs to a live connection. Pick another.
var ErrPortInUse = errors.New("source port in use")

// ErrEventBacklog: too many connection-end events are waiting for the event handler.
var ErrEventBacklog = errors.New("event backlog full")

func releaseEnd(reserved bool) {
	if reserved {
		pendingEnds.Add(-1)
	}
}

// Identity is what the extension knows about the app that opened a flow.
type Identity struct {
	Process     string // executable basename, matched by PROCESS-NAME
	ProcessPath string // full executable path, matched by PROCESS-PATH(-WILDCARD/-REGEX)
	User        string // bundle id or signing identifier, matched by IN-USER
}

// OpenTCP hands one app TCP flow to the core. It returns the Swift side of a Unix socket pair; bytes written to it
// travel to the destination through whatever policy the rules pick, and bytes read from it come back.
// The core side is closed when the connection ends, which the caller sees as EOF.
func OpenTCP(host string, port uint16, id Identity) (int, error) {
	return OpenTCPFrom(host, port, id, 0, 0)
}

// OpenTCPFrom is OpenTCP with a caller-chosen synthetic source port (metadata.SrcPort), which is also the key of the
// connection's metadata (the controller's `/connections` shows it as sourcePort). The port must not belong to a live
// connection (the call fails with ErrPortInUse if it does); 0 picks a free one. token is echoed in the connection's
// Events: the caller joins events to its flows by it, so a port can be reused as soon as its connection has ended.
func OpenTCPFrom(host string, port uint16, id Identity, srcPort uint16, token uint64) (int, error) {
	return OpenTCPWithFlags(host, port, id, srcPort, token, 0)
}

// Flags are per-flow options the extension passes with the destination, a bitmask so more can be added.
type Flags uint32

const (
	// FlagStrict: the app is in strict mode. The flow is never dialled when its policy currently resolves to DIRECT
	// (also through nested groups): it ends with failure "strict-direct" instead.
	FlagStrict Flags = 1 << 0
	// FlagDirect: the flow leaves DIRECT without matching rules (Meta.Direct). Enhanced mode uses
	// it for a flow to a fake IP whose app is set to 直连 or while routing is paused: the host is still restored from
	// the fake pool, so DIRECT resolves the real name. Never combined with FlagStrict (a strict flow never exits DIRECT).
	FlagDirect Flags = 1 << 1
	// FlagDNSByQuery: a port-53 DNS flow whose resolver address may route DIRECT (e.g. a system resolver for a 跟随默认
	// app), but whose queried domain should be matched per query so proxy-routed domains resolve via DoH through their
	// matched proxy exit instead of leaking to the local resolver.
	FlagDNSByQuery Flags = 1 << 2
)

// ErrStrictDirect: a flow cannot be both strict and direct.
var ErrStrictDirect = errors.New("strict and direct flags cannot be combined")

// OpenTCPWithFlags is OpenTCPFrom with per-flow flags.
func OpenTCPWithFlags(host string, port uint16, id Identity, srcPort uint16, token uint64, flags Flags) (int, error) {
	return OpenTCPWithHint(host, port, id, srcPort, token, flags, "")
}

// OpenTCPWithHint is OpenTCPWithFlags with the address the system resolved for a flow the app opened by host name
// (the extension's remote endpoint, an IP literal; "" when there is none). Only DIRECT uses it: a host under an intranet
// suffix or in a split-DNS zone dials it alone (IN1, N4 C); any other name dials it beside the direct resolver's answer
// after a short head start, and alone when that lookup fails (A1). It is ignored for an IP destination, a proxy and a
// synthetic (fake or 198.18.0.0/15) address.
func OpenTCPWithHint(host string, port uint16, id Identity, srcPort uint16, token uint64, flags Flags, hint string) (int, error) {
	// The run is taken here, before running is read and before the flow's goroutine exists: Stop clears running before it
	// ends the run, so a flow admitted while running is set holds a run that Stop will end, even when its goroutine only
	// gets to serve after that Stop and the next Start (A1 §3a).
	life := theRun.Load()
	run := life.ctx
	if !running.Load() {
		return -1, errors.New("core is not running")
	}
	if host == "" || port == 0 {
		return -1, errors.New("missing destination")
	}
	if flags&FlagStrict != 0 && flags&FlagDirect != 0 {
		return -1, ErrStrictDirect
	}
	reserved, ok := reserveEnd()
	if !ok {
		return -1, ErrEventBacklog
	}
	srcPort, ok = claimPort(srcPort)
	if !ok {
		releaseEnd(reserved)
		return -1, ErrPortInUse
	}
	md := &flowMetadata{Network: "tcp", Meta: destinationMeta(host, port, id, flags)}
	md.SrcPort = srcPort
	st := &flowState{diagnostics: life.diagnostics.Load(), token: token, reserved: reserved, strict: flags&FlagStrict != 0, md: md, openHost: md.OpenHost}
	if md.IP.IsValid() {
		st.openIP = md.IP.String()
	} else {
		md.SystemAddr = systemAddrFor(hint)
	}

	swiftFD, coreConn, err := socketPair()
	if err != nil {
		livePorts.Delete(srcPort)
		releaseEnd(reserved)
		return -1, err
	}
	st.port = srcPort
	st.pending = st.diagnostics.beginPendingTCP()
	dnsLookup := port == dnsPort && md.IP.IsValid()
	go func() {
		// Returns when the connection is over; the registry's hooks and the dispatcher's observer have filled st by then.
		// A DNS server address is decided here, off the open path, so the call above returned at once: a query that
		// would leave through a proxy is answered by the core (DNS1), everything else goes to the tunnel as before.
		if dnsLookup {
			if rt := dnsStreamRoute(md, flags, run); rt != nil {
				st.pending.end()
				st.dns = &dnsFlowStats{token: token, port: srcPort}
				serveDNSStream(coreConn, rt, st.dns, st.diagnostics)
				st.finish()
				return
			}
		}
		if hook := beforeServeHook; hook != nil {
			hook()
		}
		serveV2(coreConn, md, st, run)
		st.finish()
	}()
	return swiftFD, nil
}

// destinationMeta is the dispatcher's metadata for a TCP destination the app gave as host:port (a name or an address):
// the flow's identity, strictness and direct flag, and the destination as the app gave it. OpenTCP adds the source port
// and the system's address; a preview and the port-53 route use it as it is.
func destinationMeta(host string, port uint16, id Identity, flags Flags) V2D.Meta {
	strict := flags&FlagStrict != 0
	m := V2D.Meta{
		SrcIP:       netip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port:        port,
		InName:      inNameFor(strict), // IN1: the built-in 内网域名 rules match non-strict flows only
		InUser:      id.User,
		Strict:      strict, // DIRECT refuses it on every dial, whatever group chose it, retries and races included
		Process:     id.Process,
		ProcessPath: id.ProcessPath,
		Direct:      flags&FlagDirect != 0,
	}
	host, zone := splitZone(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		m.IP = ip.Unmap()
		m.Zone = linkLocalZone(m.IP, zone)
		m.OpenIP = m.IP
	} else {
		m.Host = ruleHost(host)
		m.OpenHost = host
	}
	return m
}

// splitZone cuts an IPv6 zone ("fe80::1%en0") off a destination literal and strips the brackets.
func splitZone(host string) (addr, zone string) {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host, zone = host[:i], host[i+1:]
		if j := strings.IndexByte(zone, ']'); j >= 0 { // "[fe80::1%en0]"
			zone = zone[:j]
		}
	}
	return strings.Trim(host, "[]"), zone
}

// linkLocalZone is the zone to keep for ip: only an IPv6 link-local unicast address (fe80::/10) has a meaningful interface
// scope here, so any other zoned literal is dialled as before, without its zone (L1). ip is the plain address.
func linkLocalZone(ip netip.Addr, zone string) string {
	if zone != "" && ip.Is6() && !ip.Is4In6() && ip.IsLinkLocalUnicast() {
		return canonicalZone(zone)
	}
	return ""
}

// canonicalZone names an interface zone given as an index ("1" -> "lo0"). A socket reports the peer's zone as an index
// where the app wrote a name, and the two must compare equal (an association's reply map is keyed by the address).
func canonicalZone(zone string) string {
	if i, err := strconv.Atoi(zone); err == nil {
		if ifc, err := net.InterfaceByIndex(i); err == nil {
			return ifc.Name
		}
	}
	return zone
}

func nextSrcPort() uint16 {
	return uint16(1024 + portCounter.Add(1)%60000)
}

// socketPair returns a descriptor for the caller and a net.Conn for the core.
func socketPair() (int, net.Conn, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, nil, err
	}
	for _, fd := range fds {
		syscall.CloseOnExec(fd)
		// A write to a peer that already closed must fail with EPIPE, not kill the extension with SIGPIPE.
		setNoSigPipe(fd)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 256<<10)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256<<10)
	}
	if err := syscall.SetNonblock(fds[1], true); err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		return -1, nil, err
	}
	file := os.NewFile(uintptr(fds[1]), "approute-core")
	conn, err := net.FileConn(file) // dups the descriptor
	_ = file.Close()
	if err != nil {
		_ = syscall.Close(fds[0])
		return -1, nil, err
	}
	return fds[0], conn, nil
}
