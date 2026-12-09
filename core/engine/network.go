package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// quietWindow is how long after the network comes back (or the Mac wakes) automatic health checks stay suspended at the
// latest; a variable so tests can shorten it. The readiness probe usually ends it sooner.
var quietWindow = 15 * time.Second

// The readiness probe (N2, N3): after the network comes back, direct reachability is probed every probeInterval during the
// quiet window, then every probeSlowInterval for probeSlowFor, then every probeIdleInterval, until the first success. The
// first success ends the quiet window at once; one after the window (a captive-portal login, a late uplink) checks the
// groups and retries failed downloads then. readinessProbeURL is a function so tests can point it elsewhere.
var (
	probeInterval     = time.Second
	probeSlowInterval = 5 * time.Second
	probeSlowFor      = 10 * time.Minute
	probeIdleInterval = 30 * time.Second
	probeTimeout      = 2 * time.Second
	readinessProbeURL = func() string { return fallbackProbeURL }
)

// sessionResetAfter: node sessions (Hysteria 2 / TUIC QUIC) survive an outage or sleep shorter than this; after a longer
// one they are dead anyway, and resetting them also closes the connections on them.
var sessionResetAfter = 60 * time.Second

// NetworkState is the extension's connectivity, sent with every event (N3).
type NetworkState int

const (
	NetOnline NetworkState = iota
	NetOffline
	NetAsleep
)

// NetworkChange is what changed against the last online state before the outage or sleep.
type NetworkChange int

const (
	ChangeSame       NetworkChange = iota // nothing the extension can see
	ChangeMinor                           // only DNS servers and/or IPv6 appearing
	ChangeInterfaces                      // the effective route moved or an interface came or went; the physical network is the same
	ChangeMajor                           // another physical network
)

// catchUpMode says what the downloads retry when the network is ready again.
type catchUpMode int

const (
	catchUpNone   catchUpMode = iota
	catchUpFailed             // only the sources whose last attempt failed
	catchUpFull               // also those past their interval by wall clock
)

type probeResult int

const (
	probeUnknown  probeResult = iota
	probeOK                   // the Apple success page
	probeRedirect             // a redirect, or a 200 that is not the page: a captive portal
	probeFailed               // timeout, TLS failure, refused, any other status
)

var network struct {
	mu          sync.Mutex
	gen         uint64       // bumped by every event that changes what running work means; a timer or probe of an older gen does nothing
	state       NetworkState // the extension's last word; survives a core stop only until the core's own Stop resets it
	outageSince time.Time    // wall clock (no monotonic reading) of the moment connectivity left online; zero while online
	slept       bool         // the outage included a sleep
	outageEnded bool         // connectivity came back while no core was running: recover when it starts
	pending     bool         // the quiet window of gen is still open
	probe       probeResult  // the latest probe result of the current recovery
	catchUp     catchUpMode  // what runs when the window ends
	timer       *time.Timer
	cancelProbe context.CancelFunc
	probeCtx    context.Context // the context of the probe cancelProbe belongs to; the probe clears both when it ends
}

// wallNow is the wall clock without a monotonic reading: the monotonic clock stops while the Mac sleeps.
func wallNow() time.Time { return time.Now().Round(0) }

// wallSince is the wall-clock time passed since t (zero for a zero t).
func wallSince(t time.Time) time.Duration {
	if t.IsZero() {
		return 0
	}
	return wallNow().Sub(t.Round(0))
}

// PresetNetworkState records the connectivity before a core starts (or restarts), so the providers' first checks already
// see it. It does nothing else. A running core is told with NetworkEvent.
func PresetNetworkState(state NetworkState) {
	network.mu.Lock()
	defer network.mu.Unlock()
	setStateLocked(state)
}

// networkAsleep reports whether the last connectivity the extension gave was asleep.
func networkAsleep() bool {
	network.mu.Lock()
	defer network.mu.Unlock()
	return network.state == NetAsleep
}

// setStateLocked records state and the outage bookkeeping that goes with it. network.mu must be held.
func setStateLocked(state NetworkState) (outage, slept bool, outageFor time.Duration) {
	prev := network.state
	network.state = state
	if state != NetOnline {
		if prev == NetOnline || network.outageSince.IsZero() {
			network.outageSince = wallNow()
		}
		if state == NetAsleep {
			network.slept = true
		}
		return false, false, 0
	}
	outage = prev != NetOnline
	slept = network.slept
	outageFor = wallSince(network.outageSince)
	network.outageSince, network.slept = time.Time{}, false
	return outage, slept, outageFor
}

// NetworkEvent tells the core the connectivity and what changed against the state before the outage (N3). Connections
// are not closed because the network went away or the Mac slept: they are closed when the path they ran on is really
// gone, so what the change was decides (see the table in docs/specs/N3-keep-connections-across-transitions.md). It
// returns a short, content-free summary for the extension's log.
//
// Background health checks are suspended while offline, asleep and in the quiet window after coming back; the readiness
// probe ends that window at its first success (quietWindow at the latest) and the groups are then checked once. A call
// while no core runs only records the connectivity: the core that starts applies it before its providers start.
func NetworkEvent(state NetworkState, change NetworkChange) string {
	tailscaleNetworkEvent(state)
	if change == ChangeMajor {
		// A different network is a different path to every server, whether or not a core runs to be told about it (LR1).
		clearLines()
	}
	network.mu.Lock()
	outage, slept, outageFor := setStateLocked(state)
	if !running.Load() {
		if state == NetOnline && outage {
			network.outageEnded = true
		}
		if state != NetOnline {
			// A core that is starting has passed resetNetworkState but is not running yet (a cold start downloads geodata
			// for seconds): its providers' first checks must not run or commit against a network that is gone.
			network.gen++
			bumpCheckGeneration()
			setBackgroundChecks(false)
		}
		diagnosticNetworkLocked(change)
		network.mu.Unlock()
		return "no core running, recorded"
	}
	if state != NetOnline {
		network.gen++
		bumpCheckGeneration()
		stopQuietLocked()
		network.probe = probeUnknown
		network.catchUp = catchUpNone
		resetRecheck()
		setBackgroundChecks(false)
		diagnosticNetworkLocked(change)
		network.mu.Unlock()
		if state == NetAsleep && runtime.GOOS == "ios" {
			// Close only idle QUIC sessions (active == 0) when iOS enters sleep so active lock-screen streams
			// continue uninterrupted while idle sockets stop waking the cellular radio.
			resetIdleNodeSessions()
		}
		kept := theConns.Count()
		return fmt.Sprintf("kept %d connections", kept)
	}

	// Online. A minor change that interrupts nothing is only a DNS refresh and disturbs neither a window nor a check.
	if change == ChangeMinor && !outage {
		diagnosticNetworkLocked(change)
		network.mu.Unlock()
		NetworkDNSChanged()
		return "DNS refreshed, nothing closed"
	}
	bumpCheckGeneration()
	resetRecheck()
	needsWindow := outage || change == ChangeSame || change == ChangeMajor
	mode := catchUpFailed
	if slept || change == ChangeMajor || change == ChangeInterfaces {
		mode = catchUpFull
	}
	var gen uint64
	if needsWindow {
		// A new window supersedes the old one (its timer and probe exit on the generation). It is marked open and the
		// checks are suspended right here, before the slow work below, so an event that arrives meanwhile finds it.
		network.gen++
		gen = network.gen
		stopQuietLocked()
		network.pending = true
		setBackgroundChecks(false)
	}
	// An event that needs no window (an added interface, a moved route) does not touch the generation: a window that is
	// open keeps its timer and probe, and one that another event is opening is not superseded by it.
	diagnosticNetworkLocked(change)
	network.mu.Unlock()

	// Everything slow runs outside network.mu; the generation tells a newer event apart from this one.
	var closed, udpClosed int
	switch change {
	case ChangeMajor:
		clearNativeDNS()
		resetNativeDNS()
		resetDoHResolvers()
		resetSessions()
		udpClosed = closeUDPAssociations()
		closed = theConns.CloseAll()
	case ChangeInterfaces:
		clearNativeDNS()
		resetNativeDNS()
		resetDoHResolvers()
		if DefaultOutboundInterface() != "" {
			resetSessions()
		}
		udpClosed = closeUDPAssociations()
		closed = theConns.CloseWhere(addressGone())
	case ChangeMinor:
		clearNativeDNS()
		resetNativeDNS()
	default: // same
		clearNativeDNS()
		resetNativeDNS()
		resetDoHResolvers()
		udpClosed = closeUDPAssociations()
		if outageFor > sessionResetAfter {
			if runtime.GOOS == "ios" && slept {
				// On iOS, unlocking after >60s sleep on the same network must not kill active lock-screen
				// streams (music/IM); only idle QUIC sessions are reclaimed (matching NetAsleep).
				resetIdleNodeSessions()
			} else {
				resetSessions()
			}
		}
	}
	kept := theConns.Count()

	network.mu.Lock()
	defer network.mu.Unlock()
	if needsWindow && network.gen != gen {
		return fmt.Sprintf("kept %d connections, closed %d, %d UDP associations closed (superseded)", kept, closed, udpClosed)
	}
	switch {
	case needsWindow:
		network.catchUp = max(network.catchUp, mode)
		beginWindowLocked(gen)
	case network.pending:
		// The recovery window is open: this event's downloads join the ones it will run when it ends.
		network.catchUp = max(network.catchUp, mode)
	default:
		// A path change that interrupted nothing: one fresh check of the groups, and the downloads that were due.
		go func() {
			checkGroupsNow()
			catchUpDownloads(mode)
		}()
	}
	return fmt.Sprintf("kept %d connections, closed %d, %d UDP associations closed", kept, closed, udpClosed)
}

// beginWindowLocked suspends the automatic checks, starts the quiet-window timer and the readiness probe of gen.
// network.mu must be held and the old window stopped by the caller's gen bump.
func beginWindowLocked(gen uint64) {
	stopQuietLocked()
	network.pending = true
	network.probe = probeUnknown
	setBackgroundChecks(false)
	network.timer = time.AfterFunc(quietWindow, func() { endQuietWindow(gen, false) })
	startProbeLocked(gen, "network-change")
}

// startProbeLocked runs the readiness probe of gen. network.mu must be held and no probe running (cancelProbe is nil or
// was just cancelled).
func startProbeLocked(gen uint64, trigger string) {
	ctx, cancel := context.WithCancel(context.Background())
	network.cancelProbe, network.probeCtx = cancel, ctx
	diagnostic := beginDiagnosticProbe(gen, trigger)
	go func() {
		probeUntilReady(ctx, gen, diagnostic)
		network.mu.Lock()
		defer network.mu.Unlock()
		if network.probeCtx == ctx { // not replaced by a newer window's probe
			cancel()
			network.cancelProbe, network.probeCtx = nil, nil
		}
	}()
}

// startLateProbeLocked is the probe without a network event (N4): the core has just started, or every member of a checked
// group is dead, and an access network that lets nothing through while the link looks unchanged (a NAC after a
// re-association) sends no event. It is the same probe as after an event, in its late form (no quiet window, so a success
// goes through probeReadyLate), and its result reaches NetworkStatus. Only one probe runs at a time, also next to a
// window's. network.mu must be held.
func startLateProbeLocked(trigger string) {
	if !running.Load() || network.state != NetOnline || network.pending || network.cancelProbe != nil {
		return
	}
	startProbeLocked(network.gen, trigger)
}

// startLateProbe is startLateProbeLocked for a caller that does not hold network.mu.
func startLateProbe(trigger string) {
	network.mu.Lock()
	defer network.mu.Unlock()
	startLateProbeLocked(trigger)
}

// NetworkDNSChanged is the minor tier without an outage: only the DNS servers or IPv6 availability changed. The resolver
// caches are cleared and the system resolver re-reads its server list, but connections, node sessions and a quiet window
// in progress are left alone.
func NetworkDNSChanged() {
	if !running.Load() {
		return
	}
	clearNativeDNS()
	resetNativeDNS()
}

// stopQuietLocked cancels the timer and the probe of the previous change. network.mu must be held.
func stopQuietLocked() {
	network.pending = false
	if network.timer != nil {
		network.timer.Stop()
		network.timer = nil
	}
	if network.cancelProbe != nil {
		network.cancelProbe()
		network.cancelProbe = nil
	}
}

// endQuietWindow ends the quiet window of event gen: automatic checks run again and every group is checked now. byProbe
// says the probe succeeded (it then ends); at the upper bound the probe keeps going at its slow pace. A newer event, a
// stopped core or an already ended window make it do nothing.
func endQuietWindow(gen uint64, byProbe bool) {
	network.mu.Lock()
	if network.gen != gen || !network.pending || !running.Load() {
		network.mu.Unlock()
		return
	}
	network.pending = false
	if network.timer != nil {
		network.timer.Stop()
		network.timer = nil
	}
	if byProbe {
		network.probe = probeOK
		if network.cancelProbe != nil {
			network.cancelProbe()
			network.cancelProbe = nil
		}
	}
	mode := network.catchUp
	network.catchUp = catchUpNone
	setBackgroundChecks(true)
	network.mu.Unlock()
	// The system may publish the new network's DNS servers a moment after the path change: look again.
	resetNativeDNS()
	checkGroupsNow()
	catchUpDownloads(mode)
}

// probeReadyLate is the first probe success after the quiet window ended (a captive-portal login, an uplink that came up
// late): the groups are checked and the downloads that failed are retried.
func probeReadyLate(gen uint64) {
	network.mu.Lock()
	if network.gen != gen || network.pending || !running.Load() {
		network.mu.Unlock()
		return
	}
	network.probe = probeOK
	network.mu.Unlock()
	resetNativeDNS()
	checkGroupsNow()
	catchUpDownloads(catchUpFailed)
}

// probeUntilReady probes direct reachability until it succeeds, ctx ends (a newer event, offline, a new core) or the core
// stops. The probe is the extension's own traffic: the pid guard excludes it from capture.
func probeUntilReady(ctx context.Context, gen uint64, diagnostic *diagnosticProbe) {
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		network.mu.Lock()
		stale := network.gen != gen
		network.mu.Unlock()
		diagnostic.cancel(stale)
	}()
	began := time.Now()
	failures := 0 // consecutive plain failures outside a window
	for {
		if ctx.Err() != nil || !running.Load() {
			return
		}
		attemptBegan := time.Now()
		result := probeDirect(ctx, readinessProbeURL())
		elapsed := time.Since(attemptBegan)
		if ctx.Err() != nil {
			return
		}
		network.mu.Lock()
		if network.gen != gen {
			network.mu.Unlock()
			return
		}
		window := network.pending
		switch {
		case result == probeOK:
		case window || result == probeRedirect:
			// A window's probe is the one after a real event, and a portal's answer is decisive.
			network.probe = result
			failures = 0
		default:
			// Outside a window the probe also runs at every core start: one slow first attempt must not flash 网络不可用,
			// so a plain failure counts only when the next attempt fails as well.
			if failures++; failures >= 2 {
				network.probe = result
			}
		}
		diagnostic.result(result, elapsed) // bounded queue only, never emit while network.mu is held
		network.mu.Unlock()
		if result == probeOK {
			succeeded = true
			if window {
				endQuietWindow(gen, true)
			} else {
				probeReadyLate(gen)
			}
			return
		}
		pace := probeInterval
		if !window {
			if pace = probeSlowInterval; time.Since(began) > probeSlowFor {
				pace = probeIdleInterval
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pace):
		}
	}
}

// successMarker is what Apple's success page contains; a captive portal that answers 200 with its own page does not.
const successMarker = "Success"

// probeDirect sends one GET through the DIRECT exit (never with a strict destination, which DIRECT would refuse) and
// classifies the answer. Only a 200 whose body holds the success page's marker is ready: a redirect or a 200 login page is
// a captive portal (probeRedirect), a timeout, a TLS failure or any other status is probeFailed.
func probeDirect(ctx context.Context, rawURL string) probeResult {
	direct, ok := exitNamed("DIRECT")
	u, err := url.Parse(rawURL)
	if !ok || err != nil {
		return probeFailed
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	var md flowMetadata
	if port == "" || md.SetRemoteAddress(net.JoinHostPort(u.Hostname(), port)) != nil {
		return probeFailed
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	res, err := direct.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: md.Host, IP: md.IP, Port: md.Port}})
	if err != nil {
		return probeFailed
	}
	conn := res.Conn
	defer conn.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return probeFailed
	}
	client := http.Client{
		Transport: &http.Transport{
			DialContext:         func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			TLSHandshakeTimeout: probeTimeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return probeFailed
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return probeRedirect
	case strconv.Itoa(resp.StatusCode) != fallbackProbeStatus:
		return probeFailed
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil && len(body) == 0 {
		return probeFailed
	}
	if strings.Contains(string(body), successMarker) {
		return probeOK
	}
	return probeRedirect
}

// resetNetworkState runs when a core starts: a pending timer of the previous run does nothing, and the automatic checks
// follow the connectivity the extension last reported (offline and asleep keep them suspended, so an offline start does not
// mark every node dead).
func resetNetworkState() {
	network.mu.Lock()
	defer network.mu.Unlock()
	network.gen++
	bumpCheckGeneration()
	stopQuietLocked()
	network.probe = probeUnknown
	network.catchUp = catchUpNone
	network.outageEnded = false
	setBackgroundChecks(network.state == NetOnline)
}

// networkStarted runs once the core is up: connectivity that changed while it was starting is applied now (a drop while
// it prepared pauses the checks; a return while it prepared starts the recovery that the missing events would have).
func networkStarted() {
	network.mu.Lock()
	defer network.mu.Unlock()
	switch {
	case network.state != NetOnline:
		setBackgroundChecks(false)
	case network.outageEnded:
		network.outageEnded = false
		network.gen++
		bumpCheckGeneration()
		network.catchUp = catchUpFailed
		diagnosticNetworkLocked(ChangeSame)
		beginWindowLocked(network.gen)
	default:
		setBackgroundChecks(!network.pending)
		startLateProbeLocked("startup")
	}
}

// resetNetworkAfterStop forgets the connectivity when the core is stopped for good; the extension applies it again before
// the next start.
func resetNetworkAfterStop() {
	network.mu.Lock()
	defer network.mu.Unlock()
	network.gen++
	stopQuietLocked()
	network.state = NetOnline
	network.outageSince, network.slept, network.outageEnded = time.Time{}, false, false
	network.probe = probeUnknown
	network.catchUp = catchUpNone
	setBackgroundChecks(true)
}

// NetworkStatus is the state the status reply reports: online, offline, asleep, checking (the quiet window), noInternet or
// needsLogin (the probe's latest result once the window is over).
func NetworkStatus() string {
	network.mu.Lock()
	defer network.mu.Unlock()
	switch network.state {
	case NetOffline:
		return "offline"
	case NetAsleep:
		return "asleep"
	}
	if !running.Load() {
		return "online"
	}
	switch {
	case network.pending:
		return "checking"
	case network.probe == probeRedirect:
		return "needsLogin"
	case network.probe == probeFailed:
		return "noInternet"
	}
	return "online"
}

// --- connections ---

// closeUDPAssociations closes every UDP association of every flow without ending the flows: the next datagram of a
// destination matches the rules again and dials a new one (U1). An association that keeps sending would otherwise never
// notice that its path is dead.
func closeUDPAssociations() int {
	n := 0
	udpFlows.Range(func(k, _ any) bool {
		f := k.(*udpFlow)
		n += f.sess.CloseAssociations()
		return true
	})
	routerUDPSessions.Range(func(k, _ any) bool {
		s := k.(*RouterUDPSession)
		if s.sess != nil {
			n += s.sess.CloseAssociations()
		}
		return true
	})
	return n
}

// interfaceAddrs lists the addresses configured on this Mac's interfaces; a variable so tests can change what exists.
var interfaceAddrs = net.InterfaceAddrs

// addressGone picks the connections whose local address is concrete and no longer configured on any interface. An empty,
// wildcard or unknown address (a Hysteria 2 stream has none; the row's LocalIP is then zero) is kept: this is "the address is
// gone" and nothing more, not a test of whether the connection works.
func addressGone() func(*ConnInfo) bool {
	addrs, err := interfaceAddrs()
	if err != nil || len(addrs) == 0 {
		return func(*ConnInfo) bool { return false }
	}
	have := map[netip.Addr]bool{}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				have[ip.Unmap().WithZone("")] = true
			}
		}
	}
	return func(c *ConnInfo) bool { return c.LocalIP.IsValid() && !have[c.LocalIP] }
}

// resetSessions is resetNodeSessions; a variable so tests can count the resets.
var resetSessions = resetNodeSessions

func resetNodeSessions() {
	s := cur.Load()
	if s == nil {
		return
	}
	for _, x := range s.exits {
		x.ResetSession()
	}
}

func resetIdleNodeSessions() {
	s := cur.Load()
	if s == nil {
		return
	}
	for _, x := range s.exits {
		if r, ok := x.(interface{ ResetIdleSession() }); ok {
			r.ResetIdleSession()
		}
	}
}

// checkGroupsNow runs one fresh health check of every url-test and fallback group.
// On iOS, automatic wake-time full-group probes are skipped to avoid 100-node handshake storms
// (battery drain + 50 MiB Jetsam spikes); lazy checks run when traffic actually uses a group.
func checkGroupsNow() {
	if runtime.GOOS == "ios" {
		return
	}
	for _, pd := range checkedGroups() {
		// A check in flight began on the old network and one that ended within a second is reused by a plain check;
		// neither says anything about the network that just became ready, so wait for it and measure anew.
		go pd.CheckFresh()
	}
}
