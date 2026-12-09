package engine

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Nothing listens on port 1: the readiness probe is refused at once.
const unreachableProbeURL = "http://127.0.0.1:1/"

// testProbeURL is the readiness probe's URL for the running test. The probe goroutine reads the URL and the paces
// without a lock and may still be on its way out when a test ends, so the package variables are written once, here,
// before any goroutine exists; a test only swaps the atomic (a plain write in Cleanup raced with that goroutine's last
// read under -race).
var testProbeURL atomic.Pointer[string]

func init() {
	// No test may reach the internet through the production probe URL; tests that probe set their own.
	u := unreachableProbeURL
	testProbeURL.Store(&u)
	readinessProbeURL = func() string { return *testProbeURL.Load() }
	// Short paces for every test: the production ones (1 s, 5 s, 30 s) would only make the tests wait.
	probeInterval, probeSlowInterval, probeIdleInterval = 30*time.Millisecond, 30*time.Millisecond, 30*time.Millisecond
}

// useReadinessProbe points the readiness probe at url for the test.
func useReadinessProbe(t *testing.T, url string) {
	t.Helper()
	testProbeURL.Store(&url)
	t.Cleanup(func() {
		network.mu.Lock() // stop this test's probing before the production URL returns
		stopQuietLocked()
		network.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		u := unreachableProbeURL
		testProbeURL.Store(&u)
	})
}

// The page Apple's captive-portal check serves.
const appleSuccessPage = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"

// probeTarget is the local HTTP server standing in for the Apple success page. While `up` is false it answers 503.
type probeTarget struct {
	url  string
	up   atomic.Bool
	hits atomic.Int32 // every request, answered or not
	okAt atomic.Int64 // unix nanos when the first 200 was written; 0 before
	gate chan struct{}
}

func newProbeTarget(t *testing.T, up bool) *probeTarget {
	t.Helper()
	p := &probeTarget{}
	p.up.Store(up)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		if p.gate != nil {
			<-p.gate
		}
		if !p.up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		p.okAt.CompareAndSwap(0, time.Now().UnixNano())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(appleSuccessPage))
	}))
	t.Cleanup(srv.Close)
	p.url = srv.URL + "/"
	return p
}

// The probe's first success ends the quiet window at once (the window itself is an hour here) and every group is
// checked right then: the checks reach the group server.
func TestReadinessProbeEndsQuietWindowEarly(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)

	NetworkChanged(true)
	before := hits.Load()
	NetworkChanged(false)
	started := time.Now()
	var checksAt time.Time
	for checksAt.IsZero() {
		if hits.Load() > before {
			checksAt = time.Now()
		} else if time.Since(started) > 3*time.Second {
			t.Fatal("no group check after the probe succeeded")
		} else {
			time.Sleep(time.Millisecond)
		}
	}
	probeOK := time.Unix(0, target.okAt.Load())
	t.Logf("probe answered %v after the change; group checks reached the server %v after the probe's answer",
		probeOK.Sub(started), checksAt.Sub(probeOK))
	if took := checksAt.Sub(started); took > 2*time.Second {
		t.Fatalf("the window ended after %v, the probe answers at once", took)
	}
}

// A probe that fails leaves the window to run to its upper bound.
func TestReadinessProbeFailingWaitsForTheWindow(t *testing.T) {
	const window = 900 * time.Millisecond
	shortQuietWindow(t, window)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)

	NetworkChanged(true)
	before := hits.Load()
	NetworkChanged(false)
	started := time.Now()
	time.Sleep(window - 300*time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d group checks ran inside the window while the probe was failing", n-before)
	}
	if target.hits.Load() < 3 {
		t.Fatalf("only %d probes in %v, want one per interval", target.hits.Load(), time.Since(started))
	}
	waitUntil(t, 3*time.Second, "the group checks at the end of the window", func() bool { return hits.Load() > before })
	if took := time.Since(started); took < window-50*time.Millisecond {
		t.Fatalf("the window ended after %v, before its %v bound", took, window)
	}
}

// The probe keeps trying: once the network works (the server starts answering 200), the window ends, long before its bound.
func TestReadinessProbeRetriesUntilItSucceeds(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)

	NetworkChanged(true)
	before := hits.Load()
	NetworkChanged(false)
	time.Sleep(400 * time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d group checks ran while the probe was failing", n-before)
	}
	target.up.Store(true)
	waitUntil(t, 3*time.Second, "group checks after the probe started succeeding", func() bool { return hits.Load() > before })
}

// The probe is typed: only the success page is ready; a redirect and a 200 that is a portal's login form are a portal
// (needsLogin); a refused or timed-out probe, a TLS failure and an error status are plain failures (noInternet).
func TestProbeDirectClassifiesTheAnswer(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	serve := func(h http.HandlerFunc) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL + "/"
	}
	redirect := serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://portal.invalid/", http.StatusFound)
	})
	loginForm := serve(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><form>Please sign in to hotel Wi-Fi</form></html>"))
	})
	unavailable := serve(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	ok := newProbeTarget(t, true)
	// A TLS failure: an HTTPS URL on a plain-HTTP server.
	tlsFailure := "https://" + strings.TrimPrefix(ok.url, "http://")

	oldTimeout := probeTimeout
	probeTimeout = 400 * time.Millisecond
	t.Cleanup(func() { probeTimeout = oldTimeout })
	slow := serve(func(w http.ResponseWriter, r *http.Request) { time.Sleep(2 * time.Second) })

	for name, tc := range map[string]struct {
		url  string
		want probeResult
	}{
		"success page":          {ok.url, probeOK},
		"302 to a login page":   {redirect, probeRedirect},
		"200 with a login form": {loginForm, probeRedirect},
		"503":                   {unavailable, probeFailed},
		"refused":               {unreachableProbeURL, probeFailed},
		"timeout":               {slow, probeFailed},
		"TLS failure":           {tlsFailure, probeFailed},
	} {
		if got := probeDirect(t.Context(), tc.url); got != tc.want {
			t.Errorf("%s: probe = %v, want %v", name, got, tc.want)
		}
	}
}

// Going offline, or a newer change, cancels the probing of the previous one: no more probes, and a success that was
// already in flight does not end anybody's window.
func TestNewChangeCancelsOldProbing(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)

	NetworkChanged(false)
	waitUntil(t, 2*time.Second, "the probing to start", func() bool { return target.hits.Load() >= 2 })
	NetworkChanged(true) // offline
	time.Sleep(150 * time.Millisecond)
	frozen := target.hits.Load()
	time.Sleep(400 * time.Millisecond)
	if n := target.hits.Load(); n != frozen {
		t.Fatalf("%d probes after going offline", n-frozen)
	}

	// A probe held in flight when a newer change arrives: its answer comes after the cancel and must not end a window.
	target.gate = make(chan struct{})
	target.up.Store(true)
	before := hits.Load()
	NetworkChanged(false)
	waitUntil(t, 2*time.Second, "the held probe to arrive", func() bool { return target.hits.Load() > frozen })
	NetworkChanged(true)
	close(target.gate)
	time.Sleep(500 * time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d group checks from a cancelled probing", n-before)
	}
}

// A newer online change restarts probing under the new generation and the old one cannot end the new window twice.
func TestSecondChangeReplacesProbing(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)

	NetworkChanged(false)
	NetworkChanged(false)
	waitUntil(t, 2*time.Second, "the probing to start", func() bool { return target.hits.Load() >= 2 })
	before := hits.Load()
	target.up.Store(true)
	waitUntil(t, 3*time.Second, "group checks", func() bool { return hits.Load() > before })
	network.mu.Lock()
	pending := network.pending
	network.mu.Unlock()
	if pending {
		t.Fatal("the quiet window is still pending after the probe succeeded")
	}
}

// checkGroupsNow reaches every url-test and fallback group, hidden ones included, and no select group.
func TestCheckableGroupsAreAllURLTestAndFallbackGroups(t *testing.T) {
	startCoreWithLinks(t, socksLink(1080, "A")+"\n"+socksLink(1081, "B"),
		policyBlock("IN-USER,com.a,A"+FallbackSuffix, "IN-USER,com.b,B"+FallbackSuffix, "IN-USER,com.c,"+AutoGroup+FallbackSuffix)+"MATCH,DIRECT")
	got := nativeCheckableGroups()
	want := []string{AutoGroup, AutoGroup + FallbackSuffix, "A" + FallbackSuffix, "B" + FallbackSuffix}
	sortStrings := func(s []string) { // the sort order is by bytes
		for i := range s {
			for j := i + 1; j < len(s); j++ {
				if s[j] < s[i] {
					s[i], s[j] = s[j], s[i]
				}
			}
		}
	}
	sortStrings(want)
	if len(got) != len(want) {
		t.Fatalf("checkable groups = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("checkable groups = %v, want %v", got, want)
		}
	}
}

// The minor tier clears the DNS caches and resets the resolver but closes nothing and opens no quiet window.
func TestNetworkDNSChangedKeepsConnectionsAndOpensNoWindow(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	echoPort, _ := echoServer(t)
	startCore(t, "MATCH,DIRECT")
	rec := recordNativeDNS(t)
	conn := dial(t, "127.0.0.1", echoPort, Identity{Process: "curl"})
	expectEcho(t, conn)
	network.mu.Lock()
	gen, probe := network.gen, network.probeCtx // the core-start probe (N4) may be running; the change must not replace it
	network.mu.Unlock()

	NetworkDNSChanged()

	waitUntil(t, 2*time.Second, "DNS cache clear and resolver reset", func() bool { return rec.cleared.Load() > 0 && rec.reset.Load() > 0 })
	expectEcho(t, conn) // still open
	live := theConns.Count()
	if live == 0 {
		t.Fatal("the minor change closed the core connection")
	}
	network.mu.Lock()
	defer network.mu.Unlock()
	if network.gen != gen || network.pending || network.timer != nil || network.probeCtx != probe {
		t.Fatal("the minor change started a quiet window")
	}
}

// With no quiet window, failed dials after a minor change still trigger group checks.
func TestNetworkDNSChangedLeavesFailureChecksOn(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	port, hits, _ := flakyFallbackSetup(t)
	before := hits.Load()
	NetworkDNSChanged()
	for i := 0; i < 5; i++ {
		_ = echoOnce(port, fooApp)
	}
	waitUntil(t, 5*time.Second, "a failure-triggered health check", func() bool { return hits.Load() > before })
}

// A minor change during a quiet window leaves the window alone.
func TestNetworkDNSChangedDuringWindowKeepsIt(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useReadinessProbe(t, unreachableProbeURL)
	startCore(t, "MATCH,DIRECT")
	NetworkChanged(false)
	network.mu.Lock()
	gen := network.gen
	network.mu.Unlock()
	NetworkDNSChanged()
	network.mu.Lock()
	defer network.mu.Unlock()
	if network.gen != gen || !network.pending || network.timer == nil || network.cancelProbe == nil {
		t.Fatal("the minor change disturbed the quiet window in progress")
	}
}

// gatedGroupServer serves fallbackProbeURL; while the gate is set a request blocks until it is closed. hits counts
// connections, not requests: one health check of a member opens one connection (mihomo's unified delay sends a second
// request over it, which would look like a second check).
func gatedGroupServer(t *testing.T) (hits *atomic.Int32, gate *atomic.Pointer[chan struct{}]) {
	t.Helper()
	localProbes(t)
	oldFBI, oldAutoI := fallbackCheckInterval, autoCheckInterval
	fallbackCheckInterval, autoCheckInterval = 3600, 3600 // only our checks count
	t.Cleanup(func() { fallbackCheckInterval, autoCheckInterval = oldFBI, oldAutoI })
	hits, gate = new(atomic.Int32), new(atomic.Pointer[chan struct{}])
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if g := gate.Load(); g != nil {
			<-*g
		}
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			hits.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	fallbackProbeURL = srv.URL + "/"
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "N"), policyBlock("IN-USER,com.example.foo,N"+FallbackSuffix)+"MATCH,DIRECT")
	time.Sleep(1500 * time.Millisecond) // the checks every group runs at start, and mihomo's one-second result reuse
	return hits, gate
}

// Readiness succeeds while a group check from the old network is still running: mihomo would merge the new request
// into it, so the new network would never be measured. A second, new check must reach the server afterwards.
func TestReadinessRunsFreshCheckAfterInFlightOne(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	hits, gate := gatedGroupServer(t)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)

	g := make(chan struct{})
	gate.Store(&g)
	base := hits.Load()
	checkGroupsNow() // a check on the "old network", held at the server
	waitUntil(t, 3*time.Second, "the old check to reach the server", func() bool { return hits.Load() > base })
	NetworkChanged(true)
	NetworkChanged(false) // the probe succeeds at once and ends the window
	waitUntil(t, 3*time.Second, "the window to end", func() bool {
		network.mu.Lock()
		defer network.mu.Unlock()
		return !network.pending
	})
	time.Sleep(200 * time.Millisecond)
	held := hits.Load()
	close(g) // the old check finishes; the fresh one starts after it
	waitUntil(t, 5*time.Second, "a fresh check after the in-flight one", func() bool { return hits.Load() > held })
}

// A check that ended less than a second ago is not reused either.
func TestReadinessRunsFreshCheckAfterRecentOne(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	hits, _ := gatedGroupServer(t)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)

	before := hits.Load()
	checkGroupsNow()
	waitUntil(t, 3*time.Second, "a check", func() bool { return hits.Load() > before })
	time.Sleep(300 * time.Millisecond) // finished, well inside mihomo's one-second reuse window
	after := hits.Load()
	NetworkChanged(false)
	waitUntil(t, 900*time.Millisecond, "a fresh check inside the reuse window", func() bool { return hits.Load() > after })
}

// probeRunning reports whether a readiness probe is running.
func probeRunning() bool {
	network.mu.Lock()
	defer network.mu.Unlock()
	return network.cancelProbe != nil
}

// N4: the core starts the probe itself, with no network event: a failing server makes the status noInternet (the app reads
// it with its status poll), a redirect needsLogin, and a second start request while one probe runs does nothing.
func TestProbeStartsOnCoreStartAndReportsNoInternet(t *testing.T) {
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)
	startCore(t, "MATCH,DIRECT")

	waitUntil(t, 3*time.Second, "the core-start probe to fail", func() bool { return NetworkStatus() == "noInternet" })
	if n := target.hits.Load(); n < 1 {
		t.Fatalf("%d probes reached the server", n)
	}
	network.mu.Lock()
	ctx := network.probeCtx
	pending := network.pending
	network.mu.Unlock()
	if pending || ctx == nil {
		t.Fatalf("pending %v, probe context %v: want no window and a probe running", pending, ctx)
	}
	for i := 0; i < 5; i++ {
		startLateProbe("all-nodes-failed")
	}
	network.mu.Lock()
	same := network.probeCtx == ctx
	network.mu.Unlock()
	if !same {
		t.Fatal("a second probe replaced the one that is running")
	}

	// The same probe goes on and ends at the first success: the status is online again and the probe is gone.
	target.up.Store(true)
	waitUntil(t, 3*time.Second, "the probe to succeed", func() bool { return NetworkStatus() == "online" && !probeRunning() })
}

// A portal's answer shows as needsLogin on the first attempt, again without a network event: the second request is held,
// so the status can only come from the first.
func TestProbeOnCoreStartReportsNeedsLogin(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			http.Redirect(w, r, "http://portal.example/", http.StatusFound)
			return
		}
		<-release
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close
	useReadinessProbe(t, srv.URL+"/")
	startCore(t, "MATCH,DIRECT")
	waitUntil(t, 3*time.Second, "needsLogin", func() bool { return NetworkStatus() == "needsLogin" })
	if n := hits.Load(); n > 2 {
		t.Fatalf("%d probes before needsLogin showed", n)
	}
}

// A late probe (no quiet window) needs two failures in a row: one slow first attempt after a core start must not show
// noInternet, and the success that follows leaves the status online throughout.
func TestLateProbeOneFailureNeverReportsNoInternet(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(appleSuccessPage))
	}))
	t.Cleanup(srv.Close)
	useReadinessProbe(t, srv.URL+"/")
	startCore(t, "MATCH,DIRECT")

	sawNoInternet := false
	deadline := time.Now().Add(3 * time.Second)
	for hits.Load() < 2 || probeRunning() {
		if NetworkStatus() == "noInternet" {
			sawNoInternet = true
		}
		if time.Now().After(deadline) {
			t.Fatal("the probe did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	if sawNoInternet || NetworkStatus() != "online" {
		t.Fatalf("noInternet shown %v, status %s after one failure and a success", sawNoInternet, NetworkStatus())
	}
}

// Failures in a row show noInternet, and not before the second request has reached the server.
func TestLateProbeTwoFailuresReportNoInternet(t *testing.T) {
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)
	startCore(t, "MATCH,DIRECT")
	waitUntil(t, 3*time.Second, "noInternet", func() bool { return NetworkStatus() == "noInternet" })
	if n := target.hits.Load(); n < 2 {
		t.Fatalf("noInternet after %d failure(s), want two in a row", n)
	}
}

// No probe while the network is offline or a quiet window is open: those have their own probe or none.
func TestLateProbeNotStartedOfflineOrInsideAWindow(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)
	startCore(t, "MATCH,DIRECT")
	waitUntil(t, 3*time.Second, "the core-start probe to end", func() bool { return !probeRunning() })

	NetworkChanged(true)
	startLateProbe("all-nodes-failed")
	if probeRunning() {
		t.Fatal("a probe started while offline")
	}
	target.up.Store(false)
	NetworkChanged(false) // a window with its own probe
	network.mu.Lock()
	ctx := network.probeCtx
	network.mu.Unlock()
	startLateProbe("all-nodes-failed")
	network.mu.Lock()
	same := network.probeCtx == ctx
	network.mu.Unlock()
	if !same || ctx == nil {
		t.Fatal("a late probe started next to the window's probe")
	}
}

// A group whose members are all dead starts the probe even though nothing changed on the network. The core-start probe
// has ended (the server answered), then the server stops answering: only the dead group can have started the next one.
func TestProbeStartsWhenEveryMemberOfAGroupIsDead(t *testing.T) {
	fastRecheck(t)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)
	switchableAuto(t, false)
	waitUntil(t, 3*time.Second, "the start check to find every member dead", autoAllDead)
	waitUntil(t, 3*time.Second, "the core-start probe to end", func() bool { return !probeRunning() })

	target.up.Store(false)
	base := target.hits.Load()
	waitUntil(t, 3*time.Second, "a probe started by the dead group", func() bool { return target.hits.Load() > base })
	waitUntil(t, 3*time.Second, "noInternet", func() bool { return NetworkStatus() == "noInternet" })
	// One at a time: the retry ticks of the dead group do not stack probes; the one running is the one stopped at cleanup.
	network.mu.Lock()
	ctx := network.probeCtx
	network.mu.Unlock()
	time.Sleep(500 * time.Millisecond)
	network.mu.Lock()
	same := network.probeCtx == ctx
	network.mu.Unlock()
	if !same {
		t.Fatal("the probe was replaced while it was running")
	}
}

// The probe's first success, outside a window, checks the groups: a group that was dead because the network was blocked is
// measured again at once, and the connections and the group's choice are not touched.
func TestProbeSuccessRechecksGroupsAfterABlockedNetwork(t *testing.T) {
	target := newProbeTarget(t, false)
	useReadinessProbe(t, target.url)
	up, _ := switchableAuto(t, false)
	waitUntil(t, 3*time.Second, "the start check to find every member dead", autoAllDead)
	waitUntil(t, 3*time.Second, "noInternet", func() bool { return NetworkStatus() == "noInternet" })

	up.Store(true)
	target.up.Store(true)
	waitUntil(t, 3*time.Second, "the group to be measured after the probe's success", func() bool { return !autoAllDead() })
	waitUntil(t, 3*time.Second, "online", func() bool { return NetworkStatus() == "online" })
}
