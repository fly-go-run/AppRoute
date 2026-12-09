package engine

import (
	"encoding/json"
	"fmt"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- helpers ---

// useQuickProbe points the readiness probe at url for the test (the paces are short in every test, see
// network_readiness_test.go).
func useQuickProbe(t *testing.T, url string) {
	t.Helper()
	useReadinessProbe(t, url)
}

func networkPhase() string { return NetworkStatus() }

func waitForNetwork(t *testing.T, want string) {
	t.Helper()
	waitUntil(t, 3*time.Second, "network state "+want, func() bool { return networkPhase() == want })
}

// tickingGroupServer serves the groups' probe URL and counts every request; the groups check every second by themselves.
func tickingGroupServer(t *testing.T) *atomic.Int32 {
	t.Helper()
	localProbes(t)
	hits := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	fallbackProbeURL = srv.URL + "/"
	fallbackCheckInterval = 1
	return hits
}

func startTickingCore(t *testing.T) {
	t.Helper()
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "N"), policyBlock("IN-USER,com.example.foo,N"+FallbackSuffix)+"MATCH,DIRECT")
}

// --- 5: offline and asleep ---

// Going offline or to sleep closes nothing, and the connections still work when the network is back on the same path.
func TestOfflineAndAsleepKeepConnections(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	echoPort, _ := echoServer(t)
	startCore(t, "MATCH,DIRECT")
	conn := dial(t, "127.0.0.1", echoPort, Identity{Process: "curl"})
	expectEcho(t, conn)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52101, 0)
	app.expectEcho(lo(udpEcho.port), []byte("before"))
	before := theConns.Count()
	if before == 0 {
		t.Fatal("no core connection is open")
	}

	NetworkEvent(NetOffline, ChangeSame)
	if got := networkPhase(); got != "offline" {
		t.Fatalf("status %q, want offline", got)
	}
	NetworkEvent(NetAsleep, ChangeSame)
	if got := networkPhase(); got != "asleep" {
		t.Fatalf("status %q, want asleep", got)
	}
	if n := theConns.Count(); n != before {
		t.Fatalf("%d core connections after offline and sleep, want %d", n, before)
	}
	expectEcho(t, conn)
	app.expectEcho(lo(udpEcho.port), []byte("still the same association"))
	if srcs := udpEcho.sources(); len(srcs) != 2 || srcs[0] != srcs[1] {
		t.Fatalf("sources %v, want one association for both datagrams", srcs)
	}
}

// While offline or asleep no automatic check runs: not the ticker, not the startup check of a core that starts offline, not
// the checks failed dials trigger.
func TestNoAutomaticChecksWhileOffline(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	hits := tickingGroupServer(t)
	PresetNetworkState(NetOffline)
	startTickingCore(t)
	time.Sleep(2500 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d checks ran in a core that started offline", n)
	}
	if got := networkPhase(); got != "offline" {
		t.Fatalf("a core started offline reports %q", got)
	}

	NetworkEvent(NetOnline, ChangeSame)
	waitUntil(t, 5*time.Second, "checks after the network is back", func() bool { return hits.Load() > 0 })
	waitForNetwork(t, "online")

	NetworkEvent(NetAsleep, ChangeSame)
	time.Sleep(300 * time.Millisecond) // a check that was running finishes
	frozen := hits.Load()
	time.Sleep(2500 * time.Millisecond)
	if n := hits.Load(); n != frozen {
		t.Fatalf("%d ticker checks while asleep", n-frozen)
	}
}

// Failed dials start no group check while offline, and none during the quiet window (the existing guarantee).
func TestDialFailuresStartNoChecksWhileOffline(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	port, hits, _ := flakyFallbackSetup(t)
	NetworkEvent(NetOffline, ChangeSame)
	before := hits.Load()
	for i := 0; i < 5; i++ {
		_ = echoOnce(port, fooApp)
	}
	time.Sleep(500 * time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d checks started by dial failures while offline", n-before)
	}
}

// A check whose response was held across the outage must not mark the node dead when the response finally arrives (a
// failure from the old network).
func TestHeldCheckResultAfterOfflineIsNotCommitted(t *testing.T) {
	localProbes(t)
	fallbackCheckInterval, autoCheckInterval = 3600, 3600
	var hold atomic.Bool
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hold.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() { unblock(); srv.Close() })
	fallbackProbeURL = srv.URL + "/"
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "Held"), policyBlock("IN-USER,com.example.foo,Held"+FallbackSuffix)+"MATCH,DIRECT")
	fresh := checkedGroups()["Held"+FallbackSuffix]
	fresh.CheckFresh()
	node := measuredNode(t, "Held")
	if h := node.Health(fallbackProbeURL); !h.Alive || h.Delay == 0 || h.Delay == 0xffff {
		t.Fatal("the baseline check did not pass")
	}
	hold.Store(true)
	done := make(chan struct{})
	go func() { fresh.CheckFresh(); close(done) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the check never reached the held response")
	}
	NetworkEvent(NetOffline, ChangeSame)
	unblock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the check did not finish")
	}
	if !node.Health(fallbackProbeURL).Alive {
		t.Error("an old-network failure overwrote the healthy result while offline")
	}
}

// --- 6: online, same network ---

// Sleep on the same network: TCP survives, the UDP association is rebuilt at the next datagram, DNS caches are cleared;
// node sessions are reset only when the outage lasted over the limit.
func TestOnlineSameKeepsTCPClosesUDPAndResetsSessionsOnlyAfterALongOutage(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	echoPort, _ := echoServer(t)
	startCore(t, "MATCH,DIRECT")
	rec := recordNativeDNS(t)
	var resets atomic.Int32
	oldReset := resetSessions
	resetSessions = func() { resets.Add(1) }
	t.Cleanup(func() { resetSessions = oldReset })
	oldLimit := sessionResetAfter
	sessionResetAfter = 400 * time.Millisecond
	t.Cleanup(func() { sessionResetAfter = oldLimit })

	conn := dial(t, "127.0.0.1", echoPort, Identity{Process: "curl"})
	expectEcho(t, conn)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52102, 0)
	app.expectEcho(lo(udpEcho.port), []byte("before"))

	// A short outage.
	NetworkEvent(NetAsleep, ChangeSame)
	summary := NetworkEvent(NetOnline, ChangeSame)
	waitUntil(t, 2*time.Second, "DNS cleared", func() bool { return rec.cleared.Load() > 0 && rec.reset.Load() > 0 })
	expectEcho(t, conn)
	app.expectEcho(lo(udpEcho.port), []byte("after"))
	if srcs := udpEcho.sources(); len(srcs) != 2 || srcs[0] == srcs[1] {
		t.Errorf("sources %v, want a rebuilt UDP association", srcs)
	}
	if resets.Load() != 0 {
		t.Errorf("node sessions were reset after a short outage (%s)", summary)
	}
	waitForNetwork(t, "online")

	// A long one.
	NetworkEvent(NetOffline, ChangeSame)
	time.Sleep(700 * time.Millisecond)
	NetworkEvent(NetOnline, ChangeSame)
	if resets.Load() != 1 {
		t.Errorf("%d session resets after a long outage, want 1", resets.Load())
	}
	expectEcho(t, conn)
}

// With a real Hysteria 2 session: a short outage keeps it (no new handshake), a long one resets it.
func TestHysteria2SessionSurvivesAShortOutage(t *testing.T) {
	hyPort, handshakes := hysteria2Server(t)
	echoPort, _ := echoServer(t)
	link := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", hyPort)
	startCoreWithLinks(t, link, "IN-USER,com.example.foo,Hy2\nMATCH,DIRECT")
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	oldLimit := sessionResetAfter
	sessionResetAfter = 600 * time.Millisecond
	t.Cleanup(func() { sessionResetAfter = oldLimit })

	eventuallyEcho(t, echoPort, fooApp, 10*time.Second)
	NetworkEvent(NetOffline, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	eventuallyEcho(t, echoPort, fooApp, 10*time.Second)
	if n := handshakes.Load(); n != 1 {
		t.Fatalf("%d handshakes after a short outage, want the same session (1)", n)
	}
	NetworkEvent(NetOffline, ChangeSame)
	time.Sleep(900 * time.Millisecond)
	NetworkEvent(NetOnline, ChangeSame)
	eventuallyEcho(t, echoPort, fooApp, 10*time.Second)
	if n := handshakes.Load(); n != 2 {
		t.Fatalf("%d handshakes after a long outage, want a new session (2)", n)
	}
}

// After an outage the groups are checked once the probe has answered, not before.
func TestGroupsAreCheckedAfterTheProbe(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, false)
	useQuickProbe(t, target.url)
	NetworkEvent(NetOffline, ChangeSame)
	before := hits.Load()
	NetworkEvent(NetOnline, ChangeSame)
	waitForNetwork(t, "checking")
	time.Sleep(300 * time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d group checks before the probe answered", n-before)
	}
	target.up.Store(true)
	waitUntil(t, 3*time.Second, "group checks after the probe", func() bool { return hits.Load() > before })
	waitForNetwork(t, "online")
}

// --- 7: interfaces ---

type wrappedAddr struct{ net.Addr }

func (w wrappedAddr) RawAddr() net.Addr { return w.Addr }

// Only a connection with a concrete local address that no interface has any more counts as gone.
func TestAddressGonePicksOnlyConcreteMissingAddresses(t *testing.T) {
	old := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}}, nil
	}
	t.Cleanup(func() { interfaceAddrs = old })
	gone := addressGone()
	reg := newConnRegistry()
	tcp := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 5000} }
	cases := map[string]struct {
		local net.Addr
		want  bool
	}{
		"address still there":     {tcp("10.0.0.5"), false},
		"address gone":            {tcp("10.0.0.9"), true},
		"IPv6 still there":        {&net.TCPAddr{IP: net.ParseIP("fe80::1"), Zone: "en0", Port: 1}, false},
		"IPv6 gone":               {&net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 1}, true},
		"wildcard":                {tcp("0.0.0.0"), false},
		"no address":              {nil, false},
		"empty address":           {&net.TCPAddr{}, false},
		"UDP wrapped, gone":       {wrappedAddr{&net.UDPAddr{IP: net.ParseIP("10.0.0.9"), Port: 1}}, true},
		"UDP wrapped, still here": {wrappedAddr{&net.UDPAddr{IP: net.ParseIP("10.0.0.5"), Port: 1}}, false},
		"not an IP address":       {&net.UnixAddr{Name: "x", Net: "unix"}, false},
	}
	for name, tc := range cases {
		reg.Join(ConnInfo{ID: name}, func() net.Addr { return tc.local }, nil)
	}
	// The registry reads the address once per row; the pick compares what it found.
	rows, _ := reg.Connections()
	if len(rows) != len(cases) {
		t.Fatalf("%d rows", len(rows))
	}
	for i := range rows {
		if got := gone(&rows[i]); got != cases[rows[i].ID].want {
			t.Errorf("%s: gone = %v, want %v", rows[i].ID, got, cases[rows[i].ID].want)
		}
	}
	// A row that cannot tell its address (no function, one that panics) is kept.
	reg.Join(ConnInfo{ID: "no function"}, nil, nil)
	reg.Join(ConnInfo{ID: "panics"}, func() net.Addr { panic("no socket") }, nil)
	if n := reg.CloseWhere(gone); n != 3 {
		t.Errorf("closed %d rows, want the 3 whose address is gone", n)
	}
}

// A real connection: closed when its address left the interfaces, kept when it is still there. UDP associations are closed
// either way and rebuilt.
func TestInterfacesChangeClosesOnlyConnectionsWithAVanishedAddress(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	echoPort, _ := echoServer(t)
	startCore(t, "MATCH,DIRECT")
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })

	conn := dial(t, "127.0.0.1", echoPort, Identity{Process: "curl"})
	expectEcho(t, conn)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52103, 0)
	app.expectEcho(lo(udpEcho.port), []byte("before"))

	// Another interface came, the one the connection runs on is still there.
	NetworkEvent(NetOnline, ChangeInterfaces)
	expectEcho(t, conn)
	app.expectEcho(lo(udpEcho.port), []byte("rebuilt"))
	if srcs := udpEcho.sources(); len(srcs) != 2 || srcs[0] == srcs[1] {
		t.Errorf("sources %v, want the UDP association rebuilt", srcs)
	}

	// Loopback's address is gone from the (fake) interfaces: the connection's local address no longer exists.
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.255.255.1"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	NetworkEvent(NetOnline, ChangeInterfaces)
	expectClosed(t, conn)
}

// --- 8: the probe ---

// The quiet window ends at its bound without a probe success and the automatic checks run again; the probe keeps going and
// its first success checks the groups. A login page is needsLogin, a timeout is noInternet.
func TestProbeKeepsGoingAfterTheWindowAndTypesTheResult(t *testing.T) {
	const window = 400 * time.Millisecond
	shortQuietWindow(t, window)
	_, hits, _ := flakyFallbackSetup(t)

	// A portal: 200 with a login form.
	var mode atomic.Int32 // 0 login form, 1 success, 2 hang
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			_, _ = w.Write([]byte(appleSuccessPage))
		case 2:
			time.Sleep(2 * time.Second)
		default:
			_, _ = w.Write([]byte("<html><form>sign in</form></html>"))
		}
	}))
	t.Cleanup(srv.Close)
	oldTimeout := probeTimeout
	probeTimeout = 150 * time.Millisecond
	t.Cleanup(func() { probeTimeout = oldTimeout })
	useQuickProbe(t, srv.URL+"/")

	NetworkEvent(NetOffline, ChangeSame)
	before := hits.Load()
	NetworkEvent(NetOnline, ChangeMajor)
	waitForNetwork(t, "checking")
	waitForNetwork(t, "needsLogin") // the window ended at its bound, the portal is still there
	waitUntil(t, 3*time.Second, "the checks at the end of the window", func() bool { return hits.Load() > before })

	mode.Store(2)
	waitForNetwork(t, "noInternet")

	afterWindow := hits.Load()
	mode.Store(1)
	waitForNetwork(t, "online") // the first success after the window
	waitUntil(t, 3*time.Second, "group checks at the probe's late success", func() bool { return hits.Load() > afterWindow })
}

// --- 10: status ---

func TestStatusReportsTheNetworkState(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	target := newProbeTarget(t, false)
	useQuickProbe(t, target.url)
	startCore(t, "MATCH,DIRECT")
	want := func(state string) {
		t.Helper()
		var st struct {
			Network string `json:"network"`
		}
		decodeStatus(t, &st)
		if st.Network != state {
			t.Fatalf("status network %q, want %q", st.Network, state)
		}
	}
	want("online")
	NetworkEvent(NetOffline, ChangeSame)
	want("offline")
	NetworkEvent(NetAsleep, ChangeSame)
	want("asleep")
	NetworkEvent(NetOnline, ChangeMajor)
	want("checking")
	target.up.Store(true)
	waitForNetwork(t, "online")
	want("online")
}

// A stopped core still reports the connectivity it was told, and a core that starts after an offline report starts offline.
func TestStartAfterOfflineReportsOffline(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	PresetNetworkState(NetOffline)
	startCore(t, "MATCH,DIRECT")
	if got := networkPhase(); got != "offline" {
		t.Fatalf("a core started after an offline report says %q", got)
	}
	// Stop forgets it: the extension applies it again before the next start.
	Stop()
	startCore(t, "MATCH,DIRECT")
	if got := networkPhase(); got != "online" {
		t.Fatalf("after Stop the connectivity is %q, want online", got)
	}
}

// Coming back while the core is still starting is not lost: the recovery runs when it is up.
func TestReturnWhileStartingStillRecovers(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	target := newProbeTarget(t, true)
	useQuickProbe(t, target.url)
	hits := tickingGroupServer(t)
	PresetNetworkState(NetOffline)
	network.mu.Lock()
	network.outageEnded = false
	network.mu.Unlock()
	// The event arrives while no core runs yet (the start has not published).
	NetworkEvent(NetOnline, ChangeSame)
	startTickingCore(t)
	waitUntil(t, 5*time.Second, "checks after a return that happened during the start", func() bool { return hits.Load() > 0 })
	waitForNetwork(t, "online")
}

// --- 9: catch-up by wall clock ---

// A subscription past its interval by wall clock updates once on the online event after sleep; one within it does not; a
// second trigger right behind downloads nothing more.
func TestCatchUpUpdatesOnlyDueSubscriptionsOnceAfterSleep(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	due := newSubServer(t, clashBody(socksYAML("A", node)))
	fresh := newSubServer(t, clashBody(socksYAML("B", node)))
	prof := Profile{Subscriptions: []ProfileSubscription{{ID: "due", Name: "Due", Interval: 3600}, {ID: "fresh", Name: "Fresh", Interval: 3600}}}
	startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, prof),
		SecretURLs: map[string]string{"due": due.url(), "fresh": fresh.url()}})
	waitUntil(t, 10*time.Second, "the first fetches", func() bool { return subStatusOf(t, "due").Nodes == 1 && subStatusOf(t, "fresh").Nodes == 1 })
	// The Mac slept for two hours: the wall clock moved, the loops' monotonic timers did not.
	mu.Lock()
	subs["due"].updatedAt = time.Now().Add(-2 * time.Hour)
	mu.Unlock()
	dueHits, freshHits := due.hits.Load(), fresh.hits.Load()

	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	waitUntil(t, 10*time.Second, "the overdue subscription to update", func() bool { return due.hits.Load() == dueHits+1 })
	time.Sleep(1500 * time.Millisecond)
	if n := fresh.hits.Load(); n != freshHits {
		t.Errorf("a subscription within its interval was downloaded %d time(s)", n-freshHits)
	}

	// Two more triggers in a row: it is up to date now.
	NetworkEvent(NetOffline, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeMajor)
	time.Sleep(2 * time.Second)
	if n := due.hits.Load(); n != dueHits+1 {
		t.Errorf("%d downloads of the overdue subscription, want exactly 1", n-dueHits)
	}
}

// After a plain short outage only a source whose last attempt failed retries, and it does so without waiting for its backoff.
func TestCatchUpRetriesAFailedSubscriptionAfterAShortOutage(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	good := newSubServer(t, clashBody(socksYAML("A", node)))
	broken := newSubServer(t, clashBody(socksYAML("B", node)))
	prof := Profile{Subscriptions: []ProfileSubscription{{ID: "good", Name: "Good", Interval: 3600}, {ID: "broken", Name: "Broken", Interval: 3600}}}
	startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, prof),
		SecretURLs: map[string]string{"good": good.url(), "broken": broken.url()}})
	waitUntil(t, 10*time.Second, "the first fetches", func() bool { return subStatusOf(t, "good").Nodes == 1 && subStatusOf(t, "broken").Nodes == 1 })
	broken.fail(500)
	if err := RefreshSubscription("broken"); err == nil {
		t.Fatal("the refresh should have failed")
	}
	if st := subStatusOf(t, "broken"); st.Error != "download" {
		t.Fatalf("status %+v, want a download failure", st)
	}
	broken.set(clashBody(socksYAML("B", node)))
	goodHits, brokenHits := good.hits.Load(), broken.hits.Load()

	NetworkEvent(NetOffline, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	waitUntil(t, 10*time.Second, "the failed subscription to retry", func() bool { return broken.hits.Load() > brokenHits })
	waitUntil(t, 5*time.Second, "its error to clear", func() bool { return subStatusOf(t, "broken").Error == "" })
	if n := good.hits.Load(); n != goodHits {
		t.Errorf("a healthy subscription was downloaded %d time(s) after a short outage", n-goodHits)
	}
}

// Rule sets: one past its interval by wall clock updates once, one within it does not, and a failed one retries.
func TestCatchUpRuleSetsByWallClock(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	o := newOneSet(t, 3600, "v1.example")
	old := time.Now().Add(-3500 * time.Second) // 100 s before the provider's own timer fires
	touch(t, o.snap, old)
	start := func() {
		startProfile(t, Options{Rules: "RULE-SET,a,DIRECT\nMATCH," + SelectGroup, Profile: profileJSON(t, Profile{RuleSets: []ProfileRuleSet{o.set.ruleSet()}}), SnapshotDir: o.snap})
	}
	start()
	if hits := o.srv.hitCount("/a.mrs"); hits != 0 {
		t.Fatalf("%d downloads at start, want none", hits)
	}
	o.srv.set("/a.mrs", mrsBytes(t, V2S.Domain, "+.v2.example"))

	// Within its interval: nothing.
	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	time.Sleep(1500 * time.Millisecond)
	if hits := o.srv.hitCount("/a.mrs"); hits != 0 {
		t.Fatalf("%d downloads of a set within its interval", hits)
	}

	// The interval is shorter than the age by wall clock now (the loop's timer is far away). A restart with the shorter
	// interval, not an edit of the live definition: the catch-up reads it without a lock.
	Stop()
	o.set.interval = 3000
	touch(t, o.snap, old)
	start()
	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	waitUntil(t, 10*time.Second, "the overdue set to update", func() bool {
		_, payload, _ := matchRoute(t, "www.v2.example", nil)
		return payload == "a"
	})
	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	time.Sleep(1500 * time.Millisecond)
	if hits := o.srv.hitCount("/a.mrs"); hits != 1 {
		t.Errorf("%d downloads, want exactly 1", hits)
	}
}

// --- helpers for the tests above ---

// touch sets the modification time of the snapshot's first file.
func touch(t *testing.T, snapDir string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(filepath.Join(snapDir, "set0.mrs"), at, at); err != nil {
		t.Fatal(err)
	}
}

func decodeStatus(t *testing.T, into any) {
	t.Helper()
	if err := json.Unmarshal([]byte(Status()), into); err != nil {
		t.Fatal(err)
	}
}

// --- review round 1 ---

// An interfaces event (a VPN reconnects, a dock is plugged in) while the recovery window is open leaves the window alone:
// it still ends, by the probe's success, and the checks run.
func TestInterfacesEventInsideAnOpenWindowKeepsItAndEndsByTheProbe(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	_, hits, _ := flakyFallbackSetup(t)
	target := newProbeTarget(t, false)
	useQuickProbe(t, target.url)
	NetworkEvent(NetAsleep, ChangeSame)
	before := hits.Load()
	NetworkEvent(NetOnline, ChangeSame) // wake: the window opens, the probe is not ok yet
	waitForNetwork(t, "checking")
	NetworkEvent(NetOnline, ChangeInterfaces) // the VPN reconnects
	time.Sleep(200 * time.Millisecond)
	if got := networkPhase(); got != "checking" {
		t.Fatalf("status %q after an interfaces event inside the window, want the window still open", got)
	}
	if n := hits.Load(); n != before {
		t.Fatalf("%d group checks while the window is open", n-before)
	}
	target.up.Store(true)
	waitForNetwork(t, "online")
	waitUntil(t, 3*time.Second, "group checks after the window ended", func() bool { return hits.Load() > before })
}

// The same event does not stop the window's own deadline either.
func TestInterfacesEventInsideAnOpenWindowKeepsTheDeadline(t *testing.T) {
	const window = 600 * time.Millisecond
	shortQuietWindow(t, window)
	_, hits, _ := flakyFallbackSetup(t)
	useQuickProbe(t, newProbeTarget(t, false).url)
	NetworkEvent(NetAsleep, ChangeSame)
	before := hits.Load()
	NetworkEvent(NetOnline, ChangeSame)
	time.Sleep(200 * time.Millisecond)
	NetworkEvent(NetOnline, ChangeInterfaces)
	waitUntil(t, 3*time.Second, "the window to end at its bound", func() bool {
		network.mu.Lock()
		defer network.mu.Unlock()
		return !network.pending
	})
	waitUntil(t, 3*time.Second, "group checks at the bound", func() bool { return hits.Load() > before })
	if !backgroundChecksOn() {
		t.Fatal("background checks stayed suspended after the window")
	}
}

// Two events racing: an interfaces event during the slow work of a window event must not cancel the window it is opening.
func TestInterfacesEventWhileAWindowOpensDoesNotCancelIt(t *testing.T) {
	const window = 500 * time.Millisecond
	shortQuietWindow(t, window)
	_, hits, _ := flakyFallbackSetup(t)
	useQuickProbe(t, newProbeTarget(t, false).url)
	NetworkEvent(NetOffline, ChangeSame)
	before := hits.Load()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); NetworkEvent(NetOnline, ChangeMajor) }()
	go func() { defer wg.Done(); NetworkEvent(NetOnline, ChangeInterfaces) }()
	wg.Wait()
	waitUntil(t, 3*time.Second, "the window to end", func() bool {
		network.mu.Lock()
		defer network.mu.Unlock()
		return !network.pending
	})
	waitUntil(t, 3*time.Second, "group checks", func() bool { return hits.Load() > before })
	if !backgroundChecksOn() {
		t.Fatal("background checks stayed suspended")
	}
}

func backgroundChecksOn() bool { return backgroundChecksEnabled() }

// Members queued behind the check's concurrency limit (10) start after the offline event; they and the running ones commit
// nothing.
func TestOfflineMidCheckWithMoreThanTenMembersCommitsNoFailure(t *testing.T) {
	localProbes(t)
	autoCheckInterval, fallbackCheckInterval = 3600, 3600
	var hold atomic.Bool
	var entered atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hold.Load() {
			entered.Add(1)
			<-release
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() { unblock(); srv.Close() })
	autoTestURL = srv.URL + "/204"
	socks, _ := socksServer(t, 0)
	var names, links []string
	for i := 0; i < 14; i++ {
		name := fmt.Sprintf("M%02d", i)
		names = append(names, name)
		links = append(links, socksLink(socks, name))
	}
	startCoreWithLinks(t, strings.Join(links, "\n"), "MATCH,DIRECT")
	fresh := checkedGroups()[AutoGroup]
	fresh.CheckFresh()
	for _, n := range names {
		if h := measuredNode(t, n).Health(autoTestURL); !h.Alive || h.Delay == 0 || h.Delay == 0xffff {
			t.Fatalf("%s is not alive in the baseline", n)
		}
	}
	hold.Store(true)
	done := make(chan struct{})
	go func() { fresh.CheckFresh(); close(done) }()
	waitUntil(t, 3*time.Second, "ten checks held at the server", func() bool { return entered.Load() >= 10 })
	NetworkEvent(NetOffline, ChangeSame)
	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the check did not finish")
	}
	time.Sleep(200 * time.Millisecond)
	for _, n := range names {
		if !measuredNode(t, n).Health(autoTestURL).Alive {
			t.Errorf("%s was marked dead by a check that outlived the offline event", n)
		}
	}
}

// Offline (or asleep) arriving after the start prepared but before the core is running: the providers' first checks neither
// run nor commit.
func TestOfflineDuringStartKeepsTheFirstChecksFromCommitting(t *testing.T) {
	localProbes(t)
	autoCheckInterval, fallbackCheckInterval = 3600, 3600
	var hits atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(func() { unblock(); srv.Close() })
	autoTestURL = srv.URL + "/204"
	socks, _ := socksServer(t, 0)

	beforeRunningHook = func() {
		// The first checks are on their way (held at the server): the lid closes now.
		for deadline := time.Now().Add(3 * time.Second); hits.Load() == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		}
		NetworkEvent(NetAsleep, ChangeSame)
		unblock()
	}
	t.Cleanup(func() { beforeRunningHook = nil })
	startCoreWithLinks(t, socksLink(socks, "First"), "MATCH,DIRECT")
	time.Sleep(500 * time.Millisecond)
	if hits.Load() == 0 {
		t.Fatal("the first checks never started; the test proves nothing")
	}
	if !measuredNode(t, "First").Health(autoTestURL).Alive {
		t.Error("a first check that outlived the lid closing marked the node dead")
	}
	if got := networkPhase(); got != "asleep" {
		t.Errorf("status %q, want asleep", got)
	}
	if backgroundChecksOn() {
		t.Error("background checks are on in a core started asleep")
	}
}
