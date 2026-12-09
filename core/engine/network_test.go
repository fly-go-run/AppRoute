package engine

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recordingResolver wraps the live resolver and counts the cache clears and connection resets it is asked for.
type recordingResolver struct{ cleared, reset atomic.Int32 }

func recordNativeDNS(t *testing.T) *recordingResolver {
	r := new(recordingResolver)
	clear, reset := clearNativeDNS, resetNativeDNS
	clearNativeDNS = func() { r.cleared.Add(1); clear() }
	resetNativeDNS = func() { r.reset.Add(1); reset() }
	t.Cleanup(func() { clearNativeDNS, resetNativeDNS = clear, reset })
	return r
}

func shortQuietWindow(t *testing.T, d time.Duration) {
	t.Helper()
	old := quietWindow
	quietWindow = d
	t.Cleanup(func() { quietWindow = old })
}

func waitUntil(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestMajorChangeClearsDNSAndClosesConnections(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	echoPort, _ := echoServer(t)
	startCore(t, "MATCH,DIRECT")
	rec := recordNativeDNS(t)

	conn := dial(t, "127.0.0.1", echoPort, Identity{Process: "curl"})
	expectEcho(t, conn)
	live := theConns.Count()
	if live == 0 {
		t.Fatal("no core connection is open before the network change")
	}

	NetworkEvent(NetOnline, ChangeMajor)

	waitUntil(t, 2*time.Second, "DNS cache clear and resolver reset", func() bool { return rec.cleared.Load() > 0 && rec.reset.Load() > 0 })
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection survived the network change")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection was not closed by the network change")
	}
	live = theConns.Count()
	if live != 0 {
		t.Fatalf("%d core connections still tracked", live)
	}
}

// tcpForwarder relays every connection to 127.0.0.1:target until stop is called; after that connections are refused.
func tcpForwarder(t *testing.T, target int) (port int, stop func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() { l.Close() }
}

// A node that passes the first health check and then starts refusing connections (the network under it went away):
// a flow dialled through "Flaky · 可回退" fails while mihomo still believes the node is alive, and with
// failure-triggered checks allowed that makes mihomo health-check the group (the probe server sees it).
// `probeHits` counts the probes that reach the server; `breakNode` makes the node refuse from now on.
func flakyFallbackSetup(t *testing.T) (echoPort int, probeHits *atomic.Int32, breakNode func()) {
	t.Helper()
	localProbes(t)
	// No periodic check may fire during the test: only the failure-triggered one and ours are counted.
	oldFBI, oldAutoI := fallbackCheckInterval, autoCheckInterval
	fallbackCheckInterval, autoCheckInterval = 3600, 3600
	t.Cleanup(func() { fallbackCheckInterval, autoCheckInterval = oldFBI, oldAutoI })
	probeHits = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probeHits.Add(1)
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	fallbackProbeURL = srv.URL + "/"

	echoPort, _ = echoServer(t)
	socks, _ := socksServer(t, 0)
	flaky, breakNode := tcpForwarder(t, socks)
	startCoreWithLinks(t, socksLink(flaky, "Flaky"), policyBlock("IN-USER,com.example.foo,Flaky"+FallbackSuffix)+"MATCH,DIRECT")
	// The checks every group runs at start; Flaky passes them. mihomo reuses a group's check result for one second,
	// and a flow now falls through to DIRECT at once instead of retrying for seconds, so let that window pass.
	time.Sleep(1500 * time.Millisecond)
	breakNode()
	return echoPort, probeHits, breakNode
}

func TestDialFailureStartsHealthCheckWhenNotQuiet(t *testing.T) {
	port, hits, _ := flakyFallbackSetup(t)
	before := hits.Load()
	for i := 0; i < 5; i++ {
		_ = echoOnce(port, fooApp)
	}
	waitUntil(t, 5*time.Second, "a failure-triggered health check", func() bool { return hits.Load() > before })
}

func TestQuietWindowSuppressesFailureChecksThenChecksOnce(t *testing.T) {
	shortQuietWindow(t, 600*time.Millisecond)
	// The readiness probe never succeeds here (refused), so the window runs to its upper bound as before N2.
	useReadinessProbe(t, unreachableProbeURL)
	port, hits, _ := flakyFallbackSetup(t)

	NetworkChanged(true) // offline: quiet until the network is back and settled
	before := hits.Load()
	// mihomo retries a refused dial for a while, so these flows keep failing (and would normally trigger a check).
	var flows sync.WaitGroup
	for i := 0; i < 4; i++ {
		flows.Add(1)
		go func() { defer flows.Done(); _ = echoOnce(port, fooApp) }()
	}
	time.Sleep(1200 * time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d health-check probes ran while offline", n-before)
	}
	flows.Wait()

	NetworkChanged(false) // back online: still quiet for the window, then one check
	time.Sleep(300 * time.Millisecond)
	if n := hits.Load(); n != before {
		t.Fatalf("%d probes ran inside the quiet window", n-before)
	}
	waitUntil(t, 5*time.Second, "the health check after the window", func() bool { return hits.Load() > before })
	// Flaky is now known dead: flows reach the destination through the fallback.
	eventuallyEcho(t, port, fooApp, 5*time.Second)
}
