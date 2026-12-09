package engine

import (
	"io"
	"net"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

func TestFailureStreakTriggersOnceInsideTheWindow(t *testing.T) {
	s := newFailureStreak(5, 10*time.Second, 30*time.Second)
	t0 := time.Unix(1000, 0)
	for i := range 4 {
		if fire, _, _ := s.failed(t0.Add(time.Duration(i) * time.Second)); fire {
			t.Fatalf("failure %d fired", i+1)
		}
	}
	fire, n, span := s.failed(t0.Add(4 * time.Second))
	if !fire || n != 5 || span != 4*time.Second {
		t.Fatalf("fifth failure: fire=%v n=%d span=%v", fire, n, span)
	}
	if fire, _, _ := s.failed(t0.Add(5 * time.Second)); fire {
		t.Fatal("a sixth failure right after the trigger fired again")
	}
}

func TestFailureStreakIgnoresFailuresSpreadBeyondTheWindow(t *testing.T) {
	s := newFailureStreak(5, 10*time.Second, 30*time.Second)
	t0 := time.Unix(1000, 0)
	// One failure every 3 s: never five inside any 10 s.
	for i := range 20 {
		if fire, _, _ := s.failed(t0.Add(time.Duration(i) * 3 * time.Second)); fire {
			t.Fatalf("failure %d fired", i+1)
		}
	}
	// Exactly the window between the first and the fifth still counts.
	s = newFailureStreak(5, 10*time.Second, 30*time.Second)
	for i := range 4 {
		s.failed(t0.Add(time.Duration(i) * 2500 * time.Millisecond))
	}
	if fire, _, _ := s.failed(t0.Add(10 * time.Second)); !fire {
		t.Fatal("five failures within exactly the window did not fire")
	}
}

func TestFailureStreakResetsOnEstablished(t *testing.T) {
	s := newFailureStreak(5, 10*time.Second, 30*time.Second)
	t0 := time.Unix(1000, 0)
	for i := range 4 {
		s.failed(t0.Add(time.Duration(i) * time.Second))
	}
	s.established()
	for i := range 4 {
		if fire, _, _ := s.failed(t0.Add(time.Duration(4+i) * time.Second)); fire {
			t.Fatalf("failure %d after an established flow fired: the run was not reset", i+1)
		}
	}
	if fire, n, _ := s.failed(t0.Add(8 * time.Second)); !fire || n != 5 {
		t.Fatalf("five failures after the reset: fire=%v n=%d", fire, n)
	}
}

func TestFailureStreakThrottle(t *testing.T) {
	s := newFailureStreak(5, 10*time.Second, 30*time.Second)
	t0 := time.Unix(1000, 0)
	at := t0
	burst := func() (fired int) {
		for range 10 {
			if fire, _, _ := s.failed(at); fire {
				fired++
			}
			at = at.Add(100 * time.Millisecond)
		}
		return fired
	}
	if n := burst(); n != 1 {
		t.Fatalf("first burst fired %d times, want 1", n)
	}
	// Still inside the 30 s after the trigger: nothing, however many fail.
	at = t0.Add(20 * time.Second)
	if n := burst(); n != 0 {
		t.Fatalf("a burst inside the throttle fired %d times", n)
	}
	// The trigger was the fifth failure (t0 + 400 ms), so the throttle ends at t0 + 30.4 s. Failures inside it were not
	// kept: a run after it starts from zero.
	if fire, _, _ := s.failed(t0.Add(30*time.Second + 399*time.Millisecond)); fire {
		t.Fatal("a failure just before the throttle ends fired")
	}
	at = t0.Add(31 * time.Second)
	for i := range 4 {
		if fire, _, _ := s.failed(at.Add(time.Duration(i) * time.Millisecond)); fire {
			t.Fatalf("failure %d after the throttle fired: failures inside it were counted", i+1)
		}
	}
	if fire, _, _ := s.failed(at.Add(5 * time.Millisecond)); !fire {
		t.Fatal("a full run after the throttle did not fire")
	}
}

func TestCountsAsDialFailure(t *testing.T) {
	chain := []string{SelectGroup, "N"}
	for _, c := range []struct {
		name string
		e    V2D.Failed
		want bool
	}{
		{"timeout", V2D.Failed{Rule: "InUser", Chain: chain, Kind: V2D.KindTimeout}, true},
		{"offline", V2D.Failed{Rule: "Match", Chain: []string{"DIRECT"}, Kind: V2D.KindOffline}, true},
		{"dns", V2D.Failed{Rule: "Match", Chain: []string{"DIRECT"}, Kind: V2D.KindDNS}, true},
		{"refused", V2D.Failed{Rule: "InUser", Chain: chain, Kind: V2D.KindRefused}, false},
		{"unknown", V2D.Failed{Rule: "InUser", Chain: chain, Kind: V2D.KindUnknown}, false},
		{"auth", V2D.Failed{Rule: "InUser", Chain: chain, Kind: V2D.KindAuth}, false},
		{"reject", V2D.Failed{Rule: "InUser", Chain: []string{"REJECT"}, Kind: V2D.KindRejected}, false},
		{"strict direct", V2D.Failed{Rule: "Match", Chain: []string{"DIRECT"}, Kind: V2D.KindStrictDirect}, false},
		{"no decision", V2D.Failed{Kind: V2D.KindUnknown}, false},
		{"fake IP gone, no decision", V2D.Failed{Kind: V2D.KindDNS, Reason: V2D.ReasonFakeIPMissing}, false},
	} {
		if got := countsAsDialFailure(&c.e); got != c.want {
			t.Errorf("%s: counts = %v, want %v", c.name, got, c.want)
		}
	}
}

// --- with a real core ---

// fastStreak keeps the throttle out of the way (threshold and window stay: the six failures come within a second); the
// values are read when the core starts.
func fastStreak(t *testing.T) {
	t.Helper()
	oldN, oldW, oldT := streakThreshold, streakWindow, streakThrottle
	streakThrottle = 0
	t.Cleanup(func() { streakThreshold, streakWindow, streakThrottle = oldN, oldW, oldT })
}

// silentForwarder relays to 127.0.0.1:target until mute is called; after that it accepts connections and never answers,
// so a dial through it times out (refusing would be a host's answer, which the streak does not count).
func silentForwarder(t *testing.T, target int) (port int, mute func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var muted atomic.Bool
	done := make(chan struct{})
	t.Cleanup(func() { l.Close(); close(done) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if muted.Load() {
					select {
					case <-done:
					case <-time.After(30 * time.Second):
					}
					return
				}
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
	return l.Addr().(*net.TCPAddr).Port, func() { muted.Store(true) }
}

// selectedNodeTimesOut starts a core whose foo app goes 节点选择 → N (a SOCKS node behind a forwarder, also 自动选择's only
// member), checks the route works and the start probe has finished, then mutes N, sets the probe target as targetUp says
// and lets six flows time out through the selector. It returns the probe target's hit count before the failures.
func selectedNodeTimesOut(t *testing.T, targetUp bool) (target *probeTarget, base int32) {
	t.Helper()
	localProbes(t)
	fallbackCheckInterval, autoCheckInterval = 3600, 3600 // restored by localProbes: only the checks under test run
	fastRecheck(t)
	fastStreak(t)
	target = newProbeTarget(t, true)
	useReadinessProbe(t, target.url)
	socks, _ := socksServer(t, 0)
	node, mute := silentForwarder(t, socks)
	echo, _ := echoServer(t)
	ctl, secret := startCoreWithLinks(t, socksLink(node, "N"), policyBlock("IN-USER,com.example.foo,"+SelectGroup)+"MATCH,DIRECT")
	selectNode(t, ctl, secret, SelectGroup, "N")
	events := collectEvents(t)

	good := dialFrom(t, "127.0.0.1", echo, fooApp, 58000)
	if _, err := tryEcho(good, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	good.Close()
	if ev := events.endWithin(t, 58000, 2*time.Second); !reflect.DeepEqual(ev.Chain, []string{SelectGroup, "N"}) {
		t.Fatalf("the route is not the selector's: %v", ev.Chain)
	}
	waitUntil(t, 3*time.Second, "the start probe to end", func() bool { return target.hits.Load() > 0 && !probeRunning() })
	pd := checkedGroups()[AutoGroup]
	if pd == nil {
		t.Fatal("no 自动选择")
	}
	// The start probe's success started a group check in its own goroutine: one that measured N after the mute would mark
	// it dead and let the all-dead recheck start the probe instead of the streak. CheckFresh waits for a check in flight and
	// measures once more; the Check after it joins the probe's check if that one only got going meanwhile.
	pd.CheckFresh()
	pd.Check()
	if groupAllDead(pd) {
		t.Fatal("自动选择 is not healthy before the failures")
	}

	base = target.hits.Load()
	target.up.Store(targetUp)
	mute()
	var wg sync.WaitGroup
	for i := range 6 {
		conn := dialFrom(t, "127.0.0.1", echo, fooApp, uint16(58001+i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := tryEcho(conn, 8*time.Second); err == nil {
				t.Error("a flow through the muted node got through")
			}
			conn.Close()
		}()
	}
	wg.Wait()
	for i := range 6 {
		ev := events.endWithin(t, uint16(58001+i), 2*time.Second)
		if ev.Failure != "timeout" || !reflect.DeepEqual(ev.Chain, []string{SelectGroup, "N"}) {
			t.Fatalf("flow %d: failure %q chain %v, want a timeout through the selector", i+1, ev.Failure, ev.Chain)
		}
	}
	// The selector recorded no health: the all-dead recheck cannot be what starts the probe below.
	if groupAllDead(pd) {
		t.Fatal("自动选择 already all-dead after the failures: the test would not tell the streak from the recheck")
	}
	return target, base
}

// N4 B: timeouts through a selector-picked node start the probe; with nothing answering it, the status becomes
// noInternet (on the probe's second failure, as at a core start).
func TestDialFailureStreakStartsProbeAndReportsNoInternet(t *testing.T) {
	target, base := selectedNodeTimesOut(t, false)
	waitUntil(t, 3*time.Second, "the streak to start the probe", func() bool { return target.hits.Load() > base })
	waitUntil(t, 3*time.Second, "the status to become noInternet", func() bool { return NetworkStatus() == "noInternet" })
	if target.hits.Load()-base < 2 {
		t.Fatalf("noInternet after %d probe attempts, want the second failure", target.hits.Load()-base)
	}
}

// N4 B: when the probe gets through, the network is fine and only the node is down: the status stays online and the
// probe's success re-checks the groups, which marks N dead.
func TestDialFailureStreakWithWorkingProbeRechecksGroups(t *testing.T) {
	target, base := selectedNodeTimesOut(t, true)
	waitUntil(t, 3*time.Second, "the streak to start the probe", func() bool { return target.hits.Load() > base })
	pd := checkedGroups()[AutoGroup]
	// The re-check's member probe times out through the muted node (5 s).
	deadline := time.Now().Add(9 * time.Second)
	for !groupAllDead(pd) {
		if s := NetworkStatus(); s != "online" {
			t.Fatalf("status %q while the probe gets through", s)
		}
		if time.Now().After(deadline) {
			t.Fatal("the group re-check did not mark N dead")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s := NetworkStatus(); s != "online" {
		t.Fatalf("status %q after the re-check", s)
	}
}
