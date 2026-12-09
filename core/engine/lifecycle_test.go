package engine

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"testing"
	"time"
)

// slowStart pauses a native start before it becomes running.
func slowStart(t *testing.T, wait func()) {
	old := beforeRunningHook
	beforeRunningHook = wait
	t.Cleanup(func() { beforeRunningHook = old })
}

// A slow start (blocked configuration publication) that was cancelled must never stop or replace the core of a newer start,
// and a stop by the old generation afterwards is a no-op.
func TestCancelledSlowStartNeverStopsTheNewerCore(t *testing.T) {
	release := make(chan struct{})
	downloading := make(chan struct{}, 1)
	slowStart(t, func() {
		select {
		case downloading <- struct{}{}:
		default:
		}
		<-release
	})
	t.Cleanup(Stop)
	Stop()

	genA := ReserveGeneration()
	aDone := make(chan error, 1)
	optsA := Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: "MATCH,DIRECT",
		ControllerPort: freePort(t), ControllerSecret: "s"}
	go func() {
		_, err := StartOwned(genA, optsA)
		aDone <- err
	}()
	select {
	case <-downloading:
	case <-time.After(20 * time.Second):
		t.Fatal("start A never reached the configuration publication")
	}

	CancelGeneration(genA)
	genB := ReserveGeneration()
	bDone := make(chan error, 1)
	portB, secretB := freePort(t), "b-secret"
	go func() {
		_, err := StartOwned(genB, Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "MATCH,DIRECT",
			ControllerPort: portB, ControllerSecret: secretB})
		bDone <- err
	}()
	// B waits for the core lock A still holds.
	select {
	case err := <-bDone:
		t.Fatalf("B finished while A holds the core: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	close(release)
	if err := <-aDone; !errors.Is(err, ErrSupersededStart) {
		t.Fatalf("A = %v, want ErrSupersededStart", err)
	}
	if err := <-bDone; err != nil {
		t.Fatalf("B: %v", err)
	}
	if !running.Load() {
		t.Fatal("A finishing late stopped B's core")
	}
	if got := controllerStatus(t, portB, "Bearer "+secretB); got != 200 {
		t.Fatalf("B's controller: %d", got)
	}

	StopOwned(genA)
	if !running.Load() {
		t.Fatal("StopOwned(A) stopped B's core")
	}
	if _, err := StartOwned(genA, Options{}); !errors.Is(err, ErrSupersededStart) {
		t.Fatalf("a superseded generation must not start: %v", err)
	}
	if !running.Load() {
		t.Fatal("a refused start of A stopped B's core")
	}
	StopOwned(genB)
	if running.Load() {
		t.Fatal("StopOwned(B) did not stop B")
	}
}

// A plain Stop also supersedes a start in flight: the core does not come up after a full stop.
func TestStopSupersedesAStartInFlight(t *testing.T) {
	release := make(chan struct{})
	downloading := make(chan struct{}, 1)
	slowStart(t, func() {
		select {
		case downloading <- struct{}{}:
		default:
		}
		<-release
	})
	t.Cleanup(Stop)
	gen := ReserveGeneration()
	opts := Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: "MATCH,DIRECT",
		ControllerPort: freePort(t), ControllerSecret: "s"}
	done := make(chan error, 1)
	go func() {
		_, err := StartOwned(gen, opts)
		done <- err
	}()
	select {
	case <-downloading:
	case <-time.After(20 * time.Second):
		t.Fatal("the start never reached the configuration publication")
	}
	requestedGeneration.Add(1) // what Stop does first; Stop itself would wait for the core lock
	close(release)
	if err := <-done; !errors.Is(err, ErrSupersededStart) {
		t.Fatalf("start = %v, want ErrSupersededStart", err)
	}
	if running.Load() {
		t.Fatal("a superseded start left the core running")
	}
}

// Cold start with an empty home directory and a rule-set server slower than the extension's 15 s timer: the start
// keeps going (nothing stops it), then the core runs, and a stop by another generation changes nothing.
func TestColdStartWithSlowRuleSetDownload(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about 16 s")
	}
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		time.Sleep(16 * time.Second)
		_, _ = w.Write([]byte("+.cold.example\n"))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(Stop)
	Stop()

	home := t.TempDir() // never the owner's cache
	set := ProfileRuleSet{Name: "cold", URL: srv.URL, Behavior: "domain", Format: "text", Interval: 3600}
	prof := Profile{RuleSets: []ProfileRuleSet{set}}
	profileText := profileJSON(t, prof)
	gen := ReserveGeneration()
	port, secret := freePort(t), "cold-secret"
	done := make(chan error, 1)
	go func() {
		_, err := StartOwned(gen, Options{HomeDir: home, ShareLinks: testLinks, Rules: "RULE-SET,cold,DIRECT\nMATCH,DIRECT", Profile: profileText,
			ControllerPort: port, ControllerSecret: secret})
		done <- err
	}()
	// Past the extension's timeout the start is still preparing: not running, not failed.
	select {
	case err := <-done:
		t.Fatalf("start returned within 15 s: %v", err)
	case <-time.After(15 * time.Second):
	}
	if running.Load() {
		t.Fatal("running before the download finished")
	}
	StopOwned(gen + 100) // some other generation: no effect on the start
	if err := <-done; err != nil {
		t.Fatalf("cold start: %v", err)
	}
	if !running.Load() {
		t.Fatal("not running after the late success")
	}
	if got := controllerStatus(t, port, "Bearer "+secret); got != 200 {
		t.Fatalf("controller: %d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits == 0 {
		t.Fatal("the local rule-set server was never used")
	}
	if _, err := os.Stat(ruleSetDefs(&prof, home, nil)[0].path); err != nil {
		t.Fatalf("rule set not cached in the temporary home: %v", err)
	}
}

func TestSetupCrashLog(t *testing.T) {
	t.Cleanup(func() { _ = debug.SetCrashOutput(nil, debug.CrashOptions{}) })
	dir := filepath.Join(t.TempDir(), "AppRoute")
	path := filepath.Join(dir, "core-crash.log")

	unreported, err := SetupCrashLog(path)
	if err != nil || !unreported.IsZero() {
		t.Fatalf("fresh setup: %v, %v", unreported, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("crash log not created: %v", err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v, want 0640", st.Mode().Perm())
	}

	// A crash happened: the next start reports it once and keeps the file for reading.
	if err := os.WriteFile(path, []byte("fatal error: boom\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	crashedAt := time.Now().Add(-time.Hour).Truncate(time.Second)
	_ = os.Chtimes(path, crashedAt, crashedAt)
	unreported, err = SetupCrashLog(path)
	if err != nil || !unreported.Equal(crashedAt) {
		t.Fatalf("unreported crash: %v, %v (want %v)", unreported, err, crashedAt)
	}
	if data, _ := os.ReadFile(path); string(data) != "fatal error: boom\n" {
		t.Fatalf("an unreported crash must stay readable, got %q", data)
	}
	// Reported once: the following start truncates it and reports nothing.
	unreported, err = SetupCrashLog(path)
	if err != nil || !unreported.IsZero() {
		t.Fatalf("second setup: %v, %v", unreported, err)
	}
	if st, _ := os.Stat(path); st.Size() != 0 {
		t.Fatalf("a reported crash must be truncated, size %d", st.Size())
	}
}

func TestCancelGenerationCancelsInflightRuleSetDownload(t *testing.T) {
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(Stop)
	Stop()

	prof := Profile{RuleSets: []ProfileRuleSet{{
		Name: "hang", URL: srv.URL, Behavior: "domain", Format: "text", Interval: 3600,
	}}}
	gen := ReserveGeneration()
	done := make(chan error, 1)
	go func() {
		_, err := StartOwned(gen, Options{
			HomeDir:          t.TempDir(),
			ShareLinks:       testLinks,
			Rules:            "RULE-SET,hang,DIRECT\nMATCH,DIRECT",
			Profile:          profileJSON(t, prof),
			ControllerPort:   freePort(t),
			ControllerSecret: "cancel-dl",
		})
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("rule-set download never started")
	}

	CancelGeneration(gen)
	select {
	case err := <-done:
		if !errors.Is(err, ErrSupersededStart) {
			t.Fatalf("StartOwned = %v, want ErrSupersededStart", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CancelGeneration did not abort in-flight rule-set download within 3s")
	}
}

func TestStopOwnedResetsNetworkStateFromAsleep(t *testing.T) {
	t.Cleanup(Stop)
	Stop()

	gen := ReserveGeneration()
	if _, err := StartOwned(gen, Options{
		HomeDir:          t.TempDir(),
		ShareLinks:       testLinks,
		Rules:            "MATCH,DIRECT",
		ControllerPort:   freePort(t),
		ControllerSecret: "net-reset",
	}); err != nil {
		t.Fatalf("StartOwned: %v", err)
	}
	NetworkEvent(NetAsleep, ChangeSame)
	if !networkAsleep() {
		t.Fatal("expected networkAsleep() == true after NetAsleep event")
	}
	StopOwned(gen)
	if networkAsleep() {
		t.Fatal("StopOwned left network.state stuck in NetAsleep")
	}
}
