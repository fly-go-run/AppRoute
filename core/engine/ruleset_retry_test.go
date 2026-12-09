package engine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuleSetRetryDelayGrowsAndIsCapped(t *testing.T) {
	day := 24 * time.Hour
	for _, c := range []struct {
		failures int
		interval time.Duration
		want     time.Duration
	}{
		{1, day, time.Minute},
		{2, day, 2 * time.Minute},
		{3, day, 4 * time.Minute},
		{8, day, 128 * time.Minute},
		{9, day, 256 * time.Minute},
		{10, day, 6 * time.Hour},                // capped at six hours
		{100, day, 6 * time.Hour},               // and stays there
		{5, 10 * time.Minute, 10 * time.Minute}, // never longer than the set's own interval
		{1, 30 * time.Second, 30 * time.Second}, // a short interval is not stretched
	} {
		if got := ruleSetRetryDelay(c.failures, c.interval); got != c.want {
			t.Errorf("%d failures, interval %v: %v, want %v", c.failures, c.interval, got, c.want)
		}
	}
}

// The backoff counts failures since the last success of any update: after a manual retry or a network catch-up worked,
// the next scheduled failure waits a minute again, not hours.
func TestRuleSetBackoffRestartsAfterAnyExternalSuccess(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	var good atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if good.Load() {
			_, _ = w.Write([]byte("DOMAIN,new.example\n"))
		} else {
			_, _ = w.Write([]byte("GEOIP,CN\nGEOSITE,x\n")) // nothing usable: the update is refused
		}
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "rules")
	if err := os.WriteFile(path, []byte("DOMAIN,old.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := newRuleSet(ruleSetDef{Name: "test", URL: srv.URL, Behavior: "classical", Format: "text", path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	day := 24 * time.Hour
	for i := 1; i <= 4; i++ {
		if p.Update() == nil {
			t.Fatal("refused body accepted")
		}
	}
	if got := p.retryDelay(day); got != 8*time.Minute {
		t.Fatalf("after 4 failures: %v", got)
	}
	good.Store(true)
	if err := p.Update(); err != nil { // what the REST retry or a catch-up does
		t.Fatal(err)
	}
	good.Store(false)
	if p.Update() == nil {
		t.Fatal("refused body accepted")
	}
	if got := p.retryDelay(day); got != time.Minute {
		t.Fatalf("first failure after an external success waits %v, want 1m", got)
	}
}
