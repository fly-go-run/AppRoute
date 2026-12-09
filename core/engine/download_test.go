package engine

import (
	"context"
	"errors"

	"net/http"
	"net/http/httptest"

	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

func TestNativeDownloadLimitsStatusAndCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != subUserAgent {
			t.Errorf("user-agent = %q", r.UserAgent())
		}
		switch r.URL.Path {
		case "/status":
			w.WriteHeader(503)
			_, _ = w.Write([]byte("credential-secret"))
		case "/cancel":
			<-r.Context().Done()
		default:
			_, _ = w.Write([]byte("0123456789"))
		}
	}))
	defer srv.Close()
	if _, err := downloadBytes(context.Background(), srv.URL+"?token=credential-secret", "", 5, nil); !errors.Is(err, errDownloadSize) {
		t.Fatalf("size: %v", err)
	}
	_, err := downloadBytes(context.Background(), srv.URL+"/status?token=credential-secret", "", 100, nil)
	if got := downloadReason(err); got != "the server answered 503 Service Unavailable" {
		t.Fatalf("status: %s", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = downloadBytes(ctx, srv.URL+"/cancel", "", 100, nil)
	if downloadReason(err) != "the download timed out" {
		t.Fatalf("cancel: %v", err)
	}
}
func TestNativeDownloadNamedExitNeverFallsBackOrRegisters(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	if _, err := downloadBytes(context.Background(), srv.URL, "missing-exit", 100, nil); err == nil {
		t.Fatal("unknown exit accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("unknown exit dialled directly")
	}
	before := connectionSource().Count()
	if _, err := downloadBytes(context.Background(), srv.URL, "DIRECT", 100, nil); err != nil {
		t.Fatal(err)
	}
	if connectionSource().Count() != before {
		t.Fatal("maintenance download registered an application flow")
	}
}
func TestNativeFetcherCoalescesAndOnlyAcceptsCommittedHash(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	f := newNativeFetcher(func(context.Context) ([]byte, error) {
		if reads.Add(1) == 1 {
			close(entered)
			<-release
		}
		return []byte("v1"), nil
	}, func(b []byte) (string, error) { return string(b), nil }, func(string) error { return nil })
	defer f.Close()
	var wg sync.WaitGroup
	wg.Add(8)
	for range 8 {
		go func() {
			defer wg.Done()
			_, _, err := f.Update()
			if err != nil {
				t.Error(err)
			}
		}()
	}
	<-entered
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	if reads.Load() != 1 {
		t.Fatalf("overlapping calls downloaded %d times", reads.Load())
	}
	commits := 0
	g := newNativeFetcher(func(context.Context) ([]byte, error) { return []byte("v1"), nil }, func(b []byte) (string, error) { return string(b), nil }, func(string) error {
		commits++
		if commits == 1 {
			return errors.New("refused")
		}
		return nil
	})
	defer g.Close()
	if _, _, err := g.Update(); err == nil {
		t.Fatal("failed commit accepted")
	}
	if _, same, err := g.Update(); err != nil || same || commits != 2 {
		t.Fatalf("refused body poisoned hash: %v %v %d", err, same, commits)
	}
	if _, same, err := g.Update(); err != nil || !same || commits != 2 {
		t.Fatalf("accepted hash not reused: %v %v %d", err, same, commits)
	}
}
func TestNativeRuleSetSkippedAndFailedUpdateKeepsCache(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	var body atomic.Value
	body.Store("DOMAIN-SUFFIX,live.example\nGEOIP,CN\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) }))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "rules")
	original := []byte(body.Load().(string))
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := newRuleSet(ruleSetDef{Name: "test", URL: srv.URL + "?token=secret", Behavior: "classical", Format: "text", path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Count() != 1 || p.Skipped() != 1 {
		t.Fatalf("count=%d skipped=%d", p.Count(), p.Skipped())
	}
	body.Store("GEOIP,CN\nGEOSITE,secret-value\n")
	if err := p.Update(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("empty accepted or error leaked: %v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(original) || !p.Match(&V2R.Meta{Domain: "a.live.example"}) || p.LastErrorKind() != "parse" {
		t.Fatal("failed refresh replaced loaded data or cache")
	}
	body.Store("DOMAIN,new.example\n")
	if err := p.Update(); err != nil {
		t.Fatal(err)
	}
	if p.Skipped() != 0 || p.Match(&V2R.Meta{Domain: "a.live.example"}) || !p.Match(&V2R.Meta{Domain: "new.example"}) {
		t.Fatal("successful refresh did not replace the set")
	}
}

func TestNativeRulesRejectRawGeoAndKeepSnapshot(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	before := cur.Load()
	_, err := Apply(currentLinks(), "GEOSITE,not-in-catalogue,DIRECT\nMATCH,REJECT", currentProfile())
	if err == nil {
		t.Fatal("raw geo without a native compiler was accepted")
	}
	if cur.Load() != before {
		t.Fatal("unsupported raw rule replaced the current snapshot")
	}
	if _, _, target := matchRoute(t, "unchanged.example", nil); target != "DIRECT" {
		t.Fatal("old rules were lost")
	}
}

func TestNativeFetcherSameCommitStaysInFlight(t *testing.T) {
	var reads atomic.Int32
	f := newNativeFetcher(func(context.Context) ([]byte, error) { reads.Add(1); return []byte("same"), nil }, func(b []byte) (string, error) { return string(b), nil }, func(string) error { return nil })
	defer f.Close()
	_, _, _ = f.Update()
	entered, release := make(chan struct{}), make(chan struct{})
	f.sameCommit = func() error { close(entered); <-release; return nil }
	done := make(chan struct{})
	go func() { defer close(done); _, _, _ = f.Update() }()
	<-entered
	f.mu.Lock()
	active := f.active != nil
	f.mu.Unlock()
	if !active {
		t.Error("same-content commit escaped the serialized flight")
	}
	close(release)
	<-done
}
func TestNativeFetchErrorRedactionSurvivesLaterRefresh(t *testing.T) {
	fail := true
	f := newNativeFetcher(func(context.Context) ([]byte, error) {
		if fail {
			return nil, errors.New("Get https://private.example/?token=secret")
		}
		return []byte("good"), nil
	}, func(b []byte) (string, error) { return string(b), nil }, func(string) error { return nil })
	defer f.Close()
	_, _, first := f.Update()
	fail = false
	_, _, _ = f.Update()
	if first == nil || first.Error() != "the download failed" {
		t.Fatalf("old result lost its redaction: %v", first)
	}
}
func TestNativeRuleSetCacheFailureReportedAndBOMSkipCount(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	buf := []byte("\xef\xbb\xbfDOMAIN,first.example\nGEOIP,CN\n")
	set, err := loadRuleSetBytes(buf, ruleSetDef{Behavior: "classical", Format: "list"})
	if err != nil || set.Count() != 1 || set.Skipped() != 1 {
		t.Fatalf("BOM counts: %v %v", set, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("new.example\n")) }))
	defer srv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "set")
	if err := os.WriteFile(path, []byte("old.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := newRuleSet(ruleSetDef{Name: "test", URL: srv.URL, Behavior: "domain", Format: "text", path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if err := p.Update(); err == nil {
		t.Fatal("unwritable cache accepted")
	}
	if p.LastErrorKind() != "cache" || !p.Match(&V2R.Meta{Domain: "old.example"}) {
		t.Fatalf("cache failure status=%s", p.LastErrorKind())
	}
	got, _ := os.ReadFile(path)
	if string(got) != "old.example\n" {
		t.Fatal("failed write changed cache")
	}
}
