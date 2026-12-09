package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// SUB2: a subscription with interval -1 downloads only on a user action (the first fetch of an add, 更新, a changed address).

// manualHome is a home folder with a cache file for s1, as old as asked; nodes false writes a body without any node.
func manualHome(t *testing.T, node int, age time.Duration, nodes bool) string {
	t.Helper()
	home := testHome(t)
	_ = os.RemoveAll(home)
	body := []byte("proxies: []\n")
	if nodes {
		body = clashBody(socksYAML("A", node))
	}
	path := filepath.Join(home, subCacheDir, "s1.yaml")
	if err := writeFileAtomic(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	return home
}

// Nothing is requested at a start, whatever the cache holds, nor on a wake, nor after a failed update; 更新 still downloads.
func TestManualSubscriptionDownloadsOnlyWhenAsked(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	for _, c := range []struct {
		name         string
		cache, nodes bool
	}{{"stale cache", true, true}, {"empty cache", true, false}, {"no cache", false, false}} {
		name := c.name
		t.Run(name, func(t *testing.T) {
			home := testHome(t)
			_ = os.RemoveAll(home)
			if c.cache {
				home = manualHome(t, node, 30*24*time.Hour, c.nodes)
			}
			srv := newSubServer(t, clashBody(socksYAML("A", node)))
			startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", subIntervalManual)), SecretURLs: map[string]string{"s1": srv.url()}})
			time.Sleep(1500 * time.Millisecond) // minSubInterval is 1 s here: a timer would have fired
			wakeSubscriptions(false)
			wakeSubscriptions(true)
			time.Sleep(500 * time.Millisecond)
			if n := srv.hits.Load(); n != 0 {
				t.Fatalf("%d requests without a user action", n)
			}
			if st := subStatusOf(t, "s1"); name == "stale cache" && (st.Nodes != 1 || st.Error != "") {
				t.Errorf("status of the cache = %+v", st)
			}

			// A failed update is not retried (and the first backoff would be 10 s: the loop's delay is checked below).
			srv.fail(503)
			if err := RefreshSubscription("s1"); err == nil {
				t.Fatal("a failing update succeeded")
			}
			wakeSubscriptions(true)
			time.Sleep(1500 * time.Millisecond)
			if n := srv.hits.Load(); n != 1 {
				t.Fatalf("%d requests after one failed update, want 1", n)
			}

			srv.set(clashBody(socksYAML("A", node)))
			if err := RefreshSubscription("s1"); err != nil {
				t.Fatal(err)
			}
			if st := subStatusOf(t, "s1"); st.Nodes != 1 || st.Error != "" {
				t.Errorf("status after 更新 = %+v", st)
			}
			time.Sleep(1500 * time.Millisecond)
			if n := srv.hits.Load(); n != 2 {
				t.Errorf("%d requests, want 2 (the two updates)", n)
			}
		})
	}
}

// Every delay of a manual source is "no timer": -1 is never turned into a duration.
func TestManualSubscriptionHasNoDelays(t *testing.T) {
	s := newSubSource("s1", subIntervalManual, "http://127.0.0.1/x", t.TempDir())
	if d := s.firstDelay(); d != subNoTimer {
		t.Errorf("firstDelay = %v", d)
	}
	for _, failures := range []int{1, 5, 50} {
		if d := s.retryDelay(failures); d != subNoTimer {
			t.Errorf("retryDelay(%d) = %v", failures, d)
		}
	}
	for _, full := range []bool{false, true} {
		if d := s.catchUpDelay(full); d != subNoTimer {
			t.Errorf("catchUpDelay(%v) = %v", full, d)
		}
	}
	s.setInterval(0)
	if d := s.firstDelay(); d != 0 { // no data: refresh now, as for any source
		t.Errorf("firstDelay of a 0 interval without data = %v", d)
	}
}

// Adding a manual subscription downloads once and never again by itself.
func TestManualSubscriptionAddedDownloadsOnce(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(node, "Live"), Rules: "MATCH,DIRECT", Profile: profileJSON(t, Profile{})})
	if _, err := ApplyWithSecrets(currentLinks(), "MATCH,DIRECT", profileJSON(t, oneSub("s1", subIntervalManual)), map[string]string{"s1": srv.url()}); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s1"); st.Nodes != 1 || st.Error != "" {
		t.Fatalf("status = %+v", st)
	}
	time.Sleep(2500 * time.Millisecond)
	if n := srv.hits.Load(); n != 1 {
		t.Errorf("%d requests, want the one of the add", n)
	}

	// A failing add still rejects.
	bad := newSubServer(t, nil)
	bad.fail(500)
	prof := Profile{Subscriptions: []ProfileSubscription{{ID: "s1", Name: "Main", Interval: subIntervalManual}, {ID: "s2", Name: "Other", Interval: subIntervalManual}}}
	if _, err := ApplyWithSecrets(currentLinks(), "MATCH,DIRECT", profileJSON(t, prof), map[string]string{"s1": srv.url(), "s2": bad.url()}); err == nil {
		t.Error("a manual subscription whose first fetch failed was added")
	}
}

// A new address of a manual subscription is fetched once, at the save.
func TestManualSubscriptionFetchesOnceForAChangedAddress(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	first := newSubServer(t, clashBody(socksYAML("A", node)))
	second := newSubServer(t, clashBody(socksYAML("A", node), socksYAML("B", node)))
	home := manualHome(t, node, time.Hour, true)
	startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", subIntervalManual)), SecretURLs: map[string]string{"s1": first.url()}})
	if _, err := ApplyWithSecrets(currentLinks(), "MATCH,DIRECT", currentProfile(), map[string]string{"s1": second.url()}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "the fetch of the new address", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	time.Sleep(2500 * time.Millisecond)
	if first.hits.Load() != 0 || second.hits.Load() != 1 {
		t.Errorf("requests: old address %d, new address %d, want 0 and 1", first.hits.Load(), second.hits.Load())
	}
}

// Changing the interval takes effect at once, in both directions.
func TestSubscriptionIntervalSwitch(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	secrets := func(srv *subServer) map[string]string { return map[string]string{"s1": srv.url()} }

	t.Run("manual to scheduled, last update long ago", func(t *testing.T) {
		srv := newSubServer(t, clashBody(socksYAML("A", node)))
		home := manualHome(t, node, 30*24*time.Hour, true)
		startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", subIntervalManual)), SecretURLs: secrets(srv)})
		time.Sleep(1200 * time.Millisecond)
		if n := srv.hits.Load(); n != 0 {
			t.Fatalf("%d requests while manual", n)
		}
		if _, err := Apply(currentLinks(), "MATCH,DIRECT", profileJSON(t, oneSub("s1", 300))); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, 10*time.Second, "the refresh that was due", func() bool { return srv.hits.Load() == 1 })
	})

	t.Run("manual to scheduled, updated a moment ago", func(t *testing.T) {
		srv := newSubServer(t, clashBody(socksYAML("A", node)))
		home := manualHome(t, node, 0, true)
		startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", subIntervalManual)), SecretURLs: secrets(srv)})
		if _, err := Apply(currentLinks(), "MATCH,DIRECT", profileJSON(t, oneSub("s1", 300))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2500 * time.Millisecond)
		if n := srv.hits.Load(); n != 0 {
			t.Errorf("%d requests: the next refresh is 300 s after the last update", n)
		}
		// ... and the timer is armed: a shorter interval that is already past fires at once.
		if _, err := Apply(currentLinks(), "MATCH,DIRECT", profileJSON(t, oneSub("s1", 1))); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, 10*time.Second, "the refresh of the shorter interval", func() bool { return srv.hits.Load() >= 1 })
	})

	t.Run("scheduled to manual", func(t *testing.T) {
		srv := newSubServer(t, clashBody(socksYAML("A", node)))
		startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 1)), SecretURLs: secrets(srv)})
		waitUntil(t, 10*time.Second, "two refreshes", func() bool { return srv.hits.Load() >= 2 })
		if _, err := Apply(currentLinks(), "MATCH,DIRECT", profileJSON(t, oneSub("s1", subIntervalManual))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond) // a download already in flight finishes
		hits := srv.hits.Load()
		time.Sleep(3 * time.Second)
		if n := srv.hits.Load(); n != hits {
			t.Errorf("%d requests after switching to manual", n-hits)
		}
	})
}
