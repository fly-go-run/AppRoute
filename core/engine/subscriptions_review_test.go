package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// missingEvents are the core's events that carry no connection but a changed set of missing policy targets.
func (c *collector) missingEvents() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Event
	for _, ev := range c.events {
		if ev.MissingTargetsChanged {
			out = append(out, ev)
		}
	}
	return out
}

// A publish nobody asked for (the first download of a cold start, a refresh that removes a node) tells the extension the
// new missing targets through the event channel; the wire form carries a kind and the set.
func TestSubscriptionBackgroundPublishEmitsMissingTargets(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	srv.hold()
	rules := policyBlock("IN-USER,"+subApp+",A · s1") + "MATCH,DIRECT"
	home := testHome(t)
	_ = os.RemoveAll(home)
	events := collectEvents(t)
	startSubCore(t, Options{HomeDir: home, Rules: rules, Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}})
	if got := MissingTargets(); len(got) != 1 || got[0] != "A · s1" {
		t.Fatalf("missing targets at the cold start = %v", got)
	}
	if n := len(events.missingEvents()); n != 0 {
		t.Fatalf("%d missing-target events before any publish", n)
	}

	srv.release()
	waitUntil(t, 10*time.Second, "the first download", func() bool { return len(events.missingEvents()) == 1 })
	ev := events.missingEvents()[0]
	if len(ev.MissingTargets) != 0 || len(MissingTargets()) != 0 || ev.Token != 0 || ev.Port != 0 {
		t.Fatalf("event %+v, core %v", ev, MissingTargets())
	}
	wire := ev.JSON()
	if !strings.Contains(wire, `"kind":"missing-targets"`) || !strings.Contains(wire, `"missingTargets":[]`) {
		t.Errorf("wire form = %s", wire)
	}

	// The node leaves upstream: the set is told again, with the name.
	srv.set(clashBody(socksYAML("Other", node)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "the second event", func() bool { return len(events.missingEvents()) == 2 })
	if got := events.missingEvents()[1].MissingTargets; len(got) != 1 || got[0] != "A · s1" {
		t.Errorf("second event targets = %v", got)
	}
	// A refresh that changes nothing about the targets says nothing.
	srv.set(clashBody(socksYAML("Other", node), socksYAML("More", node)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(events.missingEvents()); n != 2 {
		t.Errorf("%d events, want 2", n)
	}
}

func lockDown(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("directory permissions do not bind root")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

// A cache that cannot be written refuses the candidate: a new subscription is not added, a refresh keeps the running
// nodes and the previous cache, and the body is not remembered as done (the same body works once the folder does).
func TestSubscriptionCacheWriteFailureRefusesTheCandidate(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(node, "Live"), Rules: "MATCH,DIRECT", Profile: profileJSON(t, Profile{})})
	dir := filepath.Join(home, subCacheDir)
	lockDown(t, dir)
	secrets := map[string]string{"s1": srv.url()}
	withSub := profileJSON(t, oneSub("s1", 3600))

	// Add: refused, nothing changed.
	_, err := ApplyWithSecrets(currentLinks(), currentRules(), withSub, secrets)
	if err == nil || !strings.Contains(err.Error(), "cache") {
		t.Fatalf("the add with an unwritable cache: %v", err)
	}
	if strings.Contains(Status(), `"subscriptions"`) {
		t.Fatalf("a refused add left a subscription: %s", Status())
	}
	if _, ok := cur.Load().exits["A · s1"]; ok {
		t.Fatal("the node of a refused add is running")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyWithSecrets(currentLinks(), currentRules(), withSub, secrets); err != nil {
		t.Fatalf("the add once the folder is writable: %v", err)
	}
	if cacheOf(home, "s1") == nil {
		t.Fatal("no cache after the add")
	}
	before := string(cacheOf(home, "s1"))

	// Refresh: refused with kind cache, the old nodes and cache stay.
	srv.set(clashBody(socksYAML("B", node)))
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	err = RefreshSubscription("s1")
	var se *SubscriptionError
	if !errors.As(err, &se) || se.Kind != subErrCache {
		t.Fatalf("refresh with an unwritable cache: %v", err)
	}
	if strings.Contains(err.Error(), home) {
		t.Errorf("the error names the path: %v", err)
	}
	if st := subStatusOf(t, "s1"); st.Error != subErrCache || st.Nodes != 1 {
		t.Errorf("status = %+v", st)
	}
	if _, ok := cur.Load().exits["B · s1"]; ok {
		t.Error("the refused body is running")
	}
	if _, ok := cur.Load().exits["A · s1"]; !ok {
		t.Error("the running node is gone")
	}
	if string(cacheOf(home, "s1")) != before {
		t.Error("the cache changed")
	}
	// The same body is tried again (its hash was not recorded) and now goes through.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, ok := cur.Load().exits["B · s1"]; !ok || !strings.Contains(string(cacheOf(home, "s1")), `"B"`) {
		t.Error("the retry did not publish the body and write the cache")
	}
}

// An empty or partial secretURLs map reaches the sources that exist: an id that is missing has no URL, the source stops
// requesting (with the credentials it had) and says no-url; nil keeps what the core has; a restored URL fetches again.
func TestApplyWithSecretsSyncsEveryExistingSource(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	one := newSubServer(t, clashBody(socksYAML("A", node)))
	two := newSubServer(t, clashBody(socksYAML("B", node)))
	prof := Profile{Subscriptions: []ProfileSubscription{{ID: "s1", Name: "One", Interval: 1}, {ID: "s2", Name: "Two", Interval: 1}}}
	pj := profileJSON(t, prof)
	startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: pj, SecretURLs: map[string]string{"s1": one.url(), "s2": two.url()}})
	waitUntil(t, 10*time.Second, "both first fetches", func() bool { return subStatusOf(t, "s1").Nodes == 1 && subStatusOf(t, "s2").Nodes == 1 })

	// Partial: s2 is omitted.
	if _, err := ApplyWithSecrets(currentLinks(), currentRules(), pj, map[string]string{"s1": one.url()}); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s2"); st.Error != subErrNoURL || st.Nodes != 1 {
		t.Fatalf("s2 = %+v", st)
	}
	hitsTwo, hitsOne := two.hits.Load(), one.hits.Load()
	time.Sleep(2500 * time.Millisecond)
	if two.hits.Load() != hitsTwo {
		t.Errorf("s2 kept requesting with its removed URL (%d requests)", two.hits.Load()-hitsTwo)
	}
	if one.hits.Load() == hitsOne {
		t.Error("s1 stopped requesting")
	}
	if err := RefreshSubscription("s2"); err == nil {
		t.Error("a refresh of a source without a URL worked")
	} else if two.hits.Load() != hitsTwo {
		t.Error("the refresh requested the removed URL")
	}

	// nil keeps what the core has (s2 stays without a URL); an empty map clears s1 as well.
	if _, err := Apply(currentLinks(), currentRules(), pj); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s2"); st.Error != subErrNoURL {
		t.Errorf("a nil map brought a URL back: %+v", st)
	}
	if _, err := ApplyWithSecrets(currentLinks(), currentRules(), pj, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s1"); st.Error != subErrNoURL {
		t.Fatalf("s1 = %+v", st)
	}
	hitsOne = one.hits.Load()
	time.Sleep(2200 * time.Millisecond)
	if one.hits.Load() != hitsOne {
		t.Error("s1 kept requesting after an empty map")
	}

	// A restored URL is fetched at once and clears the error.
	if _, err := ApplyWithSecrets(currentLinks(), currentRules(), pj, map[string]string{"s1": one.url(), "s2": two.url()}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "both sources fetching again", func() bool {
		return subStatusOf(t, "s1").Error == "" && subStatusOf(t, "s2").Error == "" && two.hits.Load() > hitsTwo
	})
}

// A refresh that was in flight when its source was removed, or removed and added again, writes nothing: no cache with
// credentials for a source that is gone, no overwrite of the new source's cache.
func TestRetiredSourceNeverWritesItsCache(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	old := newSubServer(t, clashBody(socksYAML("A", node)))
	fresh := newSubServer(t, clashBody(socksYAML("C", node)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(node, "Live"), Rules: "MATCH,DIRECT",
		Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": old.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	waitUntil(t, 5*time.Second, "the cache", func() bool { return cacheOf(home, "s1") != nil })

	old.set(clashBody(socksYAML("B", node)))
	old.hold()
	hits := old.hits.Load()
	done := make(chan error, 1)
	go func() { done <- RefreshSubscription("s1") }()
	waitUntil(t, 5*time.Second, "the refresh's download", func() bool { return old.hits.Load() > hits })

	// Removed while the download is in flight.
	if _, err := Apply(currentLinks(), currentRules(), profileJSON(t, Profile{})); err != nil {
		t.Fatal(err)
	}
	if cacheOf(home, "s1") != nil {
		t.Fatal("the cache of a removed subscription is still there")
	}
	old.release()
	if err := <-done; err == nil {
		t.Error("the refresh of a removed source succeeded")
	}
	if cacheOf(home, "s1") != nil {
		t.Fatal("a removed source wrote its cache")
	}
	if _, ok := cur.Load().exits["B · s1"]; ok {
		t.Error("a removed source published its nodes")
	}

	// Removed and added again (same id, other server) while a refresh of the old one is in flight.
	if _, err := ApplyWithSecrets(currentLinks(), currentRules(), profileJSON(t, oneSub("s1", 3600)), map[string]string{"s1": old.url()}); err != nil {
		t.Fatal(err)
	}
	old.hold()
	hits = old.hits.Load()
	go func() { done <- RefreshSubscription("s1") }()
	waitUntil(t, 5*time.Second, "the second refresh's download", func() bool { return old.hits.Load() > hits })
	if _, err := Apply(currentLinks(), currentRules(), profileJSON(t, Profile{})); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyWithSecrets(currentLinks(), currentRules(), profileJSON(t, oneSub("s1", 3600)), map[string]string{"s1": fresh.url()}); err != nil {
		t.Fatal(err)
	}
	if got := string(cacheOf(home, "s1")); !strings.Contains(got, `"C"`) {
		t.Fatalf("the new source's cache = %q", got)
	}
	old.set(clashBody(socksYAML("B", node)))
	old.release()
	if err := <-done; err == nil {
		t.Error("the old source's refresh succeeded against the new source")
	}
	if got := string(cacheOf(home, "s1")); !strings.Contains(got, `"C"`) || strings.Contains(got, `"B"`) {
		t.Errorf("the old source overwrote the new source's cache: %q", got)
	}
	if _, ok := cur.Load().exits["C · s1"]; !ok {
		t.Error("the new source's node is gone")
	}
}
