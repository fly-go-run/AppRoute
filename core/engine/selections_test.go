package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

func storedSelection(t *testing.T, group string) string {
	t.Helper()
	selectionTxn.Lock()
	defer selectionTxn.Unlock()
	b, err := os.ReadFile(selections.path)
	if err != nil {
		t.Fatal(err)
	}
	var doc selectionDocument
	if err = json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Selections[group]
}
func probeNativeMembers(ctx context.Context, members []V2X.Exit, url, expected string) (map[string]uint16, error) {
	out := map[string]uint16{}
	for _, m := range members {
		if checked, ok := m.(V2X.Checked); ok {
			if ms, err := checked.Probe(ctx, url, expected, currentCheckGeneration()); err == nil {
				out[m.Name()] = ms
			}
		}
	}
	if len(out) == 0 {
		return out, errors.New("all probes failed")
	}
	return out, nil
}

func TestNativeSelectionsStartOnDefaultsAndRestore(t *testing.T) {
	home := t.TempDir()
	store := loadSelections(home)
	if len(store.values) != 0 {
		t.Fatalf("a missing file gave %v", store.values)
	}
	if _, err := os.Stat(store.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("load wrote candidate state")
	}
	if err := store.save(map[string]string{"Pick": "B"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(store.path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("mode: %v %v", st, err)
	}
	restored := loadSelections(home)
	if restored.values["Pick"] != "B" {
		t.Fatalf("restore: %v", restored)
	}
	// A state that does not parse never stops the start: it moves to .bad (replacing an older one), the groups start on
	// their defaults.
	for name, content := range map[string]string{
		"junk":     "broken",
		"version":  `{"version":2,"selections":{"Pick":"X"}}`,
		"nullmap":  `{"version":1}`,
		"empty":    "",
		"truncate": `{"version":1,"selections":{"Pi`,
	} {
		if err = os.WriteFile(store.path+".bad", []byte("older"), 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(store.path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		got := loadSelections(home)
		if len(got.values) != 0 {
			t.Fatalf("%s: corrupt state gave %v", name, got.values)
		}
		if bad, _ := os.ReadFile(store.path + ".bad"); string(bad) != content {
			t.Fatalf("%s: not kept as .bad", name)
		}
		if _, err = os.Stat(store.path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: bad file still in place", name)
		}
		if err = got.save(map[string]string{"Pick": "C"}); err != nil {
			t.Fatal(err)
		}
		if again := loadSelections(home); again.values["Pick"] != "C" {
			t.Fatalf("%s: restart after repair: %v", name, again.values)
		}
		_ = os.Remove(store.path)
	}
}

func TestNativeSelectionCommitFailureDoesNotPublish(t *testing.T) {
	store := &selectionStore{path: filepath.Join(t.TempDir(), "missing", selectionFile), values: map[string]string{"Pick": "A"}}
	published := false
	if err := store.commit(map[string]string{"Pick": "B"}, func() { published = true }); err == nil {
		t.Fatal("expected write failure")
	}
	if published || !reflect.DeepEqual(store.values, map[string]string{"Pick": "A"}) {
		t.Fatal("failed commit changed active state")
	}
}

func seedSelections(t *testing.T, home string, values map[string]string) {
	t.Helper()
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	store := &selectionStore{path: filepath.Join(home, selectionFile), values: map[string]string{}}
	if err := store.save(values); err != nil {
		t.Fatal(err)
	}
}

func TestNativeGroupsRefusePASSWithoutChangingLiveConfiguration(t *testing.T) {
	links := socksLink(freePort(t), "A")
	startR1Core(t, links, "MATCH,DIRECT", Profile{})
	old := cur.Load()
	for _, kind := range []string{"select", "url-test", "fallback"} {
		prof := Profile{Groups: []ProfileGroup{{Name: "Pick", Type: kind, Members: []string{"PASS", "DIRECT"}}}}
		if _, err := Apply(links, "MATCH,DIRECT", profileJSON(t, prof)); err == nil {
			t.Fatal("PASS member accepted")
		}
		if cur.Load() != old {
			t.Fatal("failed apply changed snapshot")
		}
	}
}

func TestNativeFailedApplyLeavesSelectionAndFileUnchanged(t *testing.T) {
	links := socksLink(freePort(t), "A") + "\n" + socksLink(freePort(t), "B")
	prof := Profile{Groups: []ProfileGroup{{Name: "Pick", Type: "select", Members: []string{"A", "B"}, Initial: "A"}}}
	port, secret := startR1Core(t, links, "MATCH,Pick", prof)
	selectNode(t, port, secret, "Pick", "B")
	path := selections.path
	before, _ := os.ReadFile(path)
	old := cur.Load()
	// All preparation can succeed, but the final durable commit fails.
	selections.path = t.TempDir()
	_, err := Apply(links+"\n"+socksLink(freePort(t), "C"), "MATCH,Pick", profileJSON(t, prof))
	selections.path = path
	if err == nil {
		t.Fatal("expected selection commit error")
	}
	if cur.Load() != old || currentChoice(t, "Pick") != "B" {
		t.Fatal("failed apply changed the live choice")
	}
	after, _ := os.ReadFile(path)
	if sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("failed apply changed the selection file")
	}
}

func TestNativeRESTSelectionSerializesWithApply(t *testing.T) {
	links := socksLink(freePort(t), "A") + "\n" + socksLink(freePort(t), "B")
	prof := Profile{Groups: []ProfileGroup{{Name: "Pick", Type: "select", Members: []string{"A", "B"}}}}
	port, secret := startR1Core(t, links, "MATCH,Pick", prof)
	entered, release := make(chan struct{}), make(chan struct{})
	applyBeforeSwap = func() { close(entered); <-release }
	defer func() { applyBeforeSwap = nil }()
	applied := make(chan error, 1)
	body := profileJSON(t, prof)
	more := links + "\n" + socksLink(freePort(t), "C")
	go func() { _, err := Apply(more, "MATCH,Pick", body); applied <- err }()
	<-entered
	selected := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, "http://127.0.0.1:"+strconv.Itoa(port)+"/proxies/Pick", strings.NewReader(`{"name":"B"}`))
		req.Header.Set("Authorization", "Bearer "+secret)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			selected <- 0
			return
		}
		res.Body.Close()
		selected <- res.StatusCode
	}()
	select {
	case code := <-selected:
		close(release)
		t.Fatalf("selection crossed uncommitted apply: %d", code)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if code := <-selected; code != http.StatusNoContent {
		t.Fatalf("select: %d", code)
	}
	if currentChoice(t, "Pick") != "B" || storedSelection(t, "Pick") != "B" {
		t.Fatal("concurrent selection was lost")
	}
}

// A selection file that exists but cannot be read right now (an I/O error, here no read permission) is not a bad file:
// the core starts on the defaults, and neither Start, Apply nor a switch writes over it. The next start that can read it
// has every saved choice back.
func TestUnreadableSelectionFileIsNeverOverwritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	n1, _ := socksServer(t, 0)
	n2, _ := socksServer(t, 0)
	links := socksLink(n1, "N1") + "\n" + socksLink(n2, "N2")
	opts := pendingStart(t, links, Profile{})
	opts.Rules = "MATCH,DIRECT"
	seedSelections(t, opts.HomeDir, map[string]string{SelectGroup: "N2"})
	path := filepath.Join(opts.HomeDir, selectionFile)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	if _, err = Start(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if _, err = Apply(links, "MATCH,REJECT", opts.Profile); err != nil {
		t.Fatal(err)
	}
	selectNode(t, opts.ControllerPort, opts.ControllerSecret, SelectGroup, "N1")
	if nowOfGroup(SelectGroup) != "N1" {
		t.Fatalf("the switch did not take effect in memory: %q", nowOfGroup(SelectGroup))
	}
	if err = os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(original) {
		t.Fatalf("the unreadable file was replaced: %s", got)
	}
	Stop()
	if _, err = Start(opts); err != nil {
		t.Fatal(err)
	}
	if nowOfGroup(SelectGroup) != "N2" {
		t.Fatalf("after the file is readable again the group uses %q, want the saved N2", nowOfGroup(SelectGroup))
	}
}
