//go:build !approute_no_tailscale

package engine

import (
	"fmt"
	"io/fs"
	stdlog "log"
	"os"
	"path/filepath"
	"strings"

	"testing"
	"time"

	log "github.com/fly-go-run/AppRoute/core/internal/corelog"

	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

// The real tsnet node, offline: the control server is a closed local port, so the node never joins a tailnet.

// tsOffline points the real outbound at a control server that is not there. withKey also gives it a fake auth key, to
// check that a key never reaches a log.
func tsOffline(t *testing.T, withKey bool) {
	t.Helper()
	control := freePort(t) // closed
	old := tailscaleOpen
	tailscaleOpen = func(c V2T.Config) (V2O.Outbound, error) {
		c.ControlURL = fmt.Sprintf("http://127.0.0.1:%d", control)
		if withKey {
			c.AuthKey = tsFakeKey
		}
		return old(c)
	}
	t.Cleanup(func() { tailscaleOpen = old })
}

func realNode(t *testing.T) tailscaleNode {
	t.Helper()
	node := tailscaleNodeLookup()
	if node == nil {
		t.Fatal("the core has no Tailscale node")
	}
	return node
}

// captureDebugLog collects mihomo's log at debug level (the most it can ever show) while fn runs: through logrus's output
// and the subscription the controller's /logs stream reads.
func captureDebugLog(fn func()) string {
	var out fixtureLog
	old := stdlog.Writer()
	stdlog.SetOutput(&out)
	defer stdlog.SetOutput(old)
	prev := log.Level()
	log.SetLevel(log.DEBUG)
	defer log.SetLevel(prev)
	fn()
	return out.String()
}

func TestTailscaleRealOutboundOffline(t *testing.T) {
	tsOffline(t, true)
	home := t.TempDir()
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup) + "MATCH,DIRECT"
	var node tailscaleNode
	logged := captureDebugLog(func() {
		cport := freePort(t)
		if _, err := Start(Options{HomeDir: home, ShareLinks: testLinks, Rules: rules, Profile: tsProfile(t, "approute-test"), ControllerPort: cport, ControllerSecret: "s"}); err != nil {
			t.Fatal(err)
		}
		node = realNode(t)
		events := collectEvents(t)

		// The node starts on its own, before any flow.
		waitFor(t, func() bool { return node.Snapshot(t.Context(), false).Started })

		// A strict flow to the tailnet cannot connect and never leaves directly: the chain ends at Tailscale.
		strict := Identity{Process: "p", User: "com.example.strict"}
		conn := dialFlags(t, "100.64.0.5", 80, strict, 47400, FlagStrict)
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
		_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		if n, err := conn.Read(make([]byte, 16)); n != 0 || err == nil {
			t.Errorf("a flow to 100.64.0.5 delivered %d bytes with no tailnet", n)
		}
		conn.Close()
		ev := events.endWithin(t, 47400, 60*time.Second)
		if ev.Failure == "" || ev.Failure == "strict-direct" || chainLast(ev) != TailscaleName {
			t.Errorf("failure %q chain %v: want a dial failure ending at Tailscale", ev.Failure, ev.Chain)
		}
		for _, hop := range ev.Chain {
			if hop == "DIRECT" || hop == "COMPATIBLE" {
				t.Errorf("chain %v went through DIRECT", ev.Chain)
			}
		}

		// The status: the node is up but not on a tailnet, and no login URL exists (the control server is unreachable).
		info := mapTailscale(node.Snapshot(t.Context(), true), true)
		t.Logf("offline status: state %s, authURL set: %v, elapsed of the failed dial %d ms", info.State, info.AuthURL != "", ev.ElapsedMs)
		if info.State == TailscaleRunning || info.AuthURL != "" {
			t.Errorf("status %+v", info)
		}
		// The actions answer without an error text that holds a secret.
		for name, err := range map[string]error{"login": TailscaleLogin(), "reconnect": TailscaleReconnect()} {
			if err != nil && (strings.Contains(err.Error(), "tskey-") || strings.Contains(err.Error(), "/a/")) {
				t.Errorf("%s error holds a secret: %v", name, err)
			}
		}
		Stop()
	})
	if !strings.Contains(logged, "[Tailscale]") {
		t.Fatal("canary: the Tailscale outbound logged nothing at debug level, so the check below proves nothing")
	}
	if strings.Contains(logged, tsFakeKey) || strings.Contains(logged, "tskey-") || strings.Contains(logged, "/a/") {
		t.Errorf("the log holds a key or a login URL")
	}
	// Stop closes the node: the next start must not find a second one on the same directory.
	if node.Snapshot(t.Context(), false).Started {
		t.Error("the node still runs after Stop")
	}
}

// The state directory holds only owner-readable files.
func TestTailscaleRealStateDirModes(t *testing.T) {
	tsOffline(t, false)
	home := t.TempDir()
	cport := freePort(t)
	if _, err := Start(Options{HomeDir: home, ShareLinks: testLinks, Rules: "MATCH,DIRECT", Profile: tsProfile(t, "approute-test"), ControllerPort: cport, ControllerSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	node := realNode(t)
	waitFor(t, func() bool { return node.Snapshot(t.Context(), false).Started })
	dir := filepath.Join(home, "tailscale")
	waitFor(t, func() bool { entries, _ := os.ReadDir(dir); return len(entries) > 0 })
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("state dir %v %v", st, err)
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return nil
		}
		info, _ := d.Info()
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", path, info.Mode().Perm(), want)
		}
		return nil
	})
}

// A rules or node Apply keeps the running node (no relogin); a restart (Stop, Start) runs a fresh one on the same directory.
func TestTailscaleRealNodeSurvivesApply(t *testing.T) {
	tsOffline(t, false)
	home := t.TempDir()
	cport := freePort(t)
	if _, err := Start(Options{HomeDir: home, ShareLinks: testLinks, Rules: "MATCH,DIRECT", Profile: tsProfile(t, "approute-test"), ControllerPort: cport, ControllerSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	first := realNode(t)
	waitFor(t, func() bool { return first.Snapshot(t.Context(), false).Started })
	if _, err := Apply(testLinks, "DOMAIN-SUFFIX,example.com,REJECT\nMATCH,DIRECT", tsProfile(t, "approute-test")); err != nil {
		t.Fatal(err)
	}
	if realNode(t) != first || !first.Snapshot(t.Context(), false).Started {
		t.Error("an Apply replaced or stopped the running node")
	}
	Stop()
	if first.Snapshot(t.Context(), false).Started {
		t.Error("Stop left the node running")
	}
	if _, err := Start(Options{HomeDir: home, ShareLinks: testLinks, Rules: "MATCH,DIRECT", Profile: tsProfile(t, "approute-test"), ControllerPort: freePort(t), ControllerSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	second := realNode(t)
	if second == first {
		t.Error("a restart reused the closed node")
	}
	waitFor(t, func() bool { return second.Snapshot(t.Context(), false).Started })
}
