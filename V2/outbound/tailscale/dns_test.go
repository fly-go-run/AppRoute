package tailscale

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/net/dnscache"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// The control client's name lookups go through the resolver the engine gives (the core's, which never answers with a
// fake IP), not the system resolver. The made-up control name resolves only through it.
func TestControlNameThroughTheEnginesResolver(t *testing.T) {
	t.Cleanup(func() { resolveHook.Store(nil) })
	c := lab.StartControl(t, false, "")
	u, _ := url.Parse(c.URL)
	ctrl := "http://control.lab.test:" + u.Port()

	// A resolver that refuses the name: the node cannot reach the control server. (Not "no resolver at all": that falls back
	// to the system's, and a network whose DNS answers every name, as a fake-IP or captive resolver does, would resolve it.)
	refuse := func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("refused by the test") }
	n0, _ := New(Config{Dir: t.TempDir(), Hostname: "x", ControlURL: ctrl, Ephemeral: true, Resolve: refuse})
	if err := n0.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if raw := n0.Snapshot(ctx30(t), false); raw.BackendState == "Running" {
		t.Fatal("the control name resolved although the engine's resolver refused it")
	}
	n0.Close()

	var asked atomic.Int32
	resolve := func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked.Add(1)
		if host == "control.lab.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("unknown")
	}
	n, _ := New(Config{Dir: t.TempDir(), Hostname: "y", ControlURL: ctrl, Ephemeral: true, Resolve: resolve})
	t.Cleanup(func() { n.Close() })
	running(t, n)
	if asked.Load() == 0 {
		t.Fatal("the engine's resolver was not asked")
	}
	t.Logf("control name resolved through the engine's resolver: %d lookups", asked.Load())
}

// The process-wide settings are installed once; a later node does not rewrite them (a running node reads them).
func TestProcessSettingsAreInstalledOnce(t *testing.T) {
	t.Cleanup(func() { resolveHook.Store(nil) })
	c := lab.StartControl(t, false, "")
	lab.StartPeer(t, c, "peer", "")
	f := func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("x") }
	n1, _ := New(Config{Dir: t.TempDir(), Hostname: "a", ControlURL: c.URL, Ephemeral: true, Resolve: f})
	t.Cleanup(func() { n1.Close() })
	running(t, n1)
	installed := dnscache.Get().Forward
	if installed == nil {
		t.Fatal("no forwarding resolver installed")
	}
	n2, _ := New(Config{Dir: t.TempDir(), Hostname: "b", ControlURL: c.URL, Ephemeral: true, Resolve: f})
	t.Cleanup(func() { n2.Close() })
	running(t, n2)
	if dnscache.Get().Forward != installed {
		t.Error("a second node replaced the process-wide resolver")
	}
	// New by itself touches nothing.
	before := dnscache.Get().Forward
	for i := 0; i < 3; i++ {
		n, _ := New(Config{Dir: t.TempDir(), Hostname: "c", Resolve: f})
		n.Close()
	}
	if dnscache.Get().Forward != before {
		t.Error("New changed a process-wide setting")
	}
}

// The proxy environment variables are removed before the first node starts: the control client's transport reads them
// with net/http's own function, tag or no tag (measured with cmd/measure against a counting proxy), and an extension has
// none of them unless something put them there.
func TestProxyEnvironmentIsRemoved(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "http_proxy", "ALL_PROXY"} {
		t.Setenv(k, "http://127.0.0.1:9")
	}
	old := os.Getenv("TS_LOGS_DIR")
	processSetup = sync.Once{} // as if no node had started yet in this process
	t.Cleanup(func() { processSetup = sync.Once{}; os.Setenv("TS_LOGS_DIR", old) })
	dir := t.TempDir()
	installProcessSettings(dir, nil)
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := os.Getenv(k); v != "" {
			t.Errorf("%s is still set", k)
		}
	}
	if os.Getenv("TS_LOGS_DIR") != dir {
		t.Errorf("TS_LOGS_DIR = %q, want the state directory", os.Getenv("TS_LOGS_DIR"))
	}
	if !envknob.NoLogsNoSupport() {
		t.Error("log upload is not switched off")
	}
}
