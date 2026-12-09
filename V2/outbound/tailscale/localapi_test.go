//go:build darwin

package tailscale

import (
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/client/local"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// The node's local API is in memory. A request must never look for the macOS Tailscale app's credentials: on macOS
// that runs lsof (tailscale.com/safesocket) once per request, which the extension did every few seconds.
func TestLocalAPINeverRunsLsof(t *testing.T) {
	bin := t.TempDir()
	ran := filepath.Join(bin, "ran")
	if err := os.WriteFile(filepath.Join(bin, "lsof"), []byte("#!/bin/sh\ntouch '"+ran+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	c := lab.StartControl(t, false, authKey)
	n := newNode(t, c, authKey, &logSink{})
	running(t, n)

	// Canary: a client that sends credentials runs the fake lsof, so a clean run below proves something.
	lc := n.lc.Load()
	if _, err := (&local.Client{Dial: lc.Dial}).StatusWithoutPeers(ctx30(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ran); err != nil {
		t.Fatal("canary: a client with credentials did not run lsof, so the check below proves nothing")
	}
	_ = os.Remove(ran)

	for range 3 {
		if raw := n.Snapshot(ctx30(t), true); raw.BackendState != "Running" {
			t.Fatalf("snapshot %+v", raw)
		}
	}
	n.refreshPeers(true)
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("a local API request ran lsof")
	}
}
