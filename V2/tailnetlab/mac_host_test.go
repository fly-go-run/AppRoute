//go:build darwin && !ios

package tailnetlab

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/fakeip"
	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// TestMacHost runs the Rust extension test binary (rust-core/tests/macos.swift
// linked with rust-tailnet's lab build) against a local control server, DERP
// and reference peer.
func TestMacHost(t *testing.T) {
	binary := os.Getenv("APPROUTE_LAB_BINARY")
	if binary == "" {
		t.Skip("run scripts/test-rust-macos.sh")
	}
	t.Setenv("HOME", t.TempDir())
	key := "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	c := lab.StartControl(t, false, key)
	peer := lab.StartPeer(t, c, "peer", key)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var calls atomic.Int32
	var offlineCalls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "mihomo/1.19.32" {
			http.Error(w, "unsupported subscription format", http.StatusNotAcceptable)
			return
		}
		if r.URL.Path == "/offline" {
			switch offlineCalls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				io.WriteString(w, "<html>Login required</html>")
			default:
				io.WriteString(w, "socks5://127.0.0.1:1#recovered")
			}
			return
		}
		switch calls.Add(1) {
		case 1:
			io.WriteString(w, "socks5://127.0.0.1:1#first")
		case 2:
			io.WriteString(w, "socks5://127.0.0.1:1#updated\nnot-a-node://bad")
		default:
			io.WriteString(w, "invalid://body")
		}
	}))
	// Plain HTTP: the core accepts it for subscriptions (verified HTTPS needs a trusted certificate).
	server.Start()
	defer server.Close()
	// Upgrade from a real Go journal, then check that rollback can still read it.
	home := t.TempDir()
	o := fakeip.Options{Prefix: netip.MustParsePrefix("198.18.0.1/16"), Path: filepath.Join(home, "fakeip.v2")}
	old, err := fakeip.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	old.Lookup("a.test")
	old.Lookup("before.test")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = append(os.Environ(), "APPROUTE_LAB_STATE="+home, "APPROUTE_LAB_URL="+server.URL, "APPROUTE_LAB_KEY="+key, "APPROUTE_LAB_CONTROL="+c.URL, "APPROUTE_LAB_IP="+peer.IP.String(), "APPROUTE_LAB_HOME="+t.TempDir())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}

	restored, err := fakeip.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if info := restored.Info(); info.Reset != "" || info.Truncated || info.Loaded != 258 {
		t.Fatalf("bad journal after Rust restart: %+v", info)
	}
	for address, want := range map[string]string{"198.18.0.4": "a.test", "198.18.0.5": "before.test", "198.18.0.6": "d0.test"} {
		if host, ok := restored.Host(netip.MustParseAddr(address)); !ok || host != want {
			t.Fatalf("mapping %s changed", address)
		}
	}
	t.Log("Go → Rust → Go: 258 Fake-IP mappings restored")
}
