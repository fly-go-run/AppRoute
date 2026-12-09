package tailscale

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// The state directory is owner-only, whatever mode it had, and holds nothing the previous engine left that this one
// does not use.
func TestStateDirIsOwnerOnly(t *testing.T) {
	c := lab.StartControl(t, false, "")
	lab.StartPeer(t, c, "peer", "")
	dir := filepath.Join(t.TempDir(), "tailscale")
	if err := os.MkdirAll(filepath.Join(dir, "profile-data", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tailscaled.state", "tailscaled.log.conf", "tailscaled.log1.txt", "profile-data/x/file"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A link inside the directory is left alone, and never followed.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	n := newNodeIn(t, dir, c, "", &logSink{}, false)
	running(t, n)

	check := func() {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.Type()&fs.ModeSymlink != 0 {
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
	check()
	for _, gone := range []string{"tailscaled.log.conf", "tailscaled.log1.txt"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); err == nil {
			t.Errorf("%s was kept", gone)
		}
	}
	if st, _ := os.Stat(outside); st.Mode().Perm() != 0o644 {
		t.Errorf("a link was followed: %v", st.Mode())
	}
	// Files tsnet writes while it runs are owner-only too, after a restart that tightens anything it left looser.
	n.Close()
	if err := os.Chmod(filepath.Join(dir, "tailscaled.state"), 0o644); err != nil {
		t.Fatal(err)
	}
	n2 := newNodeIn(t, dir, c, "", &logSink{}, false)
	running(t, n2)
	check()
}

// fixtureNodeKey is the public key of the node identity in the fork-state fixture.
func fixtureNodeKey(t testing.TB) key.NodePublic {
	t.Helper()
	raw, err := os.ReadFile("testdata/forkstate/tailscaled.state")
	if err != nil {
		t.Fatal(err)
	}
	var kv map[string]string
	if err := json.Unmarshal(raw, &kv); err != nil {
		t.Fatal(err)
	}
	profile, err := base64.StdEncoding.DecodeString(kv["profile-d1da"])
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Config struct{ PrivateNodeKey key.NodePrivate }
	}
	if err := json.Unmarshal(profile, &p); err != nil {
		t.Fatal(err)
	}
	if p.Config.PrivateNodeKey.IsZero() {
		t.Fatal("no node key in the fixture")
	}
	return p.Config.PrivateNodeKey.Public()
}

// A state directory written by the engine this one replaces (mihomo's fork of tsnet) is picked up as it is: the same
// node key, no login, and a restart or a reset changes nothing.
func TestMigrationKeepsTheNodeIdentity(t *testing.T) {
	want := fixtureNodeKey(t)
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	dir := t.TempDir()
	copyTree(t, "testdata/forkstate", dir)

	sink := &logSink{}
	n := newNodeIn(t, dir, c, "", sink, false)
	running(t, n)
	if got := nodeKey(t, n); got != want {
		t.Fatalf("node key %v after the migration, want the fork's %v", got, want)
	}
	if raw := n.Snapshot(ctx30(t), false); raw.AuthURL != "" || raw.HostName != "approute" {
		t.Errorf("snapshot after the migration: %+v", raw)
	}
	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "migrated")
	cn.Close()
	if _, err := os.Stat(filepath.Join(dir, "tailscaled.log.conf")); err == nil {
		t.Error("the previous engine's log configuration was kept")
	}

	// Canary: a directory without the fork's state gets another identity, so the equality above means something.
	fresh := newNode(t, c, "", &logSink{})
	running(t, fresh)
	if nodeKey(t, fresh) == want {
		t.Fatal("a fresh node has the fixture's key")
	}

	// Restart: the same identity again, no login.
	n.Close()
	n2 := newNodeIn(t, dir, c, "", &logSink{}, false)
	running(t, n2)
	if got := nodeKey(t, n2); got != want {
		t.Fatalf("node key %v after a restart", got)
	}
}

// A restart on a directory this engine wrote keeps the identity and the address, and needs no login.
func TestRestartKeepsTheNodeIdentity(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	c.Srv.RequireAuth = true
	dir := t.TempDir()
	n := newNodeIn(t, dir, c, "", &logSink{}, false)
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	var url string
	waitFor(t, 20*time.Second, func() bool { url = n.Snapshot(ctx30(t), false).AuthURL; return url != "" })
	c.Srv.CompleteAuth(url)
	waitFor(t, 20*time.Second, func() bool { return n.Snapshot(ctx30(t), false).BackendState == "Running" })
	firstKey, firstIPs := nodeKey(t, n), n.Snapshot(ctx30(t), false).IPs
	n.Close()

	t0 := time.Now()
	n2 := newNodeIn(t, dir, c, "", &logSink{}, false)
	running(t, n2)
	t.Logf("restart from the saved identity to Running: %v", time.Since(t0).Round(time.Millisecond))
	raw := n2.Snapshot(ctx30(t), false)
	if got := nodeKey(t, n2); got != firstKey || raw.AuthURL != "" || len(raw.IPs) == 0 || raw.IPs[0] != firstIPs[0] {
		t.Fatalf("after the restart: key %v (was %v), %+v", got, firstKey, raw)
	}
	cn, err := n2.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "again")
	cn.Close()
}

// ResetSession (a network change) keeps the identity, the login and the streams inside the stack, and is safe at any time.
func TestResetSessionKeepsIdentityAndStreams(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	before := nodeKey(t, n)
	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	defer cn.Close()
	echo(t, cn, "before")
	pc, err := n.ListenUDP(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	roundTrip(t, pc, udpAddr(peer.IP, 7002), netip.AddrPortFrom(peer.IP, 7002), "before")

	for i := 0; i < 3; i++ {
		n.ResetSession()
	}
	echo(t, cn, "after") // the stream that was open before the reset
	roundTrip(t, pc, udpAddr(peer.IP, 7002), netip.AddrPortFrom(peer.IP, 7002), "after")
	if raw := n.Snapshot(ctx30(t), false); raw.BackendState != "Running" || raw.AuthURL != "" {
		t.Errorf("after the reset: %+v", raw)
	}
	if nodeKey(t, n) != before {
		t.Error("the node key changed")
	}
	cn2, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001) // and a new one
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn2, "new")
	cn2.Close()

	// Resets racing a close.
	go func() {
		for i := 0; i < 50; i++ {
			n.ResetSession()
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(10 * time.Millisecond)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	n.ResetSession()
}

// tsnet's own Close never returns when the user-space stack still holds some 500 closed streams (their aborts queue
// resets that nothing reads). A burst of streams opened and closed just before Close must not hang it.
func TestManyClosedStreamsDoNotBlockClose(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	for i := 0; i < 1500; i++ {
		cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
		if err != nil {
			t.Fatal(err)
		}
		cn.Write([]byte("y"))
		io.ReadFull(cn, make([]byte, 1))
		cn.Close()
	}
	t0 := time.Now()
	done := make(chan error, 1)
	go func() { done <- n.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
		t.Logf("Close after 1500 closed streams took %v", time.Since(t0).Round(time.Millisecond))
	case <-time.After(settleSpan + 20*time.Second):
		t.Fatal("Close hung")
	}
}

func TestOpenWindowSettle(t *testing.T) {
	var w openWindow
	if w.settleDelay() != 0 {
		t.Error("an unused window asks for a wait")
	}
	for i := 0; i < settleCount; i++ {
		w.add()
	}
	if w.settleDelay() != 0 {
		t.Error("a few streams ask for a wait")
	}
	w.add()
	if d := w.settleDelay(); d <= 0 || d > settleSpan {
		t.Errorf("a burst asks for %v", d)
	}
	w.last = time.Now().Add(-settleSpan - time.Second)
	if w.settleDelay() != 0 {
		t.Error("an old burst still asks for a wait")
	}
}
