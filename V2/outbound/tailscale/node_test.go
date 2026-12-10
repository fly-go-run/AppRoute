package tailscale

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// Auth-key login, status, TCP and UDP to a peer by address and by MagicDNS name, and no key in either log or on disk.
func TestAuthKeyNode(t *testing.T) {
	c := lab.StartControl(t, false, authKey)
	peer := lab.StartPeer(t, c, "peer", authKey)
	sink := &logSink{}
	n := newNode(t, c, authKey, sink)

	t0 := time.Now()
	running(t, n)
	t.Logf("auth-key login to Running: %v", time.Since(t0).Round(time.Millisecond))
	raw := n.Snapshot(ctx30(t), true)
	if !raw.Started || raw.BackendState != "Running" || len(raw.IPs) == 0 || raw.MagicDNSSuffix != c.Domain {
		t.Fatalf("snapshot %+v", raw)
	}
	found := false
	for _, p := range raw.Peers {
		found = found || strings.HasPrefix(p.DNSName, "peer.")
	}
	if !found {
		t.Fatalf("peer missing from %+v", raw.Peers)
	}

	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "hello")
	cn.Close()

	cn, err = n.DialTCP(ctx30(t), "peer."+c.Domain, 80)
	if err != nil {
		t.Fatalf("magicdns dial: %v", err)
	}
	cn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	body, _ := io.ReadAll(cn)
	cn.Close()
	if !strings.Contains(string(body), "peer-ok") {
		t.Fatalf("http body %q", body)
	}

	if s := sink.String(); strings.Contains(s, authKey) || strings.Contains(s, "tskey-") {
		t.Fatal("the auth key is in the log")
	}
	if s := sink.String(); strings.Count(s, "\n") == 0 {
		t.Fatal("canary: the debug log is empty, so the check above proves nothing")
	}
	// Nor does the key stay on disk: the state directory holds the node identity only.
	_ = filepath.WalkDir(n.cfg.Dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(authKey)) {
				t.Errorf("auth key found in %s", p)
			}
		}
		return nil
	})
}

// Browser login: the link only in Snapshot, a dial before it fails at once, the log never holds the link or its path.
func TestBrowserLogin(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	c.Srv.RequireAuth = true
	sink := &logSink{}
	n := newNode(t, c, "", sink)

	// Before Start: nothing is connected, and nothing waits.
	if _, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("dial before start: %v", err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	var url string
	waitFor(t, 20*time.Second, func() bool { url = n.Snapshot(ctx30(t), false).AuthURL; return url != "" })
	if raw := n.Snapshot(ctx30(t), false); raw.BackendState != "NeedsLogin" {
		t.Fatalf("state %q, want NeedsLogin", raw.BackendState)
	}

	// Not logged in: every request fails at once with the state in the error, never after a timeout.
	for name, call := range map[string]func() error{
		"tcp":     func() error { _, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001); return err },
		"udp":     func() error { _, err := n.ListenUDP(ctx30(t)); return err },
		"name":    func() error { _, err := n.ResolveName(ctx30(t), "peer."+c.Domain); return err },
		"tcpname": func() error { _, err := n.DialTCP(ctx30(t), "peer."+c.Domain, 80); return err },
	} {
		t0 := time.Now()
		err := call()
		if !errors.Is(err, ErrNotRunning) || !strings.Contains(err.Error(), "NeedsLogin") {
			t.Errorf("%s before login: %v", name, err)
		}
		if d := time.Since(t0); d > 500*time.Millisecond {
			t.Errorf("%s before login took %v", name, d)
		}
	}

	if !c.Srv.CompleteAuth(url) {
		t.Fatal("control did not know the link")
	}
	waitFor(t, 20*time.Second, func() bool { return n.Snapshot(ctx30(t), false).BackendState == "Running" })
	if raw := n.Snapshot(ctx30(t), false); raw.AuthURL != "" {
		t.Errorf("a login link is still reported after the login")
	}
	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "after login")
	cn.Close()

	s := sink.String()
	path := url[strings.Index(url, "://")+3:]
	path = path[strings.Index(path, "/"):]
	if strings.Contains(s, url) || strings.Contains(s, path) {
		t.Fatalf("the login link or its path is in the log")
	}
	if !strings.Contains(s, "redacted-url") {
		t.Fatal("canary: tsnet printed no login line, so the check above proves nothing")
	}
}

// Clicking 登录 while the node is already in NeedsLogin (as right after Start, or after closing the browser tab and
// clicking 登录 again) must return a link that belongs to the live control client, never a stale link from a client
// torn down by Login.
func TestLoginWhileAlreadyNeedsLogin(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	c.Srv.RequireAuth = true
	n := newNode(t, c, "", &logSink{})
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	// Start() already runs StartLoginInteractive, so an initial AuthURL is already cached in liveState.
	var initialURL string
	waitFor(t, 20*time.Second, func() bool {
		initialURL = n.Snapshot(ctx30(t), true).AuthURL
		return initialURL != ""
	})

	// Simulate clicking 登录 repeatedly (as TailscaleLoginFlow does: Login() followed immediately by Snapshot()).
	var url string
	for range 3 {
		if err := n.Login(ctx30(t)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 20*time.Second, func() bool {
			url = n.Snapshot(ctx30(t), true).AuthURL
			return url != ""
		})
	}
	if !c.Srv.CompleteAuth(url) {
		t.Fatalf("control did not know the link %q", url)
	}
	waitFor(t, 20*time.Second, func() bool { return n.Snapshot(ctx30(t), false).BackendState == "Running" })
	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "after repeated login")
	cn.Close()
}

// Logging out and in again, a key that expires and a device that waits for approval: each state shows, a dial fails at
// once in each, and the login works again.
func TestLoginLifecycle(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	c.Srv.RequireAuth = true
	c.Srv.RequireMachineAuth = true
	sink := &logSink{}
	n := newNode(t, c, "", sink)
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	state := func() string { return n.Snapshot(ctx30(t), false).BackendState }
	var url string
	waitFor(t, 20*time.Second, func() bool { url = n.Snapshot(ctx30(t), false).AuthURL; return url != "" })
	c.Srv.CompleteAuth(url)

	// Approval: logged in, but the device is not authorised yet.
	waitFor(t, 20*time.Second, func() bool { return state() == "NeedsMachineAuth" })
	t0 := time.Now()
	if _, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001); !errors.Is(err, ErrNotRunning) || time.Since(t0) > 500*time.Millisecond {
		t.Fatalf("dial while waiting for approval: %v after %v", err, time.Since(t0))
	}
	nk := nodeKey(t, n)
	if !c.Srv.CompleteDeviceApproval(c.URL, c.URL+"/admin", &nk) {
		t.Fatal("approval not accepted")
	}
	waitFor(t, 20*time.Second, func() bool { return state() == "Running" })

	// Expiry: the backend asks for a login again; the snapshot says the key expired.
	c.Srv.SetExpireAllNodes(true)
	waitFor(t, 20*time.Second, func() bool { return state() == "NeedsLogin" })
	if raw := n.Snapshot(ctx30(t), false); !raw.SelfExpired {
		t.Errorf("expired key not reported: %+v", raw)
	}
	t0 = time.Now()
	if _, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001); !errors.Is(err, ErrNotRunning) || time.Since(t0) > 500*time.Millisecond {
		t.Fatalf("dial with an expired key: %v after %v", err, time.Since(t0))
	}
	c.Srv.SetExpireAllNodes(false)
	c.Srv.RequireMachineAuth = false

	// Logout and a new login: a new link, then Running again.
	if err := n.Logout(ctx30(t)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, func() bool { return state() == "NeedsLogin" })
	if err := n.Login(ctx30(t)); err != nil {
		t.Fatal(err)
	}
	var url2 string
	waitFor(t, 20*time.Second, func() bool {
		url2 = n.Snapshot(ctx30(t), false).AuthURL
		return strings.HasPrefix(url2, c.URL) && url2 != url
	})
	if !c.Srv.CompleteAuth(url2) {
		t.Fatalf("control did not know the second link %q (first %q)", url2, url)
	}
	waitFor(t, 20*time.Second, func() bool { return state() == "Running" })
	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "again")
	cn.Close()

	s := sink.String()
	for _, u := range []string{url, url2} {
		if strings.Contains(s, u) || strings.Contains(s, u[strings.LastIndex(u, "/"):]) {
			t.Errorf("a login link is in the log")
		}
	}
}

// Start, Close and the calls around them are safe in every order; a failed start can be tried again.
func TestLifecycle(t *testing.T) {
	c := lab.StartControl(t, false, "")
	lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})

	// Before Start.
	n.ResetSession()
	if raw := n.Snapshot(ctx30(t), true); raw.Started || raw.Failed {
		t.Errorf("snapshot of a node never started: %+v", raw)
	}
	for name, err := range map[string]error{"login": n.Login(ctx30(t)), "logout": n.Logout(ctx30(t)), "reconnect": n.Reconnect(ctx30(t))} {
		if !errors.Is(err, ErrNotRunning) {
			t.Errorf("%s before start: %v", name, err)
		}
	}
	running(t, n)
	if err := n.Start(); err != nil {
		t.Errorf("second Start: %v", err)
	}
	n.ResetSession()

	// After Close.
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	n.ResetSession()
	if err := n.Start(); !errors.Is(err, outbound.ErrClosed) {
		t.Errorf("Start after Close: %v", err)
	}
	if raw := n.Snapshot(ctx30(t), true); raw.Started {
		t.Errorf("snapshot after Close: %+v", raw)
	}
	t0 := time.Now()
	if _, err := n.DialTCP(ctx30(t), "100.64.0.1", 7001); !errors.Is(err, outbound.ErrClosed) || time.Since(t0) > 200*time.Millisecond {
		t.Errorf("dial after Close: %v after %v", err, time.Since(t0))
	}
	if _, err := n.ListenUDP(ctx30(t)); !errors.Is(err, outbound.ErrClosed) {
		t.Errorf("ListenUDP after Close: %v", err)
	}
	if err := n.Login(ctx30(t)); !errors.Is(err, outbound.ErrClosed) {
		t.Errorf("Login after Close: %v", err)
	}
}

func TestFailedStartCanBeRetried(t *testing.T) {
	c := lab.StartControl(t, false, "")
	lab.StartPeer(t, c, "peer", "")
	dir := filepath.Join(t.TempDir(), "tailscale")
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := newNodeIn(t, dir, c, "", &logSink{}, true)
	if err := n.Start(); err == nil {
		t.Fatal("Start succeeded with a file in place of the state directory")
	}
	if raw := n.Snapshot(ctx30(t), false); raw.Started || !raw.Failed {
		t.Errorf("snapshot after a failed start: %+v", raw)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	running(t, n)
	if raw := n.Snapshot(ctx30(t), false); !raw.Started || raw.Failed {
		t.Errorf("snapshot after the retry: %+v", raw)
	}
}

// Close races with Start and with dials in flight: no deadlock, no panic (run with -race).
func TestCloseRacesStartAndDials(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	for i := 0; i < 6; i++ {
		n, err := New(Config{Dir: t.TempDir(), Hostname: "approute", ControlURL: c.URL, Ephemeral: true})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = n.Start()
		}()
		go func() {
			for j := 0; j < 5; j++ {
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				if cn, err := n.DialTCP(ctx, peer.IP.String(), 7001); err == nil {
					cn.Close()
				}
				cancel()
			}
		}()
		time.Sleep(time.Duration(i) * 40 * time.Millisecond)
		closed := make(chan error, 1)
		go func() { closed <- n.Close() }()
		select {
		case <-closed:
		case <-time.After(20 * time.Second):
			t.Fatal("Close did not return")
		}
		<-done
	}
}

// Many streams at once through one node.
func TestConcurrentStreams(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)

	// Warm up one stream first so WireGuard key exchange and peer path settle before the 40-stream burst.
	if warm, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001); err != nil {
		t.Fatalf("warmup dial: %v", err)
	} else {
		if _, err := warm.Write([]byte("ok")); err != nil {
			warm.Close()
			t.Fatalf("warmup write: %v", err)
		}
		var reply [2]byte
		if _, err := io.ReadFull(warm, reply[:]); err != nil {
			warm.Close()
			t.Fatalf("warmup read: %v", err)
		}
		warm.Close()
	}

	errs := make(chan error, 40)
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
			if err != nil {
				errs <- err
				return
			}
			defer cn.Close()
			payload := bytes.Repeat([]byte("x"), 100_000)
			writeErr := make(chan error, 1)
			go func() {
				_, err := cn.Write(payload)
				writeErr <- err
			}()
			buf := make([]byte, len(payload))
			_, rerr := io.ReadFull(cn, buf)
			werr := <-writeErr
			if rerr != nil {
				errs <- rerr
			} else {
				errs <- werr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}
