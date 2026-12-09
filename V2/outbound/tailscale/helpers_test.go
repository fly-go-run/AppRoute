package tailscale

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// A shaped-like-real auth key: the log checks look for it by value.
const authKey = "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"

type logSink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logSink) Line(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.WriteString(line + "\n")
}
func (l *logSink) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newNodeIn(t *testing.T, dir string, c *lab.Control, key string, sink *logSink, ephemeral bool) *Node {
	t.Helper()
	n, err := New(Config{Dir: dir, Hostname: "approute", ControlURL: c.URL, AuthKey: key, Ephemeral: ephemeral,
		UserLog: sink.Line, DebugLog: sink.Line})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func newNode(t *testing.T, c *lab.Control, key string, sink *logSink) *Node {
	return newNodeIn(t, t.TempDir(), c, key, sink, true)
}

func ctx30(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// running starts the node and waits until it is connected.
func running(t *testing.T, n *Node) {
	t.Helper()
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 30*time.Second, func() bool {
		s, has, _ := n.live.get()
		return has && s.String() == "Running"
	})
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("condition not met within %v", d)
}

// echo sends one line through c and expects it back.
func echo(t testing.TB, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q: %v", buf, err)
	}
}

// nodeKey is the node's public key, from the local API: the identity a restart, a migration or a reset must keep.
func nodeKey(t testing.TB, n *Node) key.NodePublic {
	t.Helper()
	lc := n.lc.Load()
	if lc == nil {
		t.Fatal("node not started")
	}
	st, err := lc.StatusWithoutPeers(context.Background())
	if err != nil || st.Self == nil {
		t.Fatalf("status: %v", err)
	}
	return st.Self.PublicKey
}

func udpAddr(ip netip.Addr, port uint16) net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))
}

// copyTree copies the files of src into dir (mode 0644, as a checkout leaves them).
func copyTree(t testing.TB, src, dir string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "README" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func ctx30Bench() context.Context {
	return context.Background()
}
