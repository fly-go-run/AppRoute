package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// NT1: testing a link that is not in any configuration.

// nodeTestProbe serves the URL test target. Loopback answers instantly and mihomo treats 0 ms as "failed", so it waits.
func nodeTestProbe(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	old := nodeTestURL
	nodeTestURL = srv.URL + "/204"
	t.Cleanup(func() { nodeTestURL = old; srv.Close() })
}

// socksAuthServer is a SOCKS5 server (CONNECT, domain or IPv4) that requires username/password.
func socksAuthServer(t *testing.T, user, pass string) (port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 600)
				if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 {
					return
				}
				if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 2}) // username / password
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				u := make([]byte, buf[1])
				if _, err := io.ReadFull(c, u); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf[:1]); err != nil {
					return
				}
				p := make([]byte, buf[0])
				if _, err := io.ReadFull(c, p); err != nil {
					return
				}
				if string(u) != user || string(p) != pass {
					_, _ = c.Write([]byte{1, 1})
					return
				}
				_, _ = c.Write([]byte{1, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 1 {
					return
				}
				var host string
				switch buf[3] {
				case 1:
					if _, err := io.ReadFull(c, buf[:4]); err != nil {
						return
					}
					host = net.IP(append([]byte(nil), buf[:4]...)).String()
				case 3:
					if _, err := io.ReadFull(c, buf[:1]); err != nil {
						return
					}
					n := int(buf[0])
					if _, err := io.ReadFull(c, buf[:n]); err != nil {
						return
					}
					host = string(buf[:n])
				default:
					return
				}
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				dst, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(int(buf[0])<<8|int(buf[1]))))
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
				_, _ = io.Copy(c, dst)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func nodeTestOne(t *testing.T, link string) NodeTestResult {
	t.Helper()
	results, err := RunNodeTests([]string{link})
	if err != nil || len(results) != 1 {
		t.Fatalf("RunNodeTests = %v, %v", results, err)
	}
	return results[0]
}

func TestNodeTestWorkingWrongPasswordClosedPort(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	nodeTestProbe(t)
	okPort := socksAuthServer(t, "user", "pw")
	closed := freePort(t)

	results, err := RunNodeTests([]string{
		fmt.Sprintf("socks5://user:pw@127.0.0.1:%d#good", okPort),
		fmt.Sprintf("socks5://user:wrong@127.0.0.1:%d#bad", okPort),
		fmt.Sprintf("socks5://127.0.0.1:%d#closed", closed),
		"this is not a link",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 4 {
		t.Fatalf("results = %v", results)
	}
	if r := results[0]; r.Index != 0 || r.Ms < 1 || r.Failure != "" {
		t.Errorf("working link = %+v, want a delay", r)
	}
	if r := results[1]; r.Index != 1 || r.Ms != 0 || r.Failure != NodeTestAuth {
		t.Errorf("wrong password = %+v, want auth", r)
	}
	if r := results[2]; r.Index != 2 || r.Failure != NodeTestRefused {
		t.Errorf("closed port = %+v, want refused", r)
	}
	if r := results[3]; r.Index != 3 || r.Failure != NodeTestInvalid {
		t.Errorf("not a link = %+v, want invalid", r)
	}
}

// A server that accepts and never answers is the 5 s timeout of the acceptance criteria (shortened here).
func TestNodeTestSilentServerTimesOut(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	nodeTestProbe(t)
	old := nodeTestTimeout
	nodeTestTimeout = 400 * time.Millisecond
	t.Cleanup(func() { nodeTestTimeout = old })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	start := time.Now()
	r := nodeTestOne(t, fmt.Sprintf("socks5://127.0.0.1:%d#mute", l.Addr().(*net.TCPAddr).Port))
	if r.Failure != NodeTestTimeout {
		t.Fatalf("silent server = %+v, want timeout", r)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}

// Testing leaves the running configuration alone: the table of proxies is the same objects, no connection is registered and no byte is counted.
func TestNodeTestLeavesConfigurationAndTrafficAlone(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	nodeTestProbe(t)
	port := socksAuthServer(t, "u", "p")
	before := cur.Load().exits
	_, tot0 := theConns.Connections()
	trackers := 0
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // a registered connection would show while the test runs
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if n := theConns.Count(); n > trackers {
				trackers = n
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	r := nodeTestOne(t, fmt.Sprintf("socks5://u:p@127.0.0.1:%d#probe-only", port))
	close(stop)
	<-done
	if r.Ms < 1 {
		t.Fatalf("result = %+v", r)
	}
	after := cur.Load().exits
	if len(before) != len(after) {
		t.Fatalf("proxy table changed: %d -> %d", len(before), len(after))
	}
	for name, p := range before {
		if after[name] != p {
			t.Errorf("proxy %q was replaced", name)
		}
	}
	if _, ok := after["probe-only"]; ok {
		t.Error("the tested node joined the proxy table")
	}
	if trackers != 0 {
		t.Errorf("%d connections registered during the test", trackers)
	}
	if _, tot := theConns.Connections(); tot != tot0 {
		t.Errorf("traffic counted: %+v -> %+v", tot0, tot)
	}
}

type countingProber struct {
	current, peak atomic.Int32
}

func (c *countingProber) Probe(ctx context.Context, link, url string) (time.Duration, string) {
	n := c.current.Add(1)
	for {
		p := c.peak.Load()
		if n <= p || c.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(60 * time.Millisecond)
	c.current.Add(-1)
	if strings.HasSuffix(link, "7") {
		return 0, NodeTestTimeout
	}
	return 42 * time.Millisecond, ""
}

func TestNodeTestsRunFourAtATime(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	prober := &countingProber{}
	old := activeProber
	activeProber = prober
	t.Cleanup(func() { activeProber = old })
	links := make([]string, 10)
	for i := range links {
		links[i] = fmt.Sprintf("x://%d", i)
	}
	results, err := RunNodeTests(links)
	if err != nil {
		t.Fatal(err)
	}
	if prober.peak.Load() > NodeTestParallel || prober.peak.Load() < 2 {
		t.Fatalf("peak concurrency = %d, want 2...%d", prober.peak.Load(), NodeTestParallel)
	}
	for i, r := range results {
		want := NodeTestResult{Index: i, Ms: 42}
		if i == 7 {
			want = NodeTestResult{Index: 7, Failure: NodeTestTimeout}
		}
		if !reflect.DeepEqual(r, want) {
			t.Errorf("result %d = %+v, want %+v", i, r, want)
		}
	}
}

func TestNodeTestsRefuseBadRequests(t *testing.T) {
	if _, err := RunNodeTests([]string{"socks5://127.0.0.1:1"}); err == nil {
		t.Error("a stopped core tested a link")
	}
	startCore(t, "MATCH,DIRECT")
	for name, links := range map[string][]string{
		"none":     nil,
		"too many": make([]string, NodeTestMaxLinks+1),
		"too long": {strings.Repeat("a", NodeTestMaxLinkBytes+1)},
	} {
		if _, err := RunNodeTests(links); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := RunNodeTestsJSON("{nope"); err == nil {
		t.Error("garbage accepted")
	}
	out, err := RunNodeTestsJSON(`{"links":["not a link"]}`)
	if err != nil || out != `{"results":[{"index":0,"failure":"invalid"}]}` {
		t.Errorf("json = %q, %v", out, err)
	}
}

// The credentials of a tested link never reach mihomo's log, whether the link works or not.
func TestNodeTestNeverLogsLinks(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	nodeTestProbe(t)
	closed := freePort(t)
	logged := captureLog(t, func() {
		_, _ = RunNodeTests([]string{
			fmt.Sprintf("socks5://leak-user:leak-pass@127.0.0.1:%d#leak-name", closed),
			"vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@leak-host:NoPort?security=none#leak-vmess",
			"vmess://leak-vmess",
		})
	})
	for _, marker := range []string{"leak-user", "leak-pass", "leak-name", "leak-host", "leak-vmess", "aaaaaaaa"} {
		if strings.Contains(logged, marker) {
			t.Errorf("log contains %q: %s", marker, logged)
		}
	}
}
