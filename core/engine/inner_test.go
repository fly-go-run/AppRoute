package engine

import (
	"context"
	"errors"
	"fmt"

	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// V2-R9 S1: the downloads of rule sets and subscriptions are dialled by V2's dispatcher through the exit they name, not by
// mihomo's tunnel. These tests make the request the way those downloads do (mihomo's HTTP helper with a special proxy) and
// watch where it went.

// startUpdateCore starts a core whose profile has one rule set, which is what makes the hidden update group exist. The set
// has local data (a start never waits for the network) and a URL that never answers; its updates are a background failure
// the tests do not look at.
func startUpdateCore(t *testing.T, links string) (port int, secret string) {
	t.Helper()
	prof := Profile{Version: 1, RuleSets: []ProfileRuleSet{
		{Name: "never", URL: "http://127.0.0.1:1/never.txt", Behavior: "classical", Format: "text", Interval: 86400},
	}}
	home := testHome(t)
	for _, d := range ruleSetDefs(&prof, home, nil) {
		if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.path, []byte("DOMAIN,never.example\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The update group falls back by its health check; DIRECT must pass it without the internet (it used to pass only where
	// www.apple.com was reachable).
	localProbes(t)
	port, secret = freePort(t), "test-secret"
	if _, err := Start(Options{HomeDir: home, ShareLinks: links, Rules: "MATCH,DIRECT", Profile: profileJSON(t, prof), ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	return port, secret
}

// download does what a rule-set update does: a GET through the named proxy.
func download(port int, proxy string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	b, err := downloadBytes(ctx, fmt.Sprintf("http://127.0.0.1:%d/list.txt", port), proxy, 1<<20, nil)
	return string(b), err
}

func listServer(t *testing.T) (port int, accepted func() int) {
	t.Helper()
	port, n, _ := headServer(t, http.StatusOK, false)
	return port, func() int { return int(n.Load()) }
}

func TestInnerDownloadGoesThroughTheNodeTheGroupSelects(t *testing.T) {
	port, accepted := listServer(t)
	live, relayed := socksServer(t, port)
	cport, secret := startUpdateCore(t, socksLink(live, "Live"))
	selectNode(t, cport, secret, SelectGroup, "Live")
	before := trafficTodayStatus()

	if _, err := download(port, ruleUpdateGroup); err != nil {
		t.Fatal(err)
	}
	if accepted() != 1 || relayed.Load() != 1 {
		t.Errorf("the server took %d connections, the node relayed %d, want 1 and 1", accepted(), relayed.Load())
	}
	// Maintenance traffic is nobody's: not a connection of the list, not a byte of today's traffic.
	if theConns.Count() != 0 {
		t.Errorf("%d connections registered for a download", theConns.Count())
	}
	if after := trafficTodayStatus(); after.Proxy != before.Proxy || after.Direct != before.Direct {
		t.Errorf("today's traffic moved: %+v -> %+v", before, after)
	}
}

func TestInnerDownloadGoesDirectWhenTheGroupSelectsDirect(t *testing.T) {
	port, accepted := listServer(t)
	live, relayed := socksServer(t, port)
	cport, secret := startUpdateCore(t, socksLink(live, "Live"))
	selectNode(t, cport, secret, SelectGroup, "DIRECT")

	if _, err := download(port, ruleUpdateGroup); err != nil {
		t.Fatal(err)
	}
	if accepted() != 1 || relayed.Load() != 0 {
		t.Errorf("the server took %d connections, the node relayed %d, want 1 and 0", accepted(), relayed.Load())
	}
	if _, err := download(port, "DIRECT"); err != nil || accepted() != 2 {
		t.Errorf("a download named DIRECT: %v, server connections %d", err, accepted())
	}
}

// Every node dead: the update group falls back to DIRECT by design (the download is not an app's flow), and the answer
// comes through.
func TestInnerDownloadFallsBackToDirectWhenEveryNodeIsDead(t *testing.T) {
	port, accepted := listServer(t)
	dead := freePort(t) // nothing listens
	cport, secret := startUpdateCore(t, socksLink(dead, "Dead"))
	selectNode(t, cport, secret, SelectGroup, "Dead")

	if _, err := download(port, ruleUpdateGroup); err != nil {
		t.Fatalf("download with every node dead: %v", err)
	}
	if accepted() != 1 {
		t.Errorf("the server took %d connections, want the fallback's 1", accepted())
	}
}

// A name that is no exit ends the connection; the HTTP helper must not take that for "no tunnel" and dial directly.
func TestInnerDownloadNeverDialsDirectlyForAnUnknownExit(t *testing.T) {
	port, accepted := listServer(t)
	startUpdateCore(t, socksLink(freePort(t), "Idle"))
	if _, err := download(port, "NoSuchGroup"); err == nil {
		t.Error("a download through an unknown exit succeeded")
	}
	time.Sleep(100 * time.Millisecond)
	if accepted() != 0 {
		t.Errorf("the server took %d connections, want none", accepted())
	}
}

// The dial of the engine's own traffic carries what its destination says: no flow, but the strict flag is honoured, a name
// that is not an address is not resolved by a strict dial at DIRECT, and nothing is dialled for a refusal.
func TestExitDialWithoutAFlowKeepsTheStrictRefusal(t *testing.T) {
	port, accepted := listServer(t)
	startUpdateCore(t, socksLink(freePort(t), "Idle"))
	direct, ok := exitNamed("DIRECT")
	if !ok {
		t.Fatal("no DIRECT exit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dest := func(strict bool, host string) *V2X.Dial {
		d := V2X.Dest{Port: uint16(port), Strict: strict}
		if host == "" {
			d.IP = netip.MustParseAddr("127.0.0.1")
		} else {
			d.Host = host
		}
		return &V2X.Dial{Dest: d}
	}
	for _, host := range []string{"", "localhost"} {
		_, err := direct.DialTCP(ctx, dest(true, host))
		var refusal *V2X.PolicyRefusal
		if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "strict") {
			t.Errorf("strict dial of %q at DIRECT: %v", host, err)
		}
	}
	if accepted() != 0 {
		t.Errorf("a refused dial reached the server (%d)", accepted())
	}
	res, err := direct.DialTCP(ctx, dest(false, ""))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Conn.Close()
	waitFor(t, func() bool { return accepted() == 1 })
}

// A node that connects lazily (VLESS over WebSocket with early data: the dial returns before anything was sent) and cannot be
// reached fails inside the attempt, not at the caller's first write. Otherwise a group takes it as a success and its fallback
// never runs; the download then fails behind it.
func TestInnerDialOfAnUnreachableLazyNodeFailsInsideTheAttempt(t *testing.T) {
	port, accepted := listServer(t)
	dead := freePort(t) // nothing listens
	link := "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(dead) + "?security=none&type=ws&path=/&host=x&encryption=none&ed=2048#Lazy"
	cport, secret := startUpdateCore(t, link)
	// The group's health checks would mark the node dead before the download; the case is the node nobody has noticed is down
	// (after Start, which switches the checks on).
	setBackgroundChecks(false)
	t.Cleanup(func() { setBackgroundChecks(true) })
	selectNode(t, cport, secret, SelectGroup, "Lazy")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := theV2Dispatcher().DialNamed(ctx, "Lazy", "127.0.0.1", uint16(port)); err == nil {
		_ = conn.Close()
		t.Error("the dial of an unreachable lazy node succeeded; its failure would surface after a group's fallback")
	}
	// And the update group, as the downloads use it, ends up at DIRECT.
	if _, err := download(port, ruleUpdateGroup); err != nil {
		t.Fatalf("download with the only node unreachable: %v", err)
	}
	if accepted() != 1 {
		t.Errorf("the server took %d connections, want the fallback's 1", accepted())
	}
}
