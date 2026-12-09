package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// A request for anything outside the tailnet fails before any socket exists, for streams and for datagrams, and the
// stock tsnet call would not have: the guard is what keeps an app's flow from leaving through the system.
func TestNothingLeavesTheStack(t *testing.T) {
	c := lab.StartControl(t, false, "")
	lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	ll := lab.NewLocalListener(t)
	port := uint16(ll.L.Addr().(*net.TCPAddr).Port)

	hosts := []string{
		"127.0.0.1", "8.8.8.8", "::1", "10.0.0.1", "169.254.1.1", "fe80::1%lo0",
		"100.63.255.255", "100.128.0.1", "fd7a:115c:a1e1::1", "::ffff:127.0.0.1",
		"example.com", "localhost", "peer", "peer.other.ts.net", "peer." + c.Domain + ".example.com",
		"ts.net", "evil" + c.Domain, c.Domain, "", "peer.lab-tailnet.ts.net:80",
	}
	for _, host := range hosts {
		if _, err := n.DialTCP(ctx30(t), host, port); !errors.Is(err, ErrNotTailnet) {
			t.Errorf("tcp %q: want ErrNotTailnet, got %v", host, err)
		}
	}
	pc, err := n.ListenUDP(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, to := range []net.Addr{
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)},
		&net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		&net.UDPAddr{IP: net.ParseIP("::1"), Port: 53},
		&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 53, Zone: "lo0"},
		&outbound.HostAddr{Host: "example.com", Port: 53},
		&outbound.HostAddr{Host: "peer.other.ts.net", Port: 53},
		&net.TCPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 7002}, // the wrong kind of address
	} {
		if _, err := pc.WriteTo([]byte("x"), to); !errors.Is(err, ErrNotTailnet) {
			t.Errorf("udp %v: want ErrNotTailnet, got %v", to, err)
		}
	}
	select {
	case <-ll.Count:
		t.Fatal("a request for a non-tailnet destination reached a system socket")
	case <-time.After(300 * time.Millisecond):
	}

	// Canary: the stock call opens a plain socket for the same address, which is what the guard exists to prevent.
	cn, err := n.srv.Load().Dial(ctx30(t), "tcp", ll.L.Addr().String())
	if err == nil {
		cn.Close()
	}
	select {
	case <-ll.Count:
	case <-time.After(3 * time.Second):
		t.Fatalf("canary: tsnet.Server.Dial did not reach the local listener (%v); the check above proves nothing", err)
	}
}

// An address in the tailnet's range that no device has fails at once, not after the dial timeout; a device that is
// known is dialled whatever its Online flag says, and one added later is found.
func TestUnknownPeerFailsFast(t *testing.T) {
	old := minPeerRefresh
	minPeerRefresh = 50 * time.Millisecond
	t.Cleanup(func() { minPeerRefresh = old })
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)

	for _, host := range []string{"100.64.99.99", "100.127.255.254", "fd7a:115c:a1e0::dead"} {
		t0 := time.Now()
		_, err := n.DialTCP(ctx30(t), host, 80)
		if !errors.Is(err, ErrNoPeer) || time.Since(t0) > time.Second {
			t.Errorf("%s: %v after %v", host, err, time.Since(t0))
		}
	}
	// This device's own address is no peer either.
	own := n.Snapshot(ctx30(t), false).IPs[0]
	if _, err := n.DialTCP(ctx30(t), own, 80); !errors.Is(err, ErrNoPeer) {
		t.Errorf("own address: %v", err)
	}
	pc, _ := n.ListenUDP(ctx30(t))
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("x"), udpAddr(netip.MustParseAddr("100.64.99.99"), 7002)); !errors.Is(err, ErrNoPeer) {
		t.Errorf("udp to an unknown address: %v", err)
	}
	// Many misses in a burst ask the node for its device list rarely (the rate limit), and all fail fast.
	t0 := time.Now()
	for i := 0; i < 200; i++ {
		if _, err := n.DialTCP(ctx30(t), "100.64.99.98", 80); !errors.Is(err, ErrNoPeer) {
			t.Fatal(err)
		}
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Errorf("200 misses took %v", d)
	}

	// The lab's peers are never reported Online (the test control server only does so on request): a known device is
	// dialled all the same.
	raw := n.Snapshot(ctx30(t), true)
	for _, p := range raw.Peers {
		if p.Online {
			t.Skip("the control server reports devices online; this test needs it not to")
		}
	}
	cn, err := n.DialTCP(ctx30(t), peer.IP.String(), 7001)
	if err != nil {
		t.Fatalf("known peer with Online=false: %v", err)
	}
	echo(t, cn, "ok")
	cn.Close()

	// A device that joins after the node is found by the miss.
	late := lab.StartPeer(t, c, "late", "")
	waitFor(t, 20*time.Second, func() bool {
		cn, err := n.DialTCP(ctx30(t), late.IP.String(), 7001)
		if err != nil {
			return false
		}
		cn.Close()
		return true
	})
}

// Names: only this tailnet's suffix, answered by the node, and every answer is checked again.
func TestNamePolicy(t *testing.T) {
	c := lab.StartControl(t, false, "")
	peer := lab.StartPeer(t, c, "peer", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	ll := lab.NewLocalListener(t)
	port := uint16(ll.L.Addr().(*net.TCPAddr).Port)

	// The suffix, any case, with or without the final dot.
	for _, name := range []string{"peer." + c.Domain, "PEER." + strings.ToUpper(c.Domain), "peer." + c.Domain + "."} {
		ips, err := n.ResolveName(ctx30(t), name)
		if err != nil || len(ips) == 0 || ips[0] != peer.IP {
			t.Errorf("%q: %v %v", name, ips, err)
		}
	}
	// A device that does not exist answers with no address, and it is an error.
	if _, err := n.ResolveName(ctx30(t), "nobody."+c.Domain); err == nil {
		t.Error("a name without a device resolved")
	}

	// The control server can put anything into the DNS configuration; an answer outside the tailnet is never dialled.
	c.Srv.AddDNSRecords(
		tailcfg.DNSRecord{Name: "evil." + c.Domain, Type: "A", Value: "127.0.0.1"},
		tailcfg.DNSRecord{Name: "mixed." + c.Domain, Type: "A", Value: "127.0.0.1"},
		tailcfg.DNSRecord{Name: "mixed." + c.Domain, Type: "AAAA", Value: peer.IP6.String()},
	)
	waitFor(t, 20*time.Second, func() bool {
		ips, err := n.ResolveName(ctx30(t), "mixed."+c.Domain)
		return err == nil && len(ips) == 1 && ips[0] == peer.IP6
	})
	if ips, err := n.ResolveName(ctx30(t), "evil."+c.Domain); !errors.Is(err, ErrNotTailnet) || len(ips) != 0 {
		t.Errorf("evil record: %v %v", ips, err)
	}
	if _, err := n.DialTCP(ctx30(t), "evil."+c.Domain, port); !errors.Is(err, ErrNotTailnet) {
		t.Errorf("dial of the evil record: %v", err)
	}
	pc, _ := n.ListenUDP(ctx30(t))
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("x"), &outbound.HostAddr{Host: "evil." + c.Domain, Port: port}); !errors.Is(err, ErrNotTailnet) {
		t.Errorf("udp to the evil record: %v", err)
	}
	select {
	case <-ll.Count:
		t.Fatal("an answer outside the tailnet reached a system socket")
	case <-time.After(300 * time.Millisecond):
	}
	// The mixed record dials the one answer that is in the tailnet.
	cn, err := n.DialTCP(ctx30(t), "mixed."+c.Domain, 7001)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "mixed")
	cn.Close()
}

// A node that is still starting makes a request wait, for the grace time at most; a context and Close release it sooner.
// The fixture identity with a control server that is not there never gets past Starting.
func TestWaitingRequestsEnd(t *testing.T) {
	old := startGrace
	startGrace = 400 * time.Millisecond
	t.Cleanup(func() { startGrace = old })
	dir := t.TempDir()
	copyTree(t, "testdata/forkstate", dir)
	closed, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + closed.Addr().String()
	closed.Close()
	n, err := New(Config{Dir: dir, Hostname: "approute", ControlURL: url})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, func() bool { _, has, _ := n.live.get(); return has })
	if st, _, _ := n.live.get(); st.String() == "Running" || st.String() == "NeedsLogin" {
		t.Fatalf("precondition: the node is %s", st)
	}

	// The grace time ends the wait with the state in the error.
	t0 := time.Now()
	_, err = n.DialTCP(context.Background(), "100.64.0.1", 80)
	if !errors.Is(err, ErrNotRunning) || time.Since(t0) < 300*time.Millisecond || time.Since(t0) > 3*time.Second {
		t.Errorf("grace: %v after %v", err, time.Since(t0))
	}
	// A context ends it sooner.
	startGrace = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	t0 = time.Now()
	if _, err := n.DialTCP(ctx, "100.64.0.1", 80); !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) > time.Second {
		t.Errorf("context: %v after %v", err, time.Since(t0))
	}
	// Close releases a waiting dial.
	res := make(chan error, 1)
	go func() { _, err := n.DialTCP(context.Background(), "100.64.0.1", 80); res <- err }()
	time.Sleep(100 * time.Millisecond)
	n.Close()
	select {
	case err := <-res:
		if !errors.Is(err, outbound.ErrClosed) {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not release a waiting dial")
	}
}
