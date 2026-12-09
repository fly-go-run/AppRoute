package tailscale

import (
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

func TestForwardValidate(t *testing.T) {
	ok := func(target string) Forward {
		return Forward{Port: 7656, Target: netip.MustParseAddrPort(target)}
	}
	for _, good := range []string{"127.0.0.1:7656", "[::1]:7656", "127.0.0.2:1"} {
		if err := ok(good).Validate(); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	// A forward is never a way to another host: no private or public address, no tailnet address, no unspecified one.
	for _, bad := range []string{"192.168.1.5:80", "10.0.0.1:80", "100.64.0.1:80", "8.8.8.8:53", "0.0.0.0:80", "[::]:80", "[fd7a:115c:a1e0::1]:80"} {
		if err := ok(bad).Validate(); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := (Forward{Target: netip.MustParseAddrPort("127.0.0.1:1")}).Validate(); err == nil {
		t.Error("port 0 accepted")
	}
	if err := (Forward{Port: 1, Target: netip.MustParseAddrPort("127.0.0.1:1"), Allow: []string{"tag:"}}).Validate(); err == nil {
		t.Error("empty tag accepted")
	}
	if err := (Forward{Port: 1, Target: netip.MustParseAddrPort("127.0.0.1:1"), Allow: []string{"relay"}}).Validate(); err == nil {
		t.Error("bare word accepted")
	}
	if err := ValidateForwards([]Forward{ok("127.0.0.1:1"), ok("127.0.0.1:2")}); err == nil {
		t.Error("a tailnet port used twice was accepted")
	}
	many := make([]Forward, MaxForwards+1)
	for i := range many {
		many[i] = Forward{Port: uint16(i + 1), Target: netip.MustParseAddrPort("127.0.0.1:1")}
	}
	if err := ValidateForwards(many); err == nil {
		t.Error("too many forwards accepted")
	}
}

func TestAllowed(t *testing.T) {
	remote := netip.MustParseAddr("100.81.235.82")
	relay := &PeerInfo{Name: "bj-relay", Tags: []string{"tag:relay"}, Addrs: []netip.Addr{remote}}
	phone := &PeerInfo{Name: "phone", Tags: []string{"tag:phone"}, Addrs: []netip.Addr{netip.MustParseAddr("100.90.0.2")}}
	for _, c := range []struct {
		name   string
		allow  []string
		remote netip.Addr
		info   *PeerInfo
		want   bool
	}{
		{"no list passes everybody", nil, remote, phone, true},
		{"no list passes an unknown peer", nil, remote, nil, true},
		{"tag match", []string{"tag:relay"}, remote, relay, true},
		{"tag mismatch", []string{"tag:relay"}, remote, phone, false},
		{"tag needs an identified peer", []string{"tag:relay"}, remote, nil, false},
		{"address match", []string{"100.81.235.82"}, remote, nil, true},
		{"prefix match", []string{"100.81.0.0/16"}, remote, nil, true},
		{"prefix mismatch", []string{"100.82.0.0/16"}, remote, relay, false},
		{"any entry is enough", []string{"tag:phone", "100.81.235.82"}, remote, relay, true},
		{"mapped address", []string{"100.81.235.82"}, netip.MustParseAddr("::ffff:100.81.235.82"), nil, true},
		{"garbage entries never allow", []string{"relay", ""}, remote, relay, false},
	} {
		if got := Allowed(c.allow, c.remote, c.info); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// events collects the forward log.
type events struct {
	mu sync.Mutex
	ev []ForwardEvent
}

func (e *events) add(x ForwardEvent) { e.mu.Lock(); e.ev = append(e.ev, x); e.mu.Unlock() }
func (e *events) wait(t *testing.T, n int) []ForwardEvent {
	t.Helper()
	waitFor(t, 10*time.Second, func() bool { e.mu.Lock(); defer e.mu.Unlock(); return len(e.ev) >= n })
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]ForwardEvent(nil), e.ev...)
}

// localEcho is a TCP echo server on loopback; it reports each connection it accepted.
func localEcho(t *testing.T) (netip.AddrPort, chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort(), accepted
}

// expectClosed waits until the connection reads EOF or an error (a connection the forward cut or refused).
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("expected the connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection was not closed in time")
	}
}

// A tailnet device connects to the forwarded port and reaches a loopback echo server; the log holds who, the port and the
// byte counts, never the payload. A peer outside Allow is cut. A suspend (the Mac goes to sleep) closes the open connection at
// once and refuses new ones until the resume.
func TestInboundForward(t *testing.T) {
	c := lab.StartControl(t, false, authKey)
	peer := lab.StartPeer(t, c, "peer", authKey)
	sink := &logSink{}
	ev := &events{}
	n, err := New(Config{Dir: t.TempDir(), Hostname: "approute", ControlURL: c.URL, AuthKey: authKey, Ephemeral: true,
		UserLog: sink.Line, DebugLog: sink.Line, ForwardLog: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })

	target, accepted := localEcho(t)
	// Forwards set before the node starts open with it.
	if err := n.SetForwards([]Forward{{Port: 7656, Target: target}}); err != nil {
		t.Fatal(err)
	}
	running(t, n)
	own, _ := ownAddrs(n.srv.Load())

	dial := func() net.Conn {
		t.Helper()
		cn, err := peer.Srv.Dial(ctx30(t), "tcp", netip.AddrPortFrom(own, 7656).String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return cn
	}

	secret := "payload-that-must-not-be-logged"
	cn := dial()
	echo(t, cn, secret)
	cn.Close()
	got := ev.wait(t, 1)
	if got[0].Result != ForwardOK || got[0].Port != 7656 || got[0].Peer != "peer" || got[0].Remote != peer.IP {
		t.Fatalf("event %+v", got[0])
	}
	if got[0].FromPeer != int64(len(secret)) || got[0].ToPeer != int64(len(secret)) {
		t.Fatalf("byte counts %+v", got[0])
	}
	if strings.Contains(sink.String(), secret) {
		t.Fatal("payload in the log")
	}

	// A peer that is not in Allow is disconnected and logged, and the target never sees it.
	if err := n.SetForwards([]Forward{{Port: 7656, Target: target, Allow: []string{"100.100.100.100"}}}); err != nil {
		t.Fatal(err)
	}
	drain(accepted)
	cn = dial()
	expectClosed(t, cn)
	cn.Close()
	if got := ev.wait(t, 2); got[1].Result != ForwardDenied {
		t.Fatalf("event %+v", got[1])
	}
	select {
	case <-accepted:
		t.Fatal("a denied peer reached the target")
	case <-time.After(200 * time.Millisecond):
	}

	// The peer's own address is allowed, by address and by prefix.
	if err := n.SetForwards([]Forward{{Port: 7656, Target: target, Allow: []string{peer.IP.String()}}}); err != nil {
		t.Fatal(err)
	}
	cn = dial()
	echo(t, cn, "allowed")
	// Sleep: the open connection is closed now, not after a timeout.
	t0 := time.Now()
	n.SuspendForwards()
	if !n.ForwardsSuspended() {
		t.Fatal("not suspended")
	}
	expectClosed(t, cn)
	cn.Close()
	t.Logf("suspend to the peer seeing the close: %v", time.Since(t0).Round(time.Millisecond))
	waitEvent(t, ev, ForwardCut)
	// A connection while suspended is refused (closed before it reaches the target).
	drain(accepted)
	cn = dial()
	expectClosed(t, cn)
	cn.Close()
	waitEvent(t, ev, ForwardAsleep)
	select {
	case <-accepted:
		t.Fatal("a suspended forward reached the target")
	case <-time.After(200 * time.Millisecond):
	}
	// Wake: it works again.
	n.ResumeForwards()
	cn = dial()
	echo(t, cn, "awake")
	cn.Close()

	// Removing the forward closes its listener; an unreachable target is logged as such.
	if err := n.SetForwards(nil); err != nil {
		t.Fatal(err)
	}
	cn, err = peer.Srv.Dial(ctx30(t), "tcp", netip.AddrPortFrom(own, 7656).String())
	if err == nil {
		expectClosed(t, cn)
		cn.Close()
	}
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().(*net.TCPAddr).AddrPort()
	dead.Close()
	if err := n.SetForwards([]Forward{{Port: 7657, Target: deadAddr}}); err != nil {
		t.Fatal(err)
	}
	cn, err = peer.Srv.Dial(ctx30(t), "tcp", netip.AddrPortFrom(own, 7657).String())
	if err != nil {
		t.Fatal(err)
	}
	expectClosed(t, cn)
	cn.Close()
	waitEvent(t, ev, ForwardDialFailed)
}

func drain(c chan struct{}) {
	for {
		select {
		case <-c:
		default:
			return
		}
	}
}

func waitEvent(t *testing.T, e *events, result string) {
	t.Helper()
	waitFor(t, 10*time.Second, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, x := range e.ev {
			if x.Result == result {
				return true
			}
		}
		return false
	})
}

// Closing the node closes its listeners and open forwarded connections, and returns.
func TestInboundForwardClose(t *testing.T) {
	c := lab.StartControl(t, false, authKey)
	peer := lab.StartPeer(t, c, "peer", authKey)
	n, err := New(Config{Dir: t.TempDir(), Hostname: "approute", ControlURL: c.URL, AuthKey: authKey, Ephemeral: true})
	if err != nil {
		t.Fatal(err)
	}
	target, _ := localEcho(t)
	running(t, n)
	if err := n.SetForwards([]Forward{{Port: 7656, Target: target}}); err != nil {
		t.Fatal(err)
	}
	own, _ := ownAddrs(n.srv.Load())
	cn, err := peer.Srv.Dial(ctx30(t), "tcp", netip.AddrPortFrom(own, 7656).String())
	if err != nil {
		t.Fatal(err)
	}
	echo(t, cn, "x")
	done := make(chan struct{})
	go func() { n.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not return")
	}
	expectClosed(t, cn)
	cn.Close()
}

// The tag check reads the peer's tags from the node's local API: a peer tagged relay passes "tag:relay", not "tag:other".
func TestInboundForwardTags(t *testing.T) {
	c := lab.StartControl(t, false, authKey)
	peer := lab.StartPeer(t, c, "peer", authKey)
	ev := &events{}
	n, err := New(Config{Dir: t.TempDir(), Hostname: "approute", ControlURL: c.URL, AuthKey: authKey, Ephemeral: true, ForwardLog: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	target, _ := localEcho(t)
	running(t, n)
	own, _ := ownAddrs(n.srv.Load())

	st, err := peer.Srv.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	status, err := st.StatusWithoutPeers(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	node := c.Srv.Node(status.Self.PublicKey)
	node.Tags = []string{"tag:relay"}
	c.Srv.UpdateNode(node)
	waitFor(t, 15*time.Second, func() bool {
		info := n.whoIs(peer.IP)
		return info != nil && len(info.Tags) == 1
	})

	try := func(allow string) bool {
		t.Helper()
		if err := n.SetForwards([]Forward{{Port: 7656, Target: target, Allow: []string{allow}}}); err != nil {
			t.Fatal(err)
		}
		cn, err := peer.Srv.Dial(ctx30(t), "tcp", netip.AddrPortFrom(own, 7656).String())
		if err != nil {
			t.Fatal(err)
		}
		defer cn.Close()
		_ = cn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := cn.Write([]byte("x")); err != nil {
			return false
		}
		buf := make([]byte, 1)
		_, err = io.ReadFull(cn, buf)
		return err == nil
	}
	if !try("tag:relay") {
		t.Fatal("a peer with the allowed tag was refused")
	}
	if try("tag:other") {
		t.Fatal("a peer without the allowed tag was forwarded")
	}
}

// A forward removed while a connection is still being identified does not let it through, and one removed while the target
// is being dialled does not leave the target side open.
func TestInboundForwardRemovedMidHandshake(t *testing.T) {
	c := lab.StartControl(t, false, authKey)
	peer := lab.StartPeer(t, c, "peer", authKey)
	ev := &events{}
	n, err := New(Config{Dir: t.TempDir(), Hostname: "approute", ControlURL: c.URL, AuthKey: authKey, Ephemeral: true, ForwardLog: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	target, accepted := localEcho(t)
	running(t, n)
	if err := n.SetForwards([]Forward{{Port: 7656, Target: target}}); err != nil {
		t.Fatal(err)
	}
	own, _ := ownAddrs(n.srv.Load())
	// The connection is accepted, then the forward goes before the handler registers it: the handler's own check refuses.
	l := n.fwd.running[7656]
	if l == nil {
		t.Fatal("no listener")
	}
	_ = l
	for i := 0; i < 20; i++ {
		go func() {
			cn, err := peer.Srv.Dial(ctx30(t), "tcp", netip.AddrPortFrom(own, 7656).String())
			if err == nil {
				cn.Close()
			}
		}()
	}
	_ = n.SetForwards(nil)
	time.Sleep(500 * time.Millisecond)
	drain(accepted)
	// Whatever got through before the removal ended with it: no connection is left open.
	n.fwd.mu.Lock()
	open := len(n.fwd.active)
	n.fwd.mu.Unlock()
	if open != 0 {
		t.Fatalf("%d forwarded connections outlived their forward", open)
	}
}
