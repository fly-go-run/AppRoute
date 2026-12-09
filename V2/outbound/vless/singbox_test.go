package vless

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// Interop with the owner's server software: a sing-box 1.13.18 server (a separate process, vlesstest/singboxserver) with
// his VLESS inbound (TCP, Reality, Vision) behind our client. Everything here is against the real peer; none of it is a
// check of our own framing against our own reading.

func singboxNode(e *vlesstest.SingBox, ke KeyExchange) Config {
	host, port := hostPort(e.Reality)
	return Config{
		Server: host, Port: port, UUID: e.UUID, Flow: FlowVision,
		Security: SecurityReality, ServerName: e.ServerName, Fingerprint: "chrome",
		RealityPublicKey: e.PublicKey, RealityShortID: e.ShortID, KeyExchange: ke,
	}
}

func singboxFixture(t *testing.T) *vlesstest.SingBox {
	t.Helper()
	resetForms()
	return vlesstest.StartSingBox(t)
}

// Which Reality key exchange sing-box accepts, and that automatic mode settles on it (RL1).
func TestSingBoxRealityKeyExchange(t *testing.T) {
	e := singboxFixture(t)
	results := map[string]error{}
	for name, ke := range map[string]KeyExchange{"keep": KeyExchangeKeep, "remove": KeyExchangeRemove} {
		o := newNode(t, singboxNode(e, ke))
		c, err := o.DialTCP(ctxFor(t), "127.0.0.1", uint16(e.Echo))
		if err == nil {
			c.SetDeadline(time.Now().Add(5 * time.Second))
			roundTrip(t, c, "hello "+name)
			_ = c.Close()
		}
		results[name] = err
	}
	t.Logf("sing-box 1.13.18 Reality: with X25519MLKEM768 share: %v; without: %v", results["keep"], results["remove"])
	if results["keep"] != nil && results["remove"] != nil {
		t.Fatalf("neither form is accepted")
	}

	// Automatic mode (the default of a node that says nothing): works, and remembers the form that worked.
	resetForms()
	cfg := singboxNode(e, KeyExchangeAuto)
	o := newNode(t, cfg)
	var logs []string
	cfg.Logf = func(s string) { logs = append(logs, s) }
	o2 := newNode(t, cfg)
	for i := 0; i < 3; i++ {
		c, err := o2.DialTCP(ctxFor(t), "127.0.0.1", uint16(e.Echo))
		if err != nil {
			t.Fatalf("automatic mode, dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		roundTrip(t, c, "auto")
		_ = c.Close()
	}
	_ = o
	key := fmt.Sprintf("%s|%s", e.Reality, e.PublicKey)
	t.Logf("automatic mode settled on the share: %v (log lines: %q)", forms.form(key), logs)
	wantKeep := results["keep"] == nil && results["remove"] != nil
	wantRemove := results["remove"] == nil && results["keep"] != nil
	if wantKeep && !forms.form(key) || wantRemove && forms.form(key) {
		t.Errorf("automatic mode settled on the wrong form (keep=%v) for results %v", forms.form(key), results)
	}
}

// TCP through sing-box for every shape of traffic: a plain echo, a server that is a TLS site (Vision switches), bulk.
func TestSingBoxVlessRealityVisionTCP(t *testing.T) {
	e := singboxFixture(t)
	o := newNode(t, singboxNode(e, KeyExchangeAuto))
	c := dial(t, o, e.Echo)
	roundTrip(t, c, "plain")
	roundTrip(t, c, strings.Repeat("x", 50_000))

	c = dial(t, o, e.EchoTLS)
	tc := innerTLS(t, c)
	roundTrip(t, tc, strings.Repeat("p", 200_000))
	roundTrip(t, tc, "after the bulk")
	_ = tc.Close()
	if !t.Failed() {
		t.Logf("downlink switched to the socket: %v", c.(*flow).downRaw)
	}

	// A stream the server closes after its data, and half-close from our side.
	c = dial(t, o, e.Bulk)
	hdr := make([]byte, 9)
	hdr[0] = 'D'
	hdr[8] = 100 // 100 bytes then close
	if _, err := c.Write(hdr); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 100)
	if _, err := readFull(c, got); err != nil {
		t.Fatalf("download: %v", err)
	}
}

func ctxFor(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// XUDP through sing-box: interleaved destinations with their own reply sources, one socket for the association at the
// server, isolation between associations, sizes, deadlines.
func TestSingBoxXUDP(t *testing.T) {
	e := singboxFixture(t)
	o := newNode(t, singboxNode(e, KeyExchangeAuto))
	pc := listen(t, o)
	dests := []*net.UDPAddr{udpAddr(e.UDPEcho), udpAddr(e.UDPEcho2)}
	for i := 0; i < 40; i++ {
		d := dests[i%2]
		msg := []byte(fmt.Sprintf("round %d", i))
		got, from := exchange(t, pc, d, msg)
		if !bytes.Equal(got, msg) || !sameAddr(from, d) {
			t.Fatalf("round %d: %q from %v, want %q from %v", i, got, from, msg, d)
		}
	}
	want := map[string]net.Addr{}
	for i := 0; i < 60; i++ {
		d := dests[i%2]
		msg := fmt.Sprintf("burst %d", i)
		want[msg] = d
		if _, err := pc.WriteTo([]byte(msg), d); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 2048)
	for range 60 {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			t.Fatalf("burst reply: %v (missing %d)", err, len(want))
		}
		d, ok := want[string(b[:n])]
		if !ok || !sameAddr(from, d) {
			t.Fatalf("burst reply %q from %v, want %v", b[:n], from, d)
		}
		delete(want, string(b[:n]))
	}

	// Sockets at the server: one per association, shared by its destinations.
	a, bb := listen(t, o), listen(t, o)
	ga, _ := exchange(t, a, udpAddr(e.UDPWho), []byte("a"))
	gb, _ := exchange(t, bb, udpAddr(e.UDPWho), []byte("b"))
	ga2, _ := exchange(t, a, udpAddr(e.UDPWho2), []byte("a2"))
	t.Logf("server-side sockets: a=%s a(other target)=%s b=%s", ga, ga2, gb)
	if string(ga) == string(gb) {
		t.Errorf("two associations share a server-side socket")
	}
	if string(ga) != string(ga2) {
		t.Errorf("one association uses two server-side sockets for two targets")
	}

	for _, size := range []int{1, 1200, 4000, MaxDatagram} {
		msg := bytes.Repeat([]byte{7}, size)
		if got, _ := exchange(t, pc, dests[0], msg); !bytes.Equal(got, msg) {
			t.Fatalf("size %d came back as %d bytes", size, len(got))
		}
	}
	if _, err := pc.WriteTo(make([]byte, MaxDatagram+1), dests[0]); !errors.Is(err, syscall.EMSGSIZE) {
		t.Errorf("oversize: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := pc.ReadFrom(b); err == nil {
		t.Error("a read returned data nobody sent")
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, _ := exchange(t, pc, dests[1], []byte("after timeout")); string(got) != "after timeout" {
		t.Errorf("after the timeout: %q", got)
	}
}

// Against sing-box the downlink of a connection to a TLS 1.3 site switches to direct copy every time (the Xray server
// misses a few percent on loopback: TestVisionSwitchStatistics), and nothing is lost when it does.
func TestSingBoxVisionSwitches(t *testing.T) {
	e := singboxFixture(t)
	o := newNode(t, singboxNode(e, KeyExchangeAuto))
	const runs = 40
	switched := 0
	for i := 0; i < runs; i++ {
		c := dial(t, o, e.EchoTLS)
		tc := innerTLS(t, c)
		roundTrip(t, tc, strings.Repeat("v", 100_000))
		if c.(*flow).downRaw {
			switched++
		}
		_ = c.Close()
	}
	if switched < runs*9/10 {
		t.Errorf("the downlink switched in %d of %d connections", switched, runs)
	}
}
