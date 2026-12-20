package engine

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	D "github.com/miekg/dns"

	V2DNS "github.com/fly-go-run/AppRoute/V2/dns"
)

func TestMobileHooksAndStrictDestinations(t *testing.T) {
	t.Cleanup(func() {
		SetDefaultOutboundInterface("")
		SetTCPKeepAliveIdle(0)
		SetSystemDNSServers(nil)
		_ = SetStrictDestinations(nil, nil)
		subscriptionsDormant.Store(false)
	})

	SetDefaultOutboundInterface("en0")
	if got := DefaultOutboundInterface(); got != "en0" {
		t.Fatalf("DefaultOutboundInterface = %q, want en0", got)
	}
	SetDefaultOutboundInterface("")
	if got := DefaultOutboundInterface(); got != "" {
		t.Fatalf("DefaultOutboundInterface after clear = %q, want empty", got)
	}

	SetTCPKeepAliveIdle(300 * time.Second)
	if ka := currentTCPKeepAlive(); ka.Idle != 300*time.Second {
		t.Fatalf("currentTCPKeepAlive.Idle = %v, want 300s", ka.Idle)
	}
	SetTCPKeepAliveIdle(0)
	if ka := currentTCPKeepAlive(); ka.Idle != 60*time.Second {
		t.Fatalf("currentTCPKeepAlive.Idle reset = %v, want 60s", ka.Idle)
	}

	SetSystemDNSServers([]string{"119.29.29.29", "180.76.76.76:53", "invalid-ip"})
	servers, port, err := systemDNSSource()
	if err != nil {
		t.Fatalf("systemDNSSource: %v", err)
	}
	if port != "53" || len(servers) != 2 || servers[0] != "119.29.29.29" || servers[1] != "180.76.76.76" {
		t.Fatalf("unexpected system DNS servers: %v port=%q", servers, port)
	}

	// End-to-end check: V2D.Resolver with System: systemDNSSource must actually resolve over UDP.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q D.Msg
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			r := new(D.Msg)
			r.SetReply(&q)
			if len(q.Question) > 0 {
				r.Answer = append(r.Answer, &D.A{
					Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
					A:   net.IPv4(1, 2, 3, 4),
				})
			}
			if raw, err := r.Pack(); err == nil {
				_, _ = pc.WriteTo(raw, addr)
			}
		}
	}()
	SetSystemDNSServers([]string{pc.LocalAddr().String()})
	res := V2DNS.New(V2DNS.Options{
		Servers: []V2DNS.Server{{Kind: V2DNS.System}},
		System:  systemDNSSource,
	})
	t.Cleanup(res.Close)
	ips, err := res.LookupIP(context.Background(), "direct-check.example", V2DNS.V4)
	if err != nil || len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Fatalf("V2DNS system lookup via SetSystemDNSServers failed: ips=%v err=%v", ips, err)
	}

	if err := SetStrictDestinations([]string{"anthropic.com", ".openai.com."}, []string{"160.79.104.10", "198.51.100.0/24"}); err != nil {
		t.Fatalf("SetStrictDestinations: %v", err)
	}
	if !IsStrictDestination("api.anthropic.com", netip.Addr{}) {
		t.Fatal("expected api.anthropic.com to match strict")
	}
	if !IsStrictDestination("openai.com", netip.Addr{}) {
		t.Fatal("expected openai.com to match strict")
	}
	if IsStrictDestination("notopenai.com", netip.Addr{}) {
		t.Fatal("notopenai.com must not match openai.com suffix")
	}
	if !IsStrictDestination("", netip.MustParseAddr("160.79.104.10")) {
		t.Fatal("expected 160.79.104.10 to match strict")
	}
	if !IsStrictDestination("", netip.MustParseAddr("198.51.100.42")) {
		t.Fatal("expected 198.51.100.42 to match strict CIDR")
	}
	// In 仅 Tailscale mode (subscriptionsDormant), strict destinations do not apply (matching macOS).
	subscriptionsDormant.Store(true)
	if IsStrictDestination("api.anthropic.com", netip.Addr{}) {
		t.Fatal("strict destination must not apply in tailscale-only mode")
	}
	subscriptionsDormant.Store(false)

	stats := GetMobileRuntimeStats()
	if stats.Goroutines <= 0 {
		t.Fatalf("expected positive goroutine count, got %+v", stats)
	}
}

func TestRouterUDPSessionPreCanceledParentRaceFree(t *testing.T) {
	home := t.TempDir()
	if _, err := Start(Options{
		HomeDir:          home,
		ShareLinks:       "socks5://127.0.0.1:1080#NodeA",
		Rules:            "MATCH,DIRECT",
		ControllerPort:   freeLocalPort(t),
		ControllerSecret: "test-secret",
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(Stop)

	for i := 0; i < 64; i++ {
		parent, cancel := context.WithCancel(context.Background())
		cancel()
		sess, err := NewRouterUDPSession(
			parent,
			netip.MustParseAddrPort("198.18.0.1:40000"),
			netip.MustParseAddrPort("203.0.113.10:5353"),
			Identity{Process: "iOS"},
			0,
			func(netip.AddrPort, []byte) {},
			nil,
		)
		if err != nil {
			t.Fatalf("NewRouterUDPSession: %v", err)
		}
		sess.Close()
	}
}

func TestMobileApplyPreservesLastGoodConfiguration(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	t.Cleanup(func() {
		applyFault = nil
		_ = SetStrictDestinations(nil, nil)
	})
	if err := SetStrictDestinations([]string{"old.example"}, nil); err != nil {
		t.Fatal(err)
	}
	apply := func(cidrs []string) error {
		_, err := ApplyMobile(currentLinks(), "MATCH,REJECT", "", nil, []string{"new.example"}, cidrs)
		return err
	}
	checkOld := func() {
		t.Helper()
		if currentRules() != "MATCH,DIRECT" || !IsStrictDestination("old.example", netip.Addr{}) || IsStrictDestination("new.example", netip.Addr{}) {
			t.Fatal("failed apply changed the current routing rules or matcher")
		}
	}
	if err := apply([]string{"192.0.2.0/33"}); err == nil {
		t.Fatal("accepted invalid CIDR")
	}
	checkOld()
	applyFault = func() error { return context.Canceled }
	if err := apply(nil); err == nil {
		t.Fatal("expected failure before publication")
	}
	checkOld()
	applyFault = nil
	if err := apply(nil); err != nil {
		t.Fatal(err)
	}
	if currentRules() != "MATCH,REJECT" || IsStrictDestination("old.example", netip.Addr{}) || !IsStrictDestination("new.example", netip.Addr{}) {
		t.Fatal("successful apply did not publish both changes")
	}
	if _, err := ApplyMobile(currentLinks(), "MATCH,DIRECT", "", nil, nil, nil); err != nil || IsStrictDestination("new.example", netip.Addr{}) {
		t.Fatalf("explicitly clearing strict destinations failed: %v", err)
	}
}

func TestMobileStrictSavedPrefixWidths(t *testing.T) {
	t.Cleanup(func() { _ = SetStrictDestinations(nil, nil) })
	for _, width := range []string{"024", "+24", "24"} {
		if err := SetStrictDestinations(nil, []string{"192.0.2.0/" + width, "2001:db8::/064"}); err != nil {
			t.Fatalf("saved width %s: %v", width, err)
		}
		for ip, want := range map[string]bool{"192.0.2.255": true, "192.0.3.0": false, "2001:db8::1": true, "2001:db8:0:1::": false} {
			if IsStrictDestination("", netip.MustParseAddr(ip)) != want {
				t.Fatalf("width %s: wrong membership for %s", width, ip)
			}
		}
	}
	for _, bad := range []string{"192.0.2.0/033", "192.0.2.0/-1", "2001:db8::/+129", "192.0.2.0/24/1", "192.0.2.0/", "invalid/024"} {
		if err := SetStrictDestinations(nil, []string{bad}); err == nil || !IsStrictDestination("", netip.MustParseAddr("192.0.2.1")) {
			t.Fatalf("invalid prefix %q was accepted or replaced the last valid rules", bad)
		}
	}
}
