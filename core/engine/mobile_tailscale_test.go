//go:build !approute_no_tailscale

package engine

import (
	"context"
	"net/netip"
	"testing"

	D "github.com/miekg/dns"
)

func TestTailscaleMagicDNSInAnswerRouterDNS(t *testing.T) {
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
	t.Cleanup(func() {
		tailscaleInfoHook.Store(nil)
		Stop()
	})

	hook := func() TailscaleStatusInfo {
		return TailscaleStatusInfo{
			Enabled:  true,
			State:    TailscaleRunning,
			Tailnet:  "example.gmail.com",
			Suffix:   "tail1234.ts.net",
			Hostname: "iphone",
			IPs:      []string{"100.64.0.10", "fd7a:115c:a1e0::10"},
			Peers: []TailscalePeer{
				{Name: "macbook", IPs: []string{"100.64.0.20", "fd7a:115c:a1e0::20"}, Online: true, OS: "macOS"},
				{Name: "home-router", IPs: []string{"100.64.0.1"}, Online: true, OS: "linux"},
			},
		}
	}
	tailscaleInfoHook.Store(&hook)

	query := func(name string, qtype uint16, filterAAAA bool) (*D.Msg, string) {
		req := new(D.Msg)
		req.SetQuestion(D.Fqdn(name), qtype)
		return AnswerRouterDNS(context.Background(), req, netip.MustParseAddr("198.18.0.1"), RouterDNSOptions{
			FakeIP:     true,
			FilterAAAA: filterAAAA,
		})
	}

	// Peer FQDN A lookup returns real 100.x IP, never a Fake-IP.
	resp, path := query("macbook.tail1234.ts.net", D.TypeA, true)
	if path != "tailscale" || resp.Rcode != D.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("macbook A = path=%q rcode=%d answers=%d", path, resp.Rcode, len(resp.Answer))
	}
	if a, ok := resp.Answer[0].(*D.A); !ok || a.A.String() != "100.64.0.20" {
		t.Fatalf("unexpected A answer: %v", resp.Answer[0])
	}

	// Short peer name A lookup also resolves directly.
	resp, path = query("home-router", D.TypeA, true)
	if path != "tailscale" || resp.Rcode != D.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("home-router short A = path=%q rcode=%d answers=%d", path, resp.Rcode, len(resp.Answer))
	}
	if a, ok := resp.Answer[0].(*D.A); !ok || a.A.String() != "100.64.0.1" {
		t.Fatalf("unexpected short A answer: %v", resp.Answer[0])
	}

	// Self AAAA lookup returns real Tailscale IPv6 EVEN when FilterAAAA is true.
	resp, path = query("iphone.tail1234.ts.net", D.TypeAAAA, true)
	if path != "tailscale" || resp.Rcode != D.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("iphone AAAA = path=%q rcode=%d answers=%d", path, resp.Rcode, len(resp.Answer))
	}
	if aaaa, ok := resp.Answer[0].(*D.AAAA); !ok || aaaa.AAAA.String() != "fd7a:115c:a1e0::10" {
		t.Fatalf("unexpected AAAA answer: %v", resp.Answer[0])
	}

	// Unknown peer under tailnet suffix returns NXDOMAIN (never Fake-IP).
	resp, path = query("ghost.tail1234.ts.net", D.TypeA, true)
	if path != "tailscale-nxdomain" || resp.Rcode != D.RcodeNameError {
		t.Fatalf("unknown tailnet peer = path=%q rcode=%d, want tailscale-nxdomain/NXDOMAIN", path, resp.Rcode)
	}
}
