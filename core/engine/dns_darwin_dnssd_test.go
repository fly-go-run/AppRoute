//go:build darwin && cgo

package engine

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	D "github.com/miekg/dns"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
)

func TestDarwinScopedDNSExchangeFallbacksAndCancel(t *testing.T) {
	prev := DefaultOutboundInterface()
	defer SetDefaultOutboundInterface(prev)

	// Empty interface -> fall back to Options.System.
	SetDefaultOutboundInterface("")
	if _, err := darwinScopedDNSExchange(context.Background(), "example.com.", D.TypeA); !errors.Is(err, V2D.ErrSystemExchangeFallback) {
		t.Fatalf("empty iface: got err=%v, want ErrSystemExchangeFallback", err)
	}

	// Non-existent interface -> fall back to Options.System.
	SetDefaultOutboundInterface("nonexistent_if_99")
	if _, err := darwinScopedDNSExchange(context.Background(), "example.com.", D.TypeA); !errors.Is(err, V2D.ErrSystemExchangeFallback) {
		t.Fatalf("missing iface: got err=%v, want ErrSystemExchangeFallback", err)
	}

	// Cancelled context -> returns context.Canceled immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	SetDefaultOutboundInterface("lo0")
	if _, err := darwinScopedDNSExchange(ctx, "example.com.", D.TypeA); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx: got err=%v, want context.Canceled", err)
	}
}

func TestBuildDNSSDMsg(t *testing.T) {
	ip4 := netip.MustParseAddr("192.168.100.10").As4()
	ip6 := netip.MustParseAddr("2400:3200::1").As16()

	// Positive A record unpacking.
	mA := buildDNSSDMsg("intra.corp.", D.TypeA, []dnssdRawRR{
		{rrtype: D.TypeA, rrclass: D.ClassINET, ttl: 120, rdata: ip4[:]},
	}, 0)
	if mA.Rcode != D.RcodeSuccess {
		t.Fatalf("A rcode = %d, want NOERROR", mA.Rcode)
	}
	if ips := V2D.AddrsOf(mA); len(ips) != 1 || ips[0].String() != "192.168.100.10" {
		t.Fatalf("A addrs = %v, want [192.168.100.10]", ips)
	}
	if mA.Answer[0].Header().Ttl != 120 {
		t.Fatalf("A ttl = %d, want 120", mA.Answer[0].Header().Ttl)
	}

	// Positive AAAA record unpacking.
	mAAAA := buildDNSSDMsg("v6.example.", D.TypeAAAA, []dnssdRawRR{
		{rrtype: D.TypeAAAA, rrclass: D.ClassINET, ttl: 45, rdata: ip6[:]},
	}, 0)
	if ips := V2D.AddrsOf(mAAAA); len(ips) != 1 || ips[0].String() != "2400:3200::1" {
		t.Fatalf("AAAA addrs = %v, want [2400:3200::1]", ips)
	}

	// NODATA (gotNegative == 1) -> NOERROR with empty answers.
	mNoData := buildDNSSDMsg("v4only.example.", D.TypeAAAA, nil, 1)
	if mNoData.Rcode != D.RcodeSuccess || len(mNoData.Answer) != 0 {
		t.Fatalf("NODATA = rcode %d answers %d", mNoData.Rcode, len(mNoData.Answer))
	}

	// NXDOMAIN (gotNegative == 2) -> NXDOMAIN with empty answers.
	mNX := buildDNSSDMsg("missing.example.", D.TypeA, nil, 2)
	if mNX.Rcode != D.RcodeNameError || len(mNX.Answer) != 0 {
		t.Fatalf("NXDOMAIN = rcode %d answers %d", mNX.Rcode, len(mNX.Answer))
	}
}
