package router

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestBuildNFTNodeBypassScript(t *testing.T) {
	empty := buildNFTNodeBypassScript("inet approuted", "node_bypass_v4", nil)
	if empty != "flush set inet approuted node_bypass_v4\n" {
		t.Fatalf("unexpected empty script: %q", empty)
	}

	got := buildNFTNodeBypassScript("inet approuted", "node_bypass_v4", []netip.Addr{
		netip.MustParseAddr("192.0.2.72"),
		netip.MustParseAddr("198.51.100.28"),
	})
	want := "flush set inet approuted node_bypass_v4\nadd element inet approuted node_bypass_v4 { 192.0.2.72, 198.51.100.28 }\n"
	if got != want {
		t.Fatalf("unexpected script:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestNodeBypassManagerSyncAndRetry(t *testing.T) {
	var (
		publishedIPs   []netip.Addr
		publishedHosts []string
		kernelCalls    int
		kernelIPs      []netip.Addr
		failKernel     = true
		domainIP       = "198.51.100.10"
	)

	m := NewNodeBypassManager("inet approuted", "node_bypass_v4", time.Hour, nil)
	m.listServers = func() []string {
		return []string{"198.51.100.28", "node.example.com.", "192.0.2.72", "2001:db8::1"}
	}
	m.resolveHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "node.example.com" {
			return nil, errors.New("unexpected host")
		}
		return []netip.Addr{
			netip.MustParseAddr(domainIP),
			netip.MustParseAddr("2001:db8::2"),
		}, nil
	}
	m.publish = func(ips []netip.Addr, hosts []string) {
		publishedIPs = append([]netip.Addr(nil), ips...)
		publishedHosts = append([]string(nil), hosts...)
	}
	m.syncKernel = func(_ context.Context, table, setName string, ips []netip.Addr) error {
		kernelCalls++
		if failKernel {
			return errors.New("nft table not loaded yet")
		}
		kernelIPs = append([]netip.Addr(nil), ips...)
		return nil
	}

	// First sync: nft fails (table not mounted yet), but in-process bypass is still published.
	if ok := m.SyncOnce(context.Background()); ok {
		t.Fatalf("expected SyncOnce to return false when kernel sync fails")
	}
	if !slices.Equal(publishedHosts, []string{"node.example.com"}) {
		t.Fatalf("unexpected published hosts: %v", publishedHosts)
	}
	if len(publishedIPs) != 5 {
		t.Fatalf("expected 5 published IPs (3 v4 + 2 v6), got %v", publishedIPs)
	}

	// Second sync: nft table is now mounted -> succeeds with the 3 IPv4 addresses sorted.
	failKernel = false
	if ok := m.SyncOnce(context.Background()); !ok {
		t.Fatalf("expected SyncOnce to succeed after nft table appears")
	}
	wantV4 := []netip.Addr{
		netip.MustParseAddr("192.0.2.72"),
		netip.MustParseAddr("198.51.100.10"),
		netip.MustParseAddr("198.51.100.28"),
	}
	if !slices.Equal(kernelIPs, wantV4) {
		t.Fatalf("unexpected kernel IPv4 set:\ngot:  %v\nwant: %v", kernelIPs, wantV4)
	}
	if kernelCalls != 2 {
		t.Fatalf("expected 2 kernel calls, got %d", kernelCalls)
	}

	// Third sync with unchanged IPs: skips redundant nft invocation.
	if ok := m.SyncOnce(context.Background()); !ok {
		t.Fatalf("expected unchanged SyncOnce to return true")
	}
	if kernelCalls != 2 {
		t.Fatalf("expected unchanged sync to skip kernel call, got %d calls", kernelCalls)
	}

	// Domain rotates IP -> triggers new kernel sync.
	domainIP = "198.51.100.20"
	if ok := m.SyncOnce(context.Background()); !ok {
		t.Fatalf("expected rotated-domain SyncOnce to return true")
	}
	if kernelCalls != 3 {
		t.Fatalf("expected 3 kernel calls after domain IP rotation, got %d", kernelCalls)
	}
	wantV4[1] = netip.MustParseAddr("198.51.100.20")
	if !slices.Equal(kernelIPs, wantV4) {
		t.Fatalf("unexpected rotated kernel IPv4 set:\ngot:  %v\nwant: %v", kernelIPs, wantV4)
	}
}
