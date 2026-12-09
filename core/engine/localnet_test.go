package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// The local-network table has one definition, V2/exit/localnet.go (the Swift test LocalNetworkTests reads that file).
// What else carries the ranges is checked against it here.
func TestBuiltinLocalNetworkRulesAreTheTable(t *testing.T) {
	var want []string
	for _, r := range V2X.LocalNetworkRanges {
		kind := "IP-CIDR"
		if strings.Contains(r, ":") {
			kind = "IP-CIDR6"
		}
		parts := []string{fmt.Sprintf("(%s,%s,no-resolve)", kind, r)}
		for _, ex := range V2X.LocalNetworkExcluded {
			if netip.MustParsePrefix(r).Contains(netip.MustParsePrefix(ex).Addr()) {
				parts = append(parts, fmt.Sprintf("(NOT,((IP-CIDR6,%s,no-resolve)))", ex))
			}
		}
		parts = append(parts, fmt.Sprintf("(NOT,((DST-PORT,%d)))", V2X.LocalNetworkDNSPort))
		want = append(want, "AND,("+strings.Join(parts, ",")+"),DIRECT")
	}
	if !slices.Equal(localNetworkRules, want) {
		t.Errorf("config.go's built-in local-network rules differ from the table:\n got %q\nwant %q", localNetworkRules, want)
	}
}

// mihomo's own copy of the table is read only by its DIRECT adapter, which no flow of ours reaches any more (a chained
// node's entry is the one path that still can); it goes with the tree at R10. Until then it must not drift.

func TestEngineLocalNetworkLeavesOutTheFakeIPRange(t *testing.T) {
	for _, text := range []string{"198.18.0.5", "198.19.1.1", "100.64.1.1", "fd7a:115c:a1e0::1"} {
		if localNetwork(netip.MustParseAddr(text)) {
			t.Errorf("%s must not get the local-network exception", text)
		}
	}
	for _, text := range []string{"192.168.1.9", "10.0.0.1", "fe80::1"} {
		if !localNetwork(netip.MustParseAddr(text)) {
			t.Errorf("%s is on the local network", text)
		}
	}
}
