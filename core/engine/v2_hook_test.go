package engine

import (
	"net/netip"
	"testing"
)

func setHosts(tb testing.TB, m map[string]string) {
	tb.Helper()
	n := liveNames()
	if n == nil {
		tb.Fatal("no native names")
	}
	oldNative := n.hosts
	oldWildcards := n.wildcards
	n.hosts = map[string][]netip.Addr{}
	n.wildcards = nil
	for h, ip := range m {
		n.addHost(h, netip.MustParseAddr(ip))
	}
	tb.Cleanup(func() { n.hosts = oldNative; n.wildcards = oldWildcards })
}
