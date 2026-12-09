package exit

import "net/netip"

// The local network: the destinations a strict flow may still reach through DIRECT, because they never leave the LAN. This
// is the one definition. The dispatcher's strict judgement, the sniffer's skip table, the DIRECT exit's own refusal, the
// engine's built-in 本地网络 rules and the extension (TransparentProxy/Logic/LocalNetwork.swift keeps the same list; a test
// compares the two, reading this file) all read it.
//
// Not local: 100.64.0.0/10 and the tailnet's fd7a:115c:a1e0::/48 (they keep their rules), the enhanced-mode fake-IP
// range (it is outside these ranges; a caller that can configure it excludes it too, see IsLocalAddr), loopback, and every
// flow to destination port 53: a plaintext DNS query to the router would hand the app the local resolver's answers.
var LocalNetworkRanges = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"255.255.255.255/32",
	"fe80::/10",
	"fc00::/7",
	"ff00::/8",
}

// LocalNetworkExcluded are ranges inside LocalNetworkRanges that are not local.
var LocalNetworkExcluded = []string{
	"fd7a:115c:a1e0::/48",
}

// LocalNetworkDNSPort is the destination port that is never local.
const LocalNetworkDNSPort = 53

var localPrefixes, excludedPrefixes = mustPrefixes(LocalNetworkRanges), mustPrefixes(LocalNetworkExcluded)

func mustPrefixes(texts []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(texts))
	for _, t := range texts {
		out = append(out, netip.MustParsePrefix(t))
	}
	return out
}

// IsLocalAddr reports whether ip is on the local network (the port is not looked at). An IPv4-mapped address is judged as
// the IPv4 address, a zone is ignored.
func IsLocalAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	in := false
	for _, p := range localPrefixes {
		if p.Contains(ip) {
			in = true
			break
		}
	}
	if !in {
		return false
	}
	for _, p := range excludedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// LocalLiteral reports whether a destination is a local-network IP literal: no host name (a name is resolved somewhere, and
// where it ends up is the rules' business), not port 53, and an address for which isLocal says yes (IsLocalAddr, or a
// stricter function of a caller that also excludes an address range of its own).
func LocalLiteral(host string, ip netip.Addr, port uint16, isLocal func(netip.Addr) bool) bool {
	return host == "" && port != LocalNetworkDNSPort && isLocal != nil && isLocal(ip)
}
