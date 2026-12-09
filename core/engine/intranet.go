package engine

import (
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"

	"golang.org/x/net/idna"
)

// Office intranet names (IN1, docs/specs/IN1-intranet-and-split-dns.md). Two sets, both matched on a label boundary:
//
//   - the intranet suffixes (built-in habitual ones plus the profile's intranetDomains) drive the built-in 内网域名 rules,
//     the address hint of an intranet DIRECT dial and the DNS forwarding of non-strict queries;
//   - the split-DNS zones (the match domains of the network's supplemental resolvers, set at runtime by the extension)
//     drive the DNS forwarding only. A zone is a resolver selector, never a routing grant.

// Header and footer of the built-in block in the rules text (App/Logic/BuiltinDirect.swift mirrors them).
const (
	IntranetHeader = "# 内网域名（由 AppRoute 内置）"
	IntranetFooter = "# 内网域名结束"
)

// StrictInName is the inbound name of a strict flow. A non-strict flow keeps "approute": the built-in 内网域名 rules match
// only that, so a strict flow skips them and follows its own policy (a public site under a broad suffix still works
// through the node instead of being refused at DIRECT).
const (
	flowInName       = "approute"
	flowInNameStrict = "approute-strict"
)

func inNameFor(strict bool) string {
	if strict {
		return flowInNameStrict
	}
	return flowInName
}

// builtinIntranetSuffixes are habitual internal suffixes that public DNS does not answer. Only `internal` is reserved by
// ICANN for private use; the rest are common practice. `local`, `home.arpa` and single-label names are LocalName's.
var builtinIntranetSuffixes = []string{"corp", "home", "internal", "intranet", "lan", "localdomain"}

// BuiltinIntranetSuffixes is the built-in list (a copy).
func BuiltinIntranetSuffixes() []string { return append([]string(nil), builtinIntranetSuffixes...) }

// idnaProfile is the lookup profile without the hostname-character check: an underscore is no valid hostname character, but
// office zones use it (`_msdcs.corp`), and the labels are checked below.
var idnaProfile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(false))

// Errors of NormalizeIntranetDomain; they never carry the input.
var (
	ErrIntranetEmpty     = errors.New("empty domain")
	ErrIntranetAddress   = errors.New("an address, not a domain")
	ErrIntranetSyntax    = errors.New("scheme, port, path or wildcard in a domain")
	ErrIntranetLabel     = errors.New("invalid label")
	ErrIntranetTooLong   = errors.New("domain too long")
	ErrIntranetDuplicate = errors.New("duplicate domain")
)

// NormalizeIntranetDomain returns the stored form of an intranet suffix: lowercased, IDNA ASCII, without a trailing dot
// and without a leading "*." or ".". An IP literal, a scheme, port or path, a wildcard elsewhere, an empty label or a name
// over 253 characters is refused.
func NormalizeIntranetDomain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", ErrIntranetEmpty
	}
	if strings.ContainsAny(s, "/:?#@*\\ \t") {
		if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			return "", ErrIntranetAddress
		}
		return "", ErrIntranetSyntax
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", ErrIntranetAddress
	}
	ascii, err := idnaProfile.ToASCII(s)
	if err != nil {
		return "", ErrIntranetLabel
	}
	if len(ascii) > 253 {
		return "", ErrIntranetTooLong
	}
	allNumeric := true
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrIntranetLabel
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return "", ErrIntranetLabel
			}
			if r < '0' || r > '9' {
				allNumeric = false
			}
		}
	}
	if allNumeric { // "10.1" and the like: an address in disguise
		return "", ErrIntranetAddress
	}
	return ascii, nil
}

// normalizeIntranetList normalises a list from the profile: invalid entries are an error (never quoted), duplicates and
// built-in suffixes are dropped silently (the app refuses them in its sheet; here they are harmless).
func normalizeIntranetList(list []string) ([]string, error) {
	seen := map[string]bool{}
	for _, b := range builtinIntranetSuffixes {
		seen[b] = true
	}
	var out []string
	for _, s := range list {
		n, err := NormalizeIntranetDomain(s)
		if err != nil {
			return nil, err
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}

// intranetRules renders the built-in block's rules for the effective suffixes (built-in first, then the user's).
func intranetRules(user []string) []string {
	var rules []string
	for _, s := range append(BuiltinIntranetSuffixes(), user...) {
		rules = append(rules, "AND,((DOMAIN-SUFFIX,"+s+"),(IN-NAME,"+flowInName+")),DIRECT")
	}
	return rules
}

// hasDomainSuffix reports whether name is suffix or a subdomain of it. Both lower-case, without a trailing dot.
func hasDomainSuffix(name, suffix string) bool {
	if name == suffix {
		return true
	}
	return len(name) > len(suffix) && strings.HasSuffix(name, suffix) && name[len(name)-len(suffix)-1] == '.'
}

// ruleHost is the host name as rules see it: lower case and without a trailing dot (names are case-insensitive, while
// domain rules compare canonical lower-case bytes).
func ruleHost(host string) string { return cleanName(host) }

func cleanName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func matchesAny(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if hasDomainSuffix(name, s) {
			return true
		}
	}
	return false
}

// The sets in effect. The suffixes are published with the rules (one profile commit), the zones by the extension.
var (
	intranetUser atomic.Pointer[[]string]
	splitZones   atomic.Pointer[[]string]
)

func setIntranetUser(list []string) {
	cp := append([]string(nil), list...)
	intranetUser.Store(&cp)
}

// IsIntranetName: host is under a built-in or user intranet suffix.
func IsIntranetName(host string) bool {
	name := cleanName(host)
	if name == "" {
		return false
	}
	if matchesAny(name, builtinIntranetSuffixes) {
		return true
	}
	if u := intranetUser.Load(); u != nil {
		return matchesAny(name, *u)
	}
	return false
}

// isSplitZoneName: name is under a split-DNS zone the extension reported.
func isSplitZoneName(name string) bool {
	z := splitZones.Load()
	return z != nil && matchesAny(cleanName(name), *z)
}

// SetSplitDNSZones replaces the split-DNS zones (the match domains of the network's supplemental resolvers). Cheap and safe
// at any time, also before a core starts: the extension replays it before every start. Reverse zones, "local" and empty
// entries are dropped, the rest normalised; a zone that does not normalise is ignored. Returns whether the set changed.
func SetSplitDNSZones(zones []string) bool {
	var clean []string
	seen := map[string]bool{}
	for _, z := range zones {
		n := cleanName(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(z), "*."), "."))
		if n == "" || n == "local" || strings.HasSuffix(n, ".in-addr.arpa") || strings.HasSuffix(n, ".ip6.arpa") || n == "in-addr.arpa" || n == "ip6.arpa" {
			continue
		}
		if norm, err := idnaProfile.ToASCII(n); err == nil {
			n = norm
		} else {
			continue
		}
		if !seen[n] {
			seen[n] = true
			clean = append(clean, n)
		}
	}
	sort.Strings(clean)
	old := splitZones.Load()
	splitZones.Store(&clean)
	if old == nil {
		return len(clean) > 0
	}
	if len(*old) != len(clean) {
		return true
	}
	for i := range clean {
		if (*old)[i] != clean[i] {
			return true
		}
	}
	return false
}

// forwardsDNS: a non-strict query for this name goes to the resolver the querier chose (an intranet suffix or a split zone).
func forwardsDNS(name string) bool {
	return IsIntranetName(name) || isSplitZoneName(name)
}

// ---- the address hint of an intranet DIRECT dial (patch 29) ----

// systemAddrFor validates the address the extension passed with a hostname flow (the one macOS resolved) and returns it
// for the metadata, or the zero Addr. It is a hint only DIRECT uses: the one address of an intranet name, a candidate
// beside the direct resolver's answer for any other name (A1).
func systemAddrFor(hint string) netip.Addr {
	if hint == "" {
		return netip.Addr{}
	}
	host, zone := splitZone(hint)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return netip.Addr{}
	}
	if z := linkLocalZone(ip, zone); z != "" {
		ip = ip.WithZone(z)
	}
	return ip
}

// syntheticAddr: AppRoute's fake-IP range and 198.18.0.0/15 (the benchmark range Shadowrocket and Surge use for fake IPs)
// never hold a real intranet host.
func syntheticAddr(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if benchmarkRange.Contains(ip) {
		return true
	}
	if r := fakeRangePrefix(); r.IsValid() && r.Contains(ip) {
		return true
	}
	return false
}

var benchmarkRange = netip.MustParsePrefix("198.18.0.0/15")

// fakeRangePrefix is the configured fake-IP range (enhanced mode), or the zero prefix.
func fakeRangePrefix() netip.Prefix {
	if p := enhancedFakePrefix.Load(); p != nil {
		return *p
	}
	return defaultFakePrefix
}

// intranetDialAddr is the hook DIRECT calls (direct.go): the address to dial instead of resolving host, only for an
// intranet name or a name in a split-DNS zone (a VPN's or NAC client's resolver knows it, the primary ones do not) and a
// real, non-synthetic hint.
func intranetDialAddr(host string, hint netip.Addr) (netip.Addr, bool) {
	if !hint.IsValid() || hint.IsUnspecified() || syntheticAddr(hint) || !(IsIntranetName(host) || isSplitZoneName(host)) {
		return netip.Addr{}, false
	}
	return hint, true
}
