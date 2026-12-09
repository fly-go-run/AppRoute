package tailscale

import (
	"net/netip"
	"strings"
	"testing"
)

func TestInTailnetRanges(t *testing.T) {
	for addr, want := range map[string]bool{
		"100.64.0.0":             true,
		"100.100.100.100":        true,
		"100.127.255.255":        true,
		"100.63.255.255":         false,
		"100.128.0.0":            false,
		"10.0.0.1":               false,
		"127.0.0.1":              false,
		"8.8.8.8":                false,
		"fd7a:115c:a1e0::1":      true,
		"fd7a:115c:a1e0:ab12::7": true,
		"fd7a:115c:a1e1::1":      false,
		"fd7a:115c:a1df::1":      false,
		"::1":                    false,
		"fe80::1":                false,
		"fe80::1%en0":            false,
		"::ffff:100.64.0.1":      true, // 4in6 of a tailnet address
		"::ffff:8.8.8.8":         false,
		"2001:4860:4860::8888":   false,
		"fd7a:115c:a1e0:1::%lo0": false,
	} {
		if got := inTailnet(netip.MustParseAddr(addr)); got != want {
			t.Errorf("inTailnet(%s) = %v, want %v", addr, got, want)
		}
	}
	if inTailnet(netip.Addr{}) {
		t.Error("the zero address is in the tailnet")
	}
}

func TestPlainName(t *testing.T) {
	for name, want := range map[string]bool{
		"nas.tail1234.ts.net":      true,
		"a-b_c.d.e":                true,
		"nas":                      false, // one label
		"":                         false,
		".tail.ts.net":             false,
		"a..b":                     false,
		"nas.tail.ts.net/x":        false,
		"nas.tail.ts.net:80":       false,
		"nas tail.ts.net":          false,
		"nas.tail.ts.net\x00.evil": false,
		"NAS.tail.ts.net":          false, // callers lower-case first
		strings.Repeat("a", 254):   false,
	} {
		if got := plainName(name); got != want {
			t.Errorf("plainName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	key := "tskey-auth-kABCDEF123-0123456789abcdef"
	cases := map[string]string{
		"go to: https://login.tailscale.com/a/1a2b3c4d5e6f":                "go to: [redacted-url]",
		"register with " + key + " now":                                    "register with [redacted] now",
		"control http://127.0.0.1:5000 ok":                                 "control http://127.0.0.1:5000 ok",
		"url https://controlplane.tailscale.com/machine/abc?k=v end":       "url [redacted-url] end",
		"query https://example.com?token=abc end":                          "query [redacted-url] end",
		"to (https://login.tailscale.com/a/x) and https://x.example/a/y.":  "to ([redacted-url] and [redacted-url]", // trailing punctuation goes with the URL: over-redaction is the safe side,
		"key privkey:0011223344556677889900112233445566778899001122334455": "key [redacted]",
		"nothing secret here":                                              "nothing secret here",
	}
	for in, want := range cases {
		if got := Redact(in, ""); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
	// The given key is removed even when it does not look like a tskey.
	if got := Redact("the key is s3cr3t-value here", "s3cr3t-value"); strings.Contains(got, "s3cr3t") {
		t.Errorf("auth key survived: %q", got)
	}
}

func TestPeerSetHasUnmaps(t *testing.T) {
	s := &peerSet{addrs: map[netip.Addr]struct{}{netip.MustParseAddr("100.64.0.9"): {}}}
	if !s.has(netip.MustParseAddr("::ffff:100.64.0.9")) || s.has(netip.MustParseAddr("100.64.0.10")) {
		t.Error("peerSet.has")
	}
	var nilSet *peerSet
	if nilSet.has(netip.MustParseAddr("100.64.0.9")) {
		t.Error("a nil set knows an address")
	}
}
