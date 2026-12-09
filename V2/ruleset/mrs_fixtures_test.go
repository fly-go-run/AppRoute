package ruleset

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The mrs fixtures are made at run time: a text list is loaded by the text reader, written out by the test-only encoder
// (encodeMRS in helpers_test.go) and read back by the mrs reader under test. No binary file is committed, so no third-party
// data file sits in the tree. The encoder follows the layout documented in mrs.go; it was checked once, before the files of
// MetaCubeX/meta-rules-dat that earlier tests used were removed, by decoding those five files and encoding them again: all five
// came back byte for byte (after zstd), for domain sets with the `+.` pairs and for IPv4 and IPv6 range sets.
//
// The lists below are the data of the bundled snapshot (TransparentProxy/RuleSets, see THIRD_PARTY.md "approute-rules"):
// domain names from v2fly/domain-list-community (MIT), the IANA special-purpose address blocks and Telegram's published
// address list. They are copied in so the assertions do not move when the snapshot is refreshed.

const (
	telegramDomains = `+.cdn-telegram.org +.comments.app +.contest.com +.fragment.com +.graph.org +.quiz.directory +.t.me
+.tdesktop.com +.telega.one +.telegra.ph +.telegram-cdn.org +.telegram.dog +.telegram.me +.telegram.org +.telegram.space
+.telesco.pe +.tg.dev +.ton.org +.toncenter.com +.tx.me +.usercontent.dev`
	// A mix of the plus form and plain names: netflix.com.edgesuite.net is an exact entry.
	netflixDomains = `+.fast.com +.netflix.ca +.netflix.com +.netflix.net +.nflximg.net +.nflxso.net netflix.com.edgesuite.net`
	privateDomains = `+.10.in-addr.arpa +.16.172.in-addr.arpa +.168.192.in-addr.arpa +.home.arpa +.internal +.lan +.local
+.localhost +.test +.ts.net miwifi.com www.miwifi.com router.asus.com`
	privateCIDR = `0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 ::/127 fc00::/7 fe80::/10 ff00::/8`
	telegramCIDR = `91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22 149.154.160.0/20 185.76.151.0/24
2001:67c:4e8::/48 2001:b28:f23c::/47 2001:b28:f23f::/48 2a0a:f280::/32`
)

// mrsFixture writes the entries (space or newline separated) through the text reader and the test encoder, and returns the mrs
// bytes.
func mrsFixture(t *testing.T, entries string, b Behavior) []byte {
	t.Helper()
	return encodeMRS(t, mustLoad(t, strings.Join(strings.Fields(entries), "\n"), b, Text))
}

func loadFixture(t *testing.T, entries string, b Behavior) Set {
	t.Helper()
	s, err := Load(mrsFixture(t, entries, b), b, MRS, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMRSFixtures(t *testing.T) {
	tg := loadFixture(t, telegramDomains, Domain)
	if tg.Count() != 21 {
		t.Errorf("count %d", tg.Count())
	}
	for d, want := range map[string]bool{"t.me": true, "a.t.me": true, "telegram.org": true, "web.telegram.org": true, "TELEGRAM.org": true,
		"cdn-telegram.org": true, "example.com": false, "telegram.org.example.com": false, "me": false, "xt.me": false} {
		if got := matchDomain(tg, d); got != want {
			t.Errorf("telegram %q: %v", d, got)
		}
	}
	nf := loadFixture(t, netflixDomains, Domain)
	if nf.Count() != 7 {
		t.Errorf("netflix count %d", nf.Count())
	}
	// An entry written without the plus form matches the name itself only.
	for d, want := range map[string]bool{"netflix.com": true, "www.netflix.com": true, "netflix.com.edgesuite.net": true,
		"a.netflix.com.edgesuite.net": false, "edgesuite.net": false, "fast.com": true, "xfast.com": false} {
		if got := matchDomain(nf, d); got != want {
			t.Errorf("netflix %q: %v", d, got)
		}
	}
	pr := loadFixture(t, privateDomains, Domain)
	for d, want := range map[string]bool{"localhost": true, "x.local": true, "a.b.lan": true, "router.asus.com": true,
		"www.miwifi.com": true, "miwifi.com": true, "a.miwifi.com": false, "miwifi.com.cn": false, "4.3.2.1.in-addr.arpa": false,
		"10.in-addr.arpa": true, "1.10.in-addr.arpa": true, "1.168.192.in-addr.arpa": true, "my.node.ts.net": true} {
		if got := matchDomain(pr, d); got != want {
			t.Errorf("private %q: %v", d, got)
		}
	}

	ip := loadFixture(t, privateCIDR, IPCIDR)
	for a, want := range map[string]bool{"10.1.2.3": true, "192.168.0.1": true, "172.16.0.1": true, "172.32.0.1": false, "127.0.0.1": true,
		"8.8.8.8": false, "fe80::1": true, "fd00::1": true, "2606:4700::1111": false, "224.0.0.1": true, "100.64.0.1": true, "255.255.255.255": true} {
		if got := matchIP(ip, a); got != want {
			t.Errorf("private ip %s: %v", a, got)
		}
	}
	tgip := loadFixture(t, telegramCIDR, IPCIDR)
	for a, want := range map[string]bool{"149.154.167.1": true, "149.154.176.1": false, "8.8.8.8": false, "91.108.5.9": true, "91.108.12.1": true,
		"2001:67c:4e8::1": true, "2001:67c:4e9::1": false, "2a0a:f280:1::1": true, "2001:b28:f23d::1": true} {
		if got := matchIP(tgip, a); got != want {
			t.Errorf("telegram ip %s: %v", a, got)
		}
	}

	// A set read as the other kind is refused.
	if _, err := Load(mrsFixture(t, privateCIDR, IPCIDR), Domain, MRS, Options{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("ip file as domain: %v", err)
	}
	if _, err := Load(mrsFixture(t, telegramDomains, Domain), IPCIDR, MRS, Options{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("domain file as ip: %v", err)
	}
}

// Every bundled text set goes through the mrs layout and comes back with the same entries, whatever the snapshot holds today.
func TestMRSRoundTripOfBundledSets(t *testing.T) {
	files, err := filepath.Glob("../../TransparentProxy/RuleSets/geo*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no bundled sets found: %v", err)
	}
	for _, f := range files {
		name := filepath.Base(f)
		b := Domain
		if strings.HasPrefix(name, "geoip-") {
			b = IPCIDR
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := mustLoad(t, string(raw), b, Text)
		bin, err := Load(encodeMRS(t, text), b, MRS, Options{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bin.Count() != text.Count() {
			t.Errorf("%s: count %d, text %d", name, bin.Count(), text.Count())
		}
		switch ts := text.(type) {
		case *domainTrie:
			a, c := ts.keys(), bin.(*domainTrie).keys()
			sort.Strings(a)
			sort.Strings(c)
			if !reflect.DeepEqual(a, c) {
				t.Errorf("%s: keys differ (%d, %d)", name, len(a), len(c))
			}
		case *cidrSet:
			bs := bin.(*cidrSet)
			if !reflect.DeepEqual(ts.v4, bs.v4) || !reflect.DeepEqual(ts.v6, bs.v6) {
				t.Errorf("%s: ranges differ", name)
			}
		}
	}
}
