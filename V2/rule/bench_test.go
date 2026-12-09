package rule

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// mapSet is a domain set held in a hash table, asked by suffix: about what a real domain set costs.
type mapSet map[string]struct{}

func (s mapSet) Match(m *Meta) bool {
	for tail := m.Domain; ; {
		if _, ok := s[tail]; ok {
			return true
		}
		k := strings.IndexByte(tail, '.')
		if k < 0 {
			return false
		}
		tail = tail[k+1:]
	}
}

// benchText is the rules a core runs with: the local-network and intranet blocks, 50 app policies, the captive and
// system blocks, 200 custom rules and the default rules.
func benchText() (string, setMap) {
	var b strings.Builder
	for _, l := range []string{
		"AND,((IP-CIDR,10.0.0.0/8,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR,172.16.0.0/12,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR,192.168.0.0/16,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR,169.254.0.0/16,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR,224.0.0.0/4,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR,255.255.255.255/32,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR6,fe80::/10,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR6,fc00::/7,no-resolve),(NOT,((IP-CIDR6,fd7a:115c:a1e0::/48,no-resolve))),(NOT,((DST-PORT,53)))),DIRECT",
		"AND,((IP-CIDR6,ff00::/8,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	} {
		b.WriteString(l + "\n")
	}
	for _, s := range []string{"local", "lan", "internal", "corp.example", "home.arpa"} {
		fmt.Fprintf(&b, "AND,((DOMAIN-SUFFIX,%s),(IN-NAME,approute)),DIRECT\n", s)
	}
	for i := 0; i < 50; i++ {
		if i%2 == 0 {
			fmt.Fprintf(&b, "IN-USER,com.vendor%d.app,G%d\n", i, i%3)
		} else {
			fmt.Fprintf(&b, "PROCESS-PATH,/Applications/App%d.app/Contents/MacOS/App%d,G%d\n", i, i, i%3)
		}
	}
	for _, h := range []string{"captive.apple.com", "detectportal.firefox.com", "www.msftconnecttest.com", "connectivitycheck.gstatic.com"} {
		fmt.Fprintf(&b, "DOMAIN,%s,DIRECT\n", h)
	}
	for _, s := range []string{"push.apple.com", "time.apple.com", "swscan.apple.com", "gs-loc.apple.com"} {
		fmt.Fprintf(&b, "DOMAIN-SUFFIX,%s,DIRECT\n", s)
	}
	b.WriteString("PROCESS-PATH,/usr/libexec/apsd,DIRECT\nPROCESS-PATH,/usr/libexec/locationd,DIRECT\n")
	for i := 0; i < 200; i++ {
		switch i % 8 {
		case 0, 1, 2:
			fmt.Fprintf(&b, "DOMAIN-SUFFIX,custom%d.example%d.com,G%d\n", i, i%40, i%3)
		case 3:
			fmt.Fprintf(&b, "DOMAIN,custom%d.example.com,G%d\n", i, i%3)
		case 4:
			fmt.Fprintf(&b, "DOMAIN-KEYWORD,kw%d,G%d\n", i, i%3)
		case 5:
			fmt.Fprintf(&b, "IP-CIDR,%d.%d.0.0/16,G%d,no-resolve\n", 20+i%200, i%256, i%3)
		case 6:
			fmt.Fprintf(&b, "IP-CIDR,%d.%d.%d.0/24,G%d\n", 20+i%200, i%256, i%250, i%3)
		default:
			fmt.Fprintf(&b, "AND,((DOMAIN-SUFFIX,and%d.example.com),(DST-PORT,%d)),G%d\n", i, 400+i%100, i%3)
		}
	}
	sets := setMap{}
	names := []string{"geosite-private", "geosite-ai-cn", "geosite-ai", "geosite-youtube", "geosite-netflix", "geosite-disney", "geosite-hbo",
		"geosite-spotify", "geosite-telegram", "geosite-google", "geosite-github", "geosite-microsoft", "geosite-apple", "geosite-global", "geosite-cn"}
	for _, n := range names {
		set := mapSet{}
		for i := 0; i < 2000; i++ {
			set[fmt.Sprintf("%s-%d.example", n, i)] = struct{}{}
		}
		set["baidu.com"] = struct{}{}
		if n != "geosite-cn" {
			delete(set, "baidu.com")
		}
		sets[n] = set
		fmt.Fprintf(&b, "RULE-SET,%s,G0\n", n)
	}
	for _, n := range []string{"geoip-private", "geoip-telegram", "geoip-google", "geoip-cn"} {
		sets[n] = addrSet{netip.MustParsePrefix("114.114.0.0/16")}
		extra := ",no-resolve"
		if n == "geoip-cn" {
			extra = ""
		}
		fmt.Fprintf(&b, "RULE-SET,%s,G0%s\n", n, extra)
	}
	b.WriteString("MATCH,G0\n")
	return b.String(), sets
}

func BenchmarkNext(b *testing.B) {
	text, sets := benchText()
	m := compile(b, text, sets)
	b.Logf("%+v", m.Stats())
	resolve := func() netip.Addr { return netip.MustParseAddr("93.184.216.34") }
	cases := []struct {
		name string
		meta Meta
	}{
		{"app policy", Meta{Domain: "www.example.org", InUser: "com.vendor24.app", InName: "approute", Network: TCP, DstPort: 443}},
		{"system block", Meta{Domain: "push.apple.com", InName: "approute", Network: TCP, DstPort: 443}},
		{"custom suffix", Meta{Domain: "www.custom16.example16.com", Network: TCP, DstPort: 443}},
		{"service set", Meta{Domain: "x.geosite-youtube-5.example", Network: TCP, DstPort: 443}},
		{"geosite-cn (late)", Meta{Domain: "www.baidu.com", Network: TCP, DstPort: 443}},
		{"falls to MATCH (domain)", Meta{Domain: "unmatched-site-12345.org", Network: TCP, DstPort: 443}},
		{"IP literal", Meta{DstIP: netip.MustParseAddr("93.184.216.34"), Network: TCP, DstPort: 443}},
		{"local network", Meta{DstIP: netip.MustParseAddr("192.168.1.5"), Network: TCP, DstPort: 443}},
		{"UDP domain", Meta{Domain: "unmatched-site-12345.org", Network: UDP, DstPort: 3478}},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			meta := c.meta
			meta.Resolve = resolve
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				meta.Reset()
				meta.DstIP = c.meta.DstIP
				if m.Next(&meta, 0) < 0 {
					b.Fatal("no match")
				}
			}
		})
	}
}

// BenchmarkRegexRules is the ordinary regular-expression path: a domain rule that matches and one that does not, and a
// process-name rule.
func BenchmarkRegexRules(b *testing.B) {
	m := compile(b, "DOMAIN-REGEX,^cdn[0-9]{1,2}\\.(x|y)\\.com$,G\nPROCESS-NAME-REGEX,^(Google Chrome|Safari|Firefox).*$,G\nMATCH,G\n", nil)
	cases := []struct {
		name string
		meta Meta
		want int
	}{
		{"domain hit", Meta{Domain: "cdn12.x.com", Network: TCP}, 0},
		{"domain miss", Meta{Domain: "www.some-long-name.example.org", Network: TCP}, 2},
		{"process hit", Meta{Domain: "z.example", Process: "Google Chrome Helper", Network: TCP}, 1},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			meta := c.meta
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				meta.Reset()
				if m.Next(&meta, 0) != c.want {
					b.Fatal("wrong rule")
				}
			}
		})
	}
}
