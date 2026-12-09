package rule

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type setMap map[string]Set

func (s setMap) Lookup(name string) (Set, bool) { v, ok := s[name]; return v, ok }

// domainSet matches a name exactly or as a suffix.
type domainSet []string

func (d domainSet) Match(m *Meta) bool {
	for _, s := range d {
		if m.Domain == s || strings.HasSuffix(m.Domain, "."+s) {
			return true
		}
	}
	return false
}

// addrSet matches addresses in prefixes and asks for the lookup first, as a real address set does.
type addrSet []netip.Prefix

func (a addrSet) Match(m *Meta) bool {
	m.ResolveIP()
	for _, p := range a {
		if m.DstIP.IsValid() && p.Contains(m.DstIP) {
			return true
		}
	}
	return false
}

func compile(t testing.TB, text string, sets Sets) *Matcher {
	t.Helper()
	m, err := Compile(text, sets)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return m
}

// first is the index of the first rule that matches, or -1.
func first(m *Matcher, meta *Meta) int { return m.Next(meta, 0) }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestEveryTypeMatchesAndMisses(t *testing.T) {
	cases := []struct {
		rule    string
		yes, no Meta
	}{
		{rule: "DOMAIN,example.com", yes: Meta{Domain: "example.com"}, no: Meta{Domain: "www.example.com"}},
		{rule: "DOMAIN,Example.COM", yes: Meta{Domain: "example.com"}, no: Meta{Domain: "Example.COM"}}, // the rule is lower-cased, the name is not
		{rule: "DOMAIN-SUFFIX,example.com", yes: Meta{Domain: "a.b.example.com"}, no: Meta{Domain: "badexample.com"}},
		{rule: "DOMAIN-SUFFIX,example.com", yes: Meta{Domain: "example.com"}, no: Meta{Domain: "example.com.cn"}},
		{rule: "DOMAIN-KEYWORD,Track", yes: Meta{Domain: "a.track.net"}, no: Meta{Domain: "a.trac.net"}},
		{rule: `DOMAIN-REGEX,^cdn[0-9]{1,2}\.x\.com$`, yes: Meta{Domain: "cdn12.x.com"}, no: Meta{Domain: "cdn123.x.com"}},
		{rule: `DOMAIN-REGEX,^CDN\d\.x\.com$`, yes: Meta{Domain: "cdn1.x.com"}, no: Meta{Domain: "cdn.x.com"}},
		{rule: "DOMAIN-WILDCARD,*.x.com", yes: Meta{Domain: "a.b.x.com"}, no: Meta{Domain: "x.com"}},
		{rule: "DOMAIN-WILDCARD,w?w.x.com", yes: Meta{Domain: "www.x.com"}, no: Meta{Domain: "ww.x.com"}},
		{rule: "IP-CIDR,10.0.0.0/8|no-resolve", yes: Meta{DstIP: addr("10.2.3.4")}, no: Meta{DstIP: addr("11.0.0.1")}},
		{rule: "IP-CIDR6,fe80::/10|no-resolve", yes: Meta{DstIP: addr("fe80::1")}, no: Meta{DstIP: addr("fec0::1")}},
		{rule: "IP-CIDR,10.0.0.0/8|no-resolve", yes: Meta{DstIP: addr("10.0.0.1")}, no: Meta{DstIP: addr("::ffff:10.0.0.1")}},
		{rule: "IP-CIDR,3.3.3.0/24|src", yes: Meta{SrcIP: addr("3.3.3.4")}, no: Meta{DstIP: addr("3.3.3.4")}},
		{rule: "SRC-IP-CIDR,3.3.3.0/24", yes: Meta{SrcIP: addr("3.3.3.4")}, no: Meta{SrcIP: addr("3.3.4.4")}},
		{rule: "IP-SUFFIX,0.0.0.7/8|no-resolve", yes: Meta{DstIP: addr("9.9.9.7")}, no: Meta{DstIP: addr("9.9.9.8")}},
		{rule: "IP-SUFFIX,0.0.1.2/12|no-resolve", yes: Meta{DstIP: addr("9.9.241.2")}, no: Meta{DstIP: addr("9.9.18.2")}},
		{rule: "IP-SUFFIX,::1/16|no-resolve", yes: Meta{DstIP: addr("2001:db8::1")}, no: Meta{DstIP: addr("2001:db8::2")}},
		{rule: "IP-SUFFIX,0.0.0.7/8|no-resolve", yes: Meta{DstIP: addr("9.9.9.7")}, no: Meta{DstIP: addr("::7")}},
		{rule: "SRC-IP-SUFFIX,0.0.0.7/8", yes: Meta{SrcIP: addr("9.9.9.7")}, no: Meta{DstIP: addr("9.9.9.7")}},
		{rule: "DST-PORT,80/443", yes: Meta{DstPort: 443}, no: Meta{DstPort: 8080}},
		{rule: "DST-PORT,8000-8100", yes: Meta{DstPort: 8100}, no: Meta{DstPort: 8101}},
		{rule: "DST-PORT,8100-8000/22", yes: Meta{DstPort: 8050}, no: Meta{DstPort: 23}},
		{rule: "SRC-PORT,50000-60000", yes: Meta{SrcPort: 50000}, no: Meta{DstPort: 50000}},
		{rule: "IN-PORT,7890", yes: Meta{InPort: 7890}, no: Meta{InPort: 7891}},
		{rule: "IN-TYPE,HTTP/SOCKS", yes: Meta{InType: "SOCKS5"}, no: Meta{InType: "TUNNEL"}},
		{rule: "IN-TYPE,tunnel", yes: Meta{InType: "TUNNEL"}, no: Meta{InType: "HTTP"}},
		{rule: "IN-USER,com.a.b/com.c.d", yes: Meta{InUser: "com.c.d"}, no: Meta{InUser: "Com.C.D"}},
		{rule: "IN-NAME,approute", yes: Meta{InName: "approute"}, no: Meta{InName: "approute-strict"}},
		{rule: "PROCESS-NAME,Curl", yes: Meta{Process: "cURL"}, no: Meta{Process: "curl2"}},
		{rule: "PROCESS-PATH,/usr/bin/curl", yes: Meta{ProcessPath: "/USR/bin/curl"}, no: Meta{ProcessPath: "/usr/bin/curl2"}},
		{rule: "PROCESS-NAME-REGEX,^fire(fox)?$", yes: Meta{Process: "Firefox"}, no: Meta{Process: "firefoxy"}},
		{rule: "PROCESS-PATH-REGEX,^/Applications/.*Chrome", yes: Meta{ProcessPath: "/applications/Google Chrome.app"}, no: Meta{ProcessPath: "/usr/Chrome"}},
		{rule: "PROCESS-NAME-WILDCARD,Fire*", yes: Meta{Process: "FIREFOX"}, no: Meta{Process: "xfire"}},
		{rule: "PROCESS-PATH-WILDCARD,/usr/*/node", yes: Meta{ProcessPath: "/usr/local/node"}, no: Meta{ProcessPath: "/opt/node"}},
		{rule: "NETWORK,udp", yes: Meta{Network: UDP}, no: Meta{Network: TCP}},
		{rule: "NETWORK,TCP", yes: Meta{Network: TCP}, no: Meta{Network: UDP}},
		{rule: "RULE-SET,sd", yes: Meta{Domain: "a.set.example"}, no: Meta{Domain: "other.example"}},
		{rule: "AND,((DOMAIN-SUFFIX,x.com),(DST-PORT,443)),", yes: Meta{Domain: "a.x.com", DstPort: 443}, no: Meta{Domain: "a.x.com", DstPort: 80}},
		{rule: "OR,((DOMAIN,a.com),(DST-PORT,22)),", yes: Meta{Domain: "b.com", DstPort: 22}, no: Meta{Domain: "b.com", DstPort: 23}},
		{rule: "NOT,((DOMAIN,a.com)),", yes: Meta{Domain: "b.com"}, no: Meta{Domain: "a.com"}},
		{rule: "AND,((NETWORK,UDP),(NOT,((DST-PORT,53))),(OR,((DOMAIN,a.com),(IN-USER,u)))),", yes: Meta{Network: UDP, DstPort: 443, InUser: "u"}, no: Meta{Network: UDP, DstPort: 53, InUser: "u"}},
	}
	for _, c := range cases {
		line := c.rule
		switch {
		case strings.Contains(line, "|"):
			line = strings.Replace(line, "|", ",T,", 1)
		case strings.HasSuffix(line, ","):
			line += "T"
		default:
			line += ",T"
		}
		m := compile(t, line+"\nMATCH,Z", setMap{"sd": domainSet{"set.example"}})
		y, n := c.yes, c.no
		if got := first(m, &y); got != 0 {
			t.Errorf("%s should match %+v, got rule %d", c.rule, c.yes, got)
		}
		if got := first(m, &n); got != 1 {
			t.Errorf("%s should not match %+v, got rule %d", c.rule, c.no, got)
		}
	}
}

func TestParse(t *testing.T) {
	text := "# comment\r\n\r\nDOMAIN-SUFFIX, a.com ,G\r\nIP-CIDR,1.0.0.0/8,G,no-resolve\nIP-CIDR,2.0.0.0/8,G,src\n" +
		"DOMAIN-REGEX,^a{1,3},b$,G\nAND,((IP-CIDR,1.0.0.0/8,no-resolve),(NOT,((DST-PORT,53)))),G\nRULE-SET,s,G,no-resolve\nMATCH,G\n"
	rules, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 7 {
		t.Fatalf("%d rules", len(rules))
	}
	if r := rules[0]; r.Type != "DOMAIN-SUFFIX" || r.Payload != "a.com" || r.Target != "G" || r.Line != 3 {
		t.Errorf("rule 0 = %+v", r)
	}
	if r := rules[1]; !r.NoResolve || r.Src {
		t.Errorf("no-resolve = %+v", r)
	}
	if r := rules[2]; !r.Src || !r.NoResolve {
		t.Errorf("src implies no-resolve: %+v", r)
	}
	if r := rules[3]; r.Payload != "^a{1,3},b$" || r.Target != "G" {
		t.Errorf("a regular expression keeps its comma: %+v", r)
	}
	if r := rules[4]; r.Type != "AND" || len(r.Children) != 2 || r.Children[1].Type != "NOT" || r.Children[1].Children[0].Type != "DST-PORT" || r.Target != "G" {
		t.Errorf("logic rule = %+v", r)
	}
	if r := rules[5]; !r.NoResolve || r.Payload != "s" {
		t.Errorf("rule set = %+v", r)
	}
	if r := rules[6]; r.Type != "MATCH" || r.Target != "G" || r.Payload != "" {
		t.Errorf("match = %+v", r)
	}
}

func TestParseErrorsNameTheLineAndNeverQuoteTheRule(t *testing.T) {
	cases := map[string]int{
		"UID,501,G":                     1,
		"DSCP,46,G":                     1,
		"GEOIP,CN,G":                    1,
		"SUB-RULE,x,G":                  1,
		"FOO,bar,G":                     1,
		"DOMAIN,secret-token,":          1,
		"DOMAIN":                        1,
		"MATCH":                         1,
		"DOMAIN,,G":                     1,
		"AND,((DOMAIN,a.com),G":         1,
		"AND,(),G":                      1,
		"NOT,((DOMAIN,a),(DOMAIN,b)),G": 1,
		"AND,((MATCH,G)),G":             1,
		"DST-PORT,99999,G":              1,
		"DST-PORT,*,G":                  1,
		"IP-CIDR,not-an-ip,G":           1,
		"IP-CIDR,1.2.3.4,G":             1,
		"DOMAIN-REGEX,(unclosed,G":      1,
		"NETWORK,icmp,G":                1,
		"IN-USER,a//b,G":                1,
		"RULE-SET,missing,G":            1,
		"DOMAIN-SUFFIX,a.com,G\n\n# c\nIP-CIDR,x,G": 4,
	}
	for text, line := range cases {
		_, err := Compile(text, setMap{})
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("%q: error %v", text, err)
			continue
		}
		if pe.Line != line {
			t.Errorf("%q: line %d, want %d", text, pe.Line, line)
		}
		for _, secret := range []string{"secret-token", "not-an-ip", "unclosed", "99999"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%q: the error quotes the rule: %v", text, err)
			}
		}
	}
}

func TestFirstMatchWinsAndFromSkips(t *testing.T) {
	text := `DOMAIN-SUFFIX,a.com,T1
DOMAIN-KEYWORD,a,T2
DST-PORT,443,T3
DOMAIN-SUFFIX,a.com,T4
MATCH,T5`
	m := compile(t, text, nil)
	meta := Meta{Domain: "x.a.com", DstPort: 443}
	var got []int
	for from := 0; ; {
		i := m.Next(&meta, from)
		if i < 0 {
			break
		}
		got = append(got, i)
		from = i + 1
	}
	if want := []int{0, 1, 2, 3, 4}; !equal(got, want) {
		t.Fatalf("matches %v, want %v", got, want)
	}
	if i := m.Next(&meta, 5); i != -1 {
		t.Errorf("from past the end = %d", i)
	}
	if i := m.Next(&meta, -3); i != 0 {
		t.Errorf("negative from = %d", i)
	}
	if i := m.Next(&Meta{Domain: "zz.org"}, 0); i != 4 {
		t.Errorf("only MATCH = %d", i)
	}
	if len(m.Rules()) != 5 || m.Rules()[4].Type != "MATCH" {
		t.Errorf("rules = %+v", m.Rules())
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// resolver counts and answers the lookups.
type resolver struct {
	calls int
	ip    netip.Addr
}

func (r *resolver) meta(domain string) *Meta {
	return &Meta{Domain: domain, Resolve: func() netip.Addr { r.calls++; return r.ip }}
}

func TestLazyResolve(t *testing.T) {
	text := `DOMAIN,early.com,T1
IP-CIDR,1.0.0.0/8,T2,no-resolve
IP-CIDR,2.0.0.0/8,T3
IP-CIDR,3.0.0.0/8,T4
IP-CIDR,4.0.0.0/8,T5,src
RULE-SET,as,T6
RULE-SET,as,T7,no-resolve
MATCH,T8`
	sets := setMap{"as": addrSet{netip.MustParsePrefix("9.0.0.0/8")}}
	m := compile(t, text, sets)

	t.Run("not needed when an earlier rule matches", func(t *testing.T) {
		r := &resolver{ip: addr("2.2.2.2")}
		meta := r.meta("early.com")
		if i := first(m, meta); i != 0 || r.calls != 0 {
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
	})
	t.Run("a no-resolve rule never looks up", func(t *testing.T) {
		r := &resolver{ip: addr("1.2.3.4")}
		m1 := compile(t, "IP-CIDR,1.0.0.0/8,T,no-resolve\nMATCH,U", nil)
		if i := first(m1, r.meta("x.com")); i != 1 || r.calls != 0 {
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
	})
	t.Run("once, and the address stays for the rules after", func(t *testing.T) {
		r := &resolver{ip: addr("3.3.3.3")}
		meta := r.meta("x.com")
		if i := first(m, meta); i != 3 || r.calls != 1 {
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
		if meta.DstIP != addr("3.3.3.3") {
			t.Fatalf("DstIP = %v", meta.DstIP)
		}
		if i := m.Next(meta, 4); i != 7 || r.calls != 1 { // the sets do not match 3.3.3.3
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
	})
	t.Run("a failed lookup is not repeated", func(t *testing.T) {
		r := &resolver{}
		meta := r.meta("x.com")
		for from := 0; ; {
			i := m.Next(meta, from)
			if i < 0 {
				break
			}
			from = i + 1
		}
		if r.calls != 1 {
			t.Fatalf("%d lookups", r.calls)
		}
	})
	t.Run("a connection that has an address is not looked up", func(t *testing.T) {
		r := &resolver{ip: addr("2.2.2.2")}
		meta := r.meta("x.com")
		meta.DstIP = addr("9.9.9.9")
		if i := first(m, meta); i != 5 || r.calls != 0 { // the address set
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
	})
	t.Run("a set under no-resolve cannot trigger it", func(t *testing.T) {
		r := &resolver{ip: addr("9.9.9.9")}
		m2 := compile(t, "RULE-SET,as,T1,no-resolve\nRULE-SET,as,T2\nMATCH,T3", sets)
		meta := r.meta("x.com")
		if i := first(m2, meta); i != 1 || r.calls != 1 {
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
	})
	t.Run("a connection without a name has nothing to look up", func(t *testing.T) {
		r := &resolver{ip: addr("2.2.2.2")}
		meta := &Meta{Resolve: r.meta("").Resolve}
		if i := first(m, meta); i != 7 || r.calls != 0 {
			t.Fatalf("rule %d, %d lookups", i, r.calls)
		}
	})
	t.Run("Reset starts a new connection", func(t *testing.T) {
		r := &resolver{ip: addr("2.2.2.2")}
		meta := r.meta("x.com")
		first(m, meta)
		meta.DstIP = netip.Addr{}
		meta.Reset()
		first(m, meta)
		if r.calls != 2 {
			t.Fatalf("%d lookups", r.calls)
		}
	})
}

func TestSourceRuleSetSwapsSides(t *testing.T) {
	var seen []string
	probe := probeSet(func(m *Meta) bool {
		seen = append(seen, m.DstIP.String()+"|"+boolStr(m.NoResolve())+"|"+boolStr(m.Swapped()))
		return m.DstIP == addr("7.7.7.7")
	})
	m := compile(t, "RULE-SET,p,T,src\nMATCH,U", setMap{"p": probe})
	meta := &Meta{SrcIP: addr("7.7.7.7"), DstIP: addr("8.8.8.8"), SrcPort: 1, DstPort: 2}
	if i := first(m, meta); i != 0 {
		t.Fatalf("rule %d", i)
	}
	if len(seen) != 1 || seen[0] != "7.7.7.7|y|y" {
		t.Fatalf("the set saw %v", seen)
	}
	if meta.SrcIP != addr("7.7.7.7") || meta.DstIP != addr("8.8.8.8") || meta.SrcPort != 1 || meta.DstPort != 2 || meta.Swapped() || meta.NoResolve() {
		t.Fatalf("the connection was not restored: %+v", meta)
	}
}

type probeSet func(m *Meta) bool

func (p probeSet) Match(m *Meta) bool { return p(m) }

func boolStr(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

// Runs: stretches of same-kind rules are indexed; the answer must be the same as testing them one by one.
func TestIndexedRunsGiveTheFirstMatchInOrder(t *testing.T) {
	var b strings.Builder
	// 12 domain rules in a row, overlapping, with a keyword and a regex in between, and AND rules that carry a domain first.
	b.WriteString(`DOMAIN-SUFFIX,a.com,T0
DOMAIN,x.a.com,T1
DOMAIN-KEYWORD,mid,T2
DOMAIN-SUFFIX,x.a.com,T3
AND,((DOMAIN-SUFFIX,b.com),(DST-PORT,443)),T4
DOMAIN-REGEX,^r[0-9]\.c\.com$,T5
DOMAIN-SUFFIX,b.com,T6
DOMAIN,b.com,T7
DOMAIN-WILDCARD,w*.d.com,T8
DOMAIN-SUFFIX,d.com,T9
`)
	b.WriteString(`IP-CIDR,10.0.0.0/8,T10,no-resolve
IP-CIDR,10.1.0.0/16,T11,no-resolve
AND,((IP-CIDR,10.1.1.0/24,no-resolve),(DST-PORT,80)),T12
IP-CIDR6,2001:db8::/32,T13,no-resolve
IP-CIDR,10.1.1.1/32,T14,no-resolve
`)
	b.WriteString(`IN-USER,u1,T15
PROCESS-PATH,/Apps/One,T16
IN-USER,u2/u3,T17
AND,((PROCESS-NAME,two),(IN-NAME,n)),T18
PROCESS-NAME,TWO,T19
MATCH,T20
`)
	m := compile(t, b.String(), nil)
	st := m.Stats()
	if st.Domains != 10 || st.IPs != 5 || st.Strings != 5 {
		t.Fatalf("not indexed as expected: %+v", st)
	}
	cases := []struct {
		meta Meta
		want []int
	}{
		{Meta{Domain: "x.a.com"}, []int{0, 1, 3, 20}},
		{Meta{Domain: "x.a.com.mid"}, []int{2, 20}},
		{Meta{Domain: "b.com", DstPort: 443}, []int{4, 6, 7, 20}},
		{Meta{Domain: "b.com", DstPort: 80}, []int{6, 7, 20}},
		{Meta{Domain: "r1.c.com"}, []int{5, 20}},
		{Meta{Domain: "wx.d.com"}, []int{8, 9, 20}},
		{Meta{DstIP: addr("10.1.1.1"), DstPort: 80}, []int{10, 11, 12, 14, 20}},
		{Meta{DstIP: addr("10.1.1.1"), DstPort: 81}, []int{10, 11, 14, 20}},
		{Meta{DstIP: addr("2001:db8::5")}, []int{13, 20}},
		{Meta{DstIP: addr("::ffff:10.0.0.1")}, []int{20}},
		{Meta{InUser: "u3", Process: "Two", InName: "n"}, []int{17, 18, 19, 20}},
		{Meta{InUser: "u1", ProcessPath: "/apps/one"}, []int{15, 16, 20}},
		{Meta{InUser: "U1"}, []int{20}},
		{Meta{Process: "two", InName: "other"}, []int{19, 20}},
	}
	for _, c := range cases {
		var got []int
		for from := 0; ; {
			meta := c.meta
			i := m.Next(&meta, from)
			if i < 0 {
				break
			}
			got = append(got, i)
			from = i + 1
		}
		if !equal(got, c.want) {
			t.Errorf("%+v: matches %v, want %v", c.meta, got, c.want)
		}
	}
}

// A rule whose later conditions look the destination up is not indexed by its first condition: the lookup must happen only
// when the first condition holds.
func TestRuleWithALookupAfterItsFirstConditionIsNotIndexed(t *testing.T) {
	text := `DOMAIN,a.com,T0
DOMAIN,b.com,T1
DOMAIN,c.com,T2
DOMAIN,d.com,T3
AND,((DOMAIN,e.com),(IP-CIDR,1.0.0.0/8)),T4
AND,((DOMAIN,f.com),(RULE-SET,as)),T5
MATCH,T6`
	m := compile(t, text, setMap{"as": addrSet{netip.MustParsePrefix("1.0.0.0/8")}})
	r := &resolver{ip: addr("1.2.3.4")}
	if i := first(m, r.meta("a.com")); i != 0 || r.calls != 0 {
		t.Fatalf("rule %d, %d lookups", i, r.calls)
	}
	if i := first(m, r.meta("e.com")); i != 4 || r.calls != 1 {
		t.Fatalf("rule %d, %d lookups", i, r.calls)
	}
	r.calls = 0
	if i := first(m, r.meta("f.com")); i != 5 || r.calls != 1 {
		t.Fatalf("rule %d, %d lookups", i, r.calls)
	}
	r.calls = 0
	if i := first(m, r.meta("zzz.com")); i != 6 || r.calls != 0 {
		t.Fatalf("rule %d, %d lookups", i, r.calls)
	}
}

func TestNonASCIIProcessNamesFold(t *testing.T) {
	m := compile(t, `PROCESS-PATH,/Applications/微信.app/WeChat,T0
PROCESS-NAME,Éclair,T1
PROCESS-NAME,a,T2
PROCESS-NAME,b,T3
PROCESS-NAME,c,T4
MATCH,T5`, nil)
	for _, c := range []struct {
		meta Meta
		want int
	}{
		{Meta{ProcessPath: "/APPLICATIONS/微信.APP/wechat"}, 0},
		{Meta{Process: "éCLAIR"}, 1},
		{Meta{Process: "A"}, 2},
		{Meta{Process: "C"}, 4},
		{Meta{Process: "d"}, 5},
		{Meta{Process: strings.Repeat("x", 600)}, 5},
	} {
		meta := c.meta
		if got := first(m, &meta); got != c.want {
			t.Errorf("%+v: rule %d, want %d", c.meta, got, c.want)
		}
	}
}

func TestMatchingAllocatesNothing(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	var text strings.Builder
	for i := 0; i < 40; i++ {
		text.WriteString("DOMAIN-SUFFIX,suffix" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example,T\n")
		text.WriteString("IP-CIDR,10." + string(rune('0'+i%10)) + ".0.0/16,T,no-resolve\n")
		text.WriteString("PROCESS-NAME,proc" + string(rune('a'+i%26)) + ",T\n")
	}
	text.WriteString(`AND,((DOMAIN-SUFFIX,corp.example),(IN-NAME,approute)),T
DOMAIN-REGEX,^r[0-9]+\.x$,T
DOMAIN-WILDCARD,*.wild,T
DOMAIN-KEYWORD,kw,T
PROCESS-PATH-WILDCARD,/usr/*/node,T
PROCESS-NAME-WILDCARD,fire*,T
RULE-SET,sd,T
MATCH,T`)
	m := compile(t, text.String(), setMap{"sd": domainSet{"set.example"}})
	r := &resolver{ip: addr("8.8.8.8")}
	metas := []*Meta{
		{Domain: "www.suffixaa.example", Network: TCP},
		{Domain: "www.nothing.org", DstPort: 443, InName: "approute", Process: "Safari"},
		{Domain: "x.corp.example", InName: "approute"},
		{Domain: "a.set.example", ProcessPath: "/Applications/Some Long Path/Contents/MacOS/Some"},
		{DstIP: addr("10.3.4.5")},
		{DstIP: addr("2001:db8::1")},
		{Process: "PROCZ", Domain: "r12.x"},
		{ProcessPath: "/USR/Local/NODE", Process: "FireFox"},
	}
	for _, meta := range metas {
		meta.Resolve = func() netip.Addr { return addr("8.8.8.8") }
	}
	_ = r
	allocs := testing.AllocsPerRun(200, func() {
		for _, meta := range metas {
			meta.Reset()
			for from := 0; ; {
				i := m.Next(meta, from)
				if i < 0 {
					break
				}
				from = i + 1
			}
		}
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per round", allocs)
	}
}

func TestConcurrentMatching(t *testing.T) {
	m := compile(t, `DOMAIN-SUFFIX,a.com,T0
DOMAIN-SUFFIX,b.com,T1
DOMAIN-SUFFIX,c.com,T2
DOMAIN-SUFFIX,d.com,T3
IP-CIDR,1.0.0.0/8,T4
IP-CIDR,2.0.0.0/8,T5
IP-CIDR,3.0.0.0/8,T6
IP-CIDR,4.0.0.0/8,T7
MATCH,T8`, nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				meta := Meta{Domain: "x.c.com", Resolve: func() netip.Addr { return addr("3.3.3.3") }}
				if got := m.Next(&meta, 0); got != 2 {
					t.Errorf("got %d", got)
					return
				}
				meta = Meta{Domain: "zzz.org", Resolve: func() netip.Addr { return addr("3.3.3.3") }}
				if got := m.Next(&meta, 0); got != 6 {
					t.Errorf("got %d", got)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// The expressions are .NET style (regexp2) with ignore-case, as the proxy engine reads them: \w and \d are Unicode,
// lookaround and back-references work.
func TestRegularExpressionsAreDotNetStyle(t *testing.T) {
	m := compile(t, `PROCESS-PATH-REGEX,^/Applications/\w+\.app/,T0
DOMAIN-REGEX,^(?!www\.)[^.]+\.example\.com$,T1
DOMAIN-REGEX,^(\w)\1\.example\.com$,T2
DOMAIN-REGEX,^\d+\.example\.com$,T3
PROCESS-NAME-REGEX,^ÉCLAIR$,T4
MATCH,T5`, nil)
	for _, c := range []struct {
		meta Meta
		want int
	}{
		{Meta{ProcessPath: "/Applications/微信.app/Contents"}, 0},
		{Meta{ProcessPath: "/applications/WECHAT.APP/x"}, 0},
		{Meta{ProcessPath: "/Applications/a b.app/x"}, 5},
		{Meta{Domain: "中文.example.com"}, 1},
		{Meta{Domain: "www.example.com"}, 5},
		{Meta{Domain: "ａａ.example.com"}, 1},
		{Meta{Domain: "٣٤.example.com"}, 1},
		{Meta{Process: "éclair"}, 4},
	} {
		meta := c.meta
		if got := first(m, &meta); got != c.want {
			t.Errorf("%+v: rule %d, want %d", c.meta, got, c.want)
		}
	}
	// back-reference and digits
	meta := Meta{Domain: "ab.example.com"}
	if got := m.Next(&meta, 2); got != 5 {
		t.Errorf("ab: %d", got)
	}
	meta = Meta{Domain: "٣٤.example.com"}
	if got := m.Next(&meta, 3); got != 3 {
		t.Errorf("Arabic-Indic digits: %d", got)
	}
}

// A pattern that backtracks without end on a name that almost matches ends at the time limit and counts as no match;
// ordinary patterns are not affected.
func TestRegexTimeoutIsNoMatch(t *testing.T) {
	for _, text := range []string{"DOMAIN-REGEX,^(a+)+$,G\nMATCH,H\n", "PROCESS-NAME-REGEX,^(a+)+$,G\nMATCH,H\n"} {
		m, err := Compile(text, nil)
		if err != nil {
			t.Fatal(err)
		}
		meta := Meta{Domain: strings.Repeat("a", 25) + "!", Process: strings.Repeat("a", 25) + "!"}
		start := time.Now()
		i := m.Next(&meta, 0)
		if took := time.Since(start); took > time.Second {
			t.Errorf("%q took %v", text, took)
		}
		if i != 1 {
			t.Errorf("%q matched rule %d, want the final rule", text, i)
		}
		ok := Meta{Domain: "aaaa", Process: "aaaa"}
		if i := m.Next(&ok, 0); i != 0 {
			t.Errorf("%q: an ordinary match gave rule %d", text, i)
		}
	}
}
