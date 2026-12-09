package ruleset

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

func TestDomainEntryForms(t *testing.T) {
	s := mustLoad(t, strings.Join([]string{
		"# comment", "// comment", "", "  exact.example  ",
		"+.plus.example", ".sub.example", "*.star.example", "a.*.mid.example", "*.*.two.example",
		"MiXed.Example", "bad/entry", "trailing.dot.", "a..b", "x*y.example", "foo.+.example", "+",
	}, "\n"), Domain, Text)
	if s.Count() != 7 || s.Skipped() != 6 {
		t.Fatalf("count %d skipped %d", s.Count(), s.Skipped())
	}
	yes := []string{
		"exact.example", "EXACT.example", // the query is folded; the entry was
		"plus.example", "a.plus.example", "a.b.plus.example",
		"x.sub.example", "x.y.sub.example",
		"x.star.example", "a.star.example",
		"a.x.mid.example",
		"a.b.two.example",
		"mixed.example",
	}
	no := []string{
		"", "example", "notexact.example", "exact.example.com", "xexact.example",
		"sub.example", "xsub.example", "plusexample", "xplus.example",
		"star.example", "a.b.star.example", "x.mid.example", "a.mid.example", "a.x.y.mid.example",
		"a.two.example", "bad", "trailing.dot", "xy.example",
	}
	for _, d := range yes {
		if !matchDomain(s, d) {
			t.Errorf("%q should match", d)
		}
	}
	for _, d := range no {
		if matchDomain(s, d) {
			t.Errorf("%q should not match", d)
		}
	}
	if matchDomain(s, "") {
		t.Error("a bare address has no name")
	}
}

func TestDomainEmptyLabelAndUnicode(t *testing.T) {
	s := mustLoad(t, "*.star.example\n中文.例子\n+.日本\nÉcole.example", Domain, Text)
	// A name that ends at the dot has no label for the wildcard to stand for.
	if matchDomain(s, ".star.example") {
		t.Error("empty label under *")
	}
	for _, d := range []string{"中文.例子", "x.日本", "école.example", "ÉCOLE.example"} {
		if !matchDomain(s, d) {
			t.Errorf("%q should match", d)
		}
	}
	for _, d := range []string{"中文.例", "文.例子", "x.日本x"} {
		if matchDomain(s, d) {
			t.Errorf("%q should not match", d)
		}
	}
}

func TestIPCIDRBoundaries(t *testing.T) {
	s := mustLoad(t, "10.0.0.0/8\n192.168.1.0/24\n192.168.2.0/24\n1.2.3.4/32\n0.0.0.0/32\n255.255.255.255/32\n"+
		"2001:db8::/32\n::1/128\nfe80::/10\nnotanip\n1.2.3.4\n10.0.0.0/33\n::ffff:9.9.9.0/120\n", IPCIDR, Text)
	if s.Count() != 10 || s.Skipped() != 3 {
		t.Fatalf("count %d skipped %d", s.Count(), s.Skipped())
	}
	yes := []string{"10.0.0.0", "10.255.255.255", "192.168.1.0", "192.168.1.255", "192.168.2.255", "1.2.3.4", "0.0.0.0",
		"255.255.255.255", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "::1", "fe80::1", "febf::ffff", "::ffff:9.9.9.7"}
	no := []string{"9.255.255.255", "11.0.0.0", "192.168.0.255", "192.168.3.0", "1.2.3.3", "1.2.3.5", "0.0.0.1", "254.255.255.255",
		"2001:db7:ffff::", "2001:db9::", "::2", "::", "fec0::", "9.9.9.7", "::ffff:10.0.0.1"}
	for _, ip := range yes {
		if !matchIP(s, ip) {
			t.Errorf("%s should match", ip)
		}
	}
	for _, ip := range no {
		if matchIP(s, ip) {
			t.Errorf("%s should not match", ip)
		}
	}
	// A zone is not part of the address.
	if !s.Match(&rule.Meta{DstIP: netip.MustParseAddr("fe80::1%en0")}) {
		t.Error("zone")
	}
	if s.Match(&rule.Meta{}) {
		t.Error("no address")
	}
}

func TestIPCIDRResolvesOnlyWhenAllowed(t *testing.T) {
	s := mustLoad(t, "10.0.0.0/8", IPCIDR, Text)
	m := &rule.Meta{Domain: "x.example", Resolve: func() netip.Addr { return netip.MustParseAddr("10.1.2.3") }}
	if !s.Match(m) {
		t.Error("a name is resolved first")
	}
	// No-resolve is applied by the matcher around the set: through a RULE-SET rule.
	sets := setMap{"s": s}
	mt, err := rule.Compile("RULE-SET,s,T,no-resolve\nRULE-SET,s,T", sets)
	if err != nil {
		t.Fatal(err)
	}
	meta := &rule.Meta{Domain: "x.example", Resolve: func() netip.Addr { return netip.MustParseAddr("10.1.2.3") }}
	if got := mt.Next(meta, 0); got != 1 {
		t.Errorf("no-resolve rule matched at %d, want the second", got)
	}
}

type setMap map[string]rule.Set

func (s setMap) Lookup(name string) (rule.Set, bool) { v, ok := s[name]; return v, ok }

func TestClassical(t *testing.T) {
	s := mustLoad(t, strings.Join([]string{
		"DOMAIN,exact.example", "DOMAIN-SUFFIX,suffix.example", "DOMAIN-KEYWORD,keyword", "DOMAIN-WILDCARD,w*.wild.example",
		"DOMAIN-REGEX,^re[0-9],x\\.example$", "IP-CIDR,10.0.0.0/8,no-resolve", "IP-CIDR6,fd00::/8", "DST-PORT,8080/9000-9100",
		"PROCESS-NAME,Curl", "AND,((DOMAIN-SUFFIX,both.example),(DST-PORT,443))", "OR,((DOMAIN,or1.example),(DOMAIN,or2.example))",
		"AND,((DOMAIN-SUFFIX,n.example),(NOT,((DOMAIN,skip.n.example))))",
		// left out: a target-choosing or set-pointing rule, an unknown type, a bad payload, a nested set, no content
		"MATCH,DIRECT", "RULE-SET,other", "SUB-RULE,x", "GEOIP,CN", "FOO,bar", "IP-CIDR,notacidr", "DOMAIN-REGEX,(", "AND,((RULE-SET,x))", "DOMAIN",
	}, "\n"), Classical, Text)
	if s.Count() != 12 || s.Skipped() != 9 {
		t.Fatalf("count %d skipped %d", s.Count(), s.Skipped())
	}
	yes := []rule.Meta{
		{Domain: "exact.example"}, {Domain: "a.suffix.example"}, {Domain: "xkeywordx.org"}, {Domain: "web.wild.example"},
		{Domain: "re5,x.example"}, {DstIP: netip.MustParseAddr("10.9.9.9")}, {DstIP: netip.MustParseAddr("fd12::1")},
		{DstPort: 8080}, {DstPort: 9050}, {Process: "curl"},
		{Domain: "a.both.example", DstPort: 443}, {Domain: "or2.example"}, {Domain: "a.n.example"},
	}
	no := []rule.Meta{
		{Domain: "sub.exact.example"}, {Domain: "suffix.example.com"}, {Domain: "key.word"}, {Domain: "x.wild.example"},
		{Domain: "re5.example"}, {DstIP: netip.MustParseAddr("11.0.0.1")}, {DstIP: netip.MustParseAddr("fe00::1")},
		{DstPort: 8081}, {DstPort: 9101}, {Process: "wget"},
		{Domain: "a.both.example", DstPort: 80}, {Domain: "or3.example"}, {Domain: "skip.n.example"},
	}
	for i := range yes {
		if !s.Match(&yes[i]) {
			t.Errorf("%+v should match", yes[i])
		}
	}
	for i := range no {
		if s.Match(&no[i]) {
			t.Errorf("%+v should not match", no[i])
		}
	}
}

func TestClassicalOneBadRuleKeepsTheOthers(t *testing.T) {
	// Parses fine, fails to build: the regular expression is invalid.
	s := mustLoad(t, "DOMAIN,keep.example\nDOMAIN-REGEX,[\nDOMAIN-SUFFIX,also.example", Classical, Text)
	if s.Count() != 2 || s.Skipped() != 1 || !matchDomain(s, "keep.example") || !matchDomain(s, "x.also.example") {
		t.Fatalf("count %d skipped %d", s.Count(), s.Skipped())
	}
}

func TestYAML(t *testing.T) {
	doc := "# header\npayload:\n  - '+.google.com'\n  - \"youtube.com\"\n  - plain.example\n  - ''\n  - 'x.example' # note\n"
	s := mustLoad(t, doc, Domain, YAML)
	if s.Count() != 4 || !matchDomain(s, "a.google.com") || !matchDomain(s, "youtube.com") || !matchDomain(s, "plain.example") || !matchDomain(s, "x.example") {
		t.Fatalf("count %d", s.Count())
	}
	r := mustLoad(t, "rules:\n  - DOMAIN,a.example\n  - DOMAIN-SUFFIX,b.example\n", Classical, YAML)
	if r.Count() != 2 || !matchDomain(r, "x.b.example") {
		t.Fatal("rules: key")
	}
	ip := mustLoad(t, "\xef\xbb\xbfpayload:\n  - 10.0.0.0/8\n  - '2001:db8::/32'\n", IPCIDR, YAML)
	if ip.Count() != 2 || !matchIP(ip, "10.1.1.1") || !matchIP(ip, "2001:db8::1") {
		t.Fatal("ipcidr yaml")
	}
}

func TestYAMLBrokenLineFallsBackToLines(t *testing.T) {
	// A line that is not YAML breaks the document; the lines around it still count.
	doc := "payload:\n  - good.one\n  - 'unterminated\n  - [broken\n  - good.two\n"
	s := mustLoad(t, doc, Domain, YAML)
	if !matchDomain(s, "good.one") || !matchDomain(s, "good.two") {
		t.Fatalf("count %d", s.Count())
	}
}

func TestListFormat(t *testing.T) {
	text := "# Surge list\nDOMAIN-SUFFIX,list.example,PROXY\nDOMAIN,exact.example,PROXY,extended-matching\nIP-CIDR,10.0.0.0/8,PROXY,no-resolve\n" +
		"DOMAIN-KEYWORD,kw,PROXY\nUSER-AGENT,foo*,PROXY\nSRC-IP,1.1.1.1,PROXY\nPROCESS-NAME,curl\n; note\nDEST-PORT,443,PROXY\n"
	s := mustLoad(t, text, Classical, List)
	if s.Count() != 6 {
		t.Fatalf("count %d", s.Count())
	}
	for _, m := range []rule.Meta{{Domain: "a.list.example"}, {Domain: "exact.example"}, {DstIP: netip.MustParseAddr("10.2.3.4")}, {Domain: "xkwx"},
		{Process: "curl"}, {DstPort: 443}} {
		if !s.Match(&m) {
			t.Errorf("%+v should match", m)
		}
	}
	rep := Analyze(text)
	if rep.Entries != 6 || rep.Unsupported != 1 || rep.NotMeaningful != 1 || len(rep.Policies) != 1 || rep.Policies[0] != "PROXY" {
		t.Fatalf("report %+v", rep)
	}
	if _, err := Load([]byte("DOMAIN,a.example,PROXY\nDOMAIN,b.example,DIRECT\n"), Classical, List, Options{}); !errors.Is(err, ErrMixedPolicies) {
		t.Fatalf("mixed: %v", err)
	}
	if _, err := Load([]byte("DOMAIN,a.example,PROXY\n"), Domain, List, Options{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("list of another behaviour: %v", err)
	}
}

func TestEmptyAndInvalidAreErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
		b    Behavior
		f    Format
		want error
	}{
		{"empty text", "", Domain, Text, ErrEmpty},
		{"comments only", "# a\n// b\n\n  \n", Domain, Text, ErrEmpty},
		{"every entry unusable", "a..b\nbad/entry\n", Domain, Text, ErrEmpty},
		{"domains in an ip set", "example.com\n", IPCIDR, Text, ErrEmpty},
		{"yaml without payload", "foo: bar\n", Domain, YAML, ErrEmpty},
		{"html page", "<html><body>hi</body></html>", Domain, YAML, ErrEmpty},
		{"empty list", "# only a comment\n", Classical, List, ErrEmpty},
		{"unknown behavior", "a.example", "other", Text, ErrInvalid},
		{"unknown format", "a.example", Domain, "json", ErrInvalid},
		{"classical mrs", "x", Classical, MRS, ErrInvalid},
		{"mrs garbage", "not zstd at all", Domain, MRS, ErrInvalid},
		{"mrs empty", "", Domain, MRS, ErrInvalid},
	} {
		if _, err := Load([]byte(tc.text), tc.b, tc.f, Options{}); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestTooManyEntries(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 11; i++ {
		fmt.Fprintf(&b, "h%d.example\n", i)
	}
	for _, f := range []Format{Text, YAML} {
		text := b.String()
		if f == YAML {
			text = "payload:\n  - " + strings.ReplaceAll(strings.TrimSpace(text), "\n", "\n  - ") + "\n"
		}
		if _, err := Load([]byte(text), Domain, f, Options{MaxEntries: 10}); !errors.Is(err, ErrTooMany) {
			t.Errorf("%s: %v", f, err)
		}
		if _, err := Load([]byte(text), Domain, f, Options{MaxEntries: 11}); err != nil {
			t.Errorf("%s at the limit: %v", f, err)
		}
	}
	// An mrs header counts its entries too, whatever the body holds.
	enc := encodeMRS(t, mustLoad(t, b.String(), Domain, Text))
	if _, err := Load(enc, Domain, MRS, Options{MaxEntries: 10}); !errors.Is(err, ErrTooMany) {
		t.Errorf("mrs: %v", err)
	}
}

// The texts of the errors are fixed: no content, no cause of a library error, whatever the input.
func TestErrorsQuoteNothing(t *testing.T) {
	secret := "token-SECRET-123"
	inputs := []struct {
		text string
		b    Behavior
		f    Format
	}{
		{"https://example.com/x?token=" + secret, Domain, Text},
		{"payload:\n  - [" + secret, Domain, YAML},
		{secret, Domain, MRS},
		{secret + ",x", Classical, List},
		{"DOMAIN,a.example," + secret + "\nDOMAIN,b.example,OTHER\n", Classical, List},
	}
	for _, in := range inputs {
		_, err := Load([]byte(in.text), in.b, in.f, Options{})
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "token") {
			t.Errorf("%q leaks: %v", in.f, err)
		}
		switch err {
		case ErrEmpty, ErrTooMany, ErrMixedPolicies, ErrInvalid:
		default:
			t.Errorf("%q: not a fixed error: %v", in.f, err)
		}
	}
}

// Text sets and the same sets through the mrs layout answer alike.
func TestMRSRoundTrip(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	var lines []string
	label := func() string { return string(rune('a'+rnd.Intn(4))) + string(rune('a'+rnd.Intn(4))) }
	for i := 0; i < 400; i++ {
		p := label() + "." + label()
		switch rnd.Intn(5) {
		case 0:
			p = "+." + p
		case 1:
			p = "." + p
		case 2:
			p = "*." + p
		case 3:
			p = label() + ".*." + p
		}
		lines = append(lines, p)
	}
	text := mustLoad(t, strings.Join(lines, "\n"), Domain, Text)
	bin, err := Load(encodeMRS(t, text), Domain, MRS, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20000; i++ {
		q := label() + "." + label()
		for j := rnd.Intn(3); j > 0; j-- {
			q = label() + "." + q
		}
		if matchDomain(text, q) != matchDomain(bin, q) {
			t.Fatalf("%q differs", q)
		}
	}
	var cidr []string
	for i := 0; i < 300; i++ {
		if rnd.Intn(3) == 0 {
			cidr = append(cidr, fmt.Sprintf("2001:%x::/%d", rnd.Intn(64), 24+rnd.Intn(40)))
		} else {
			cidr = append(cidr, fmt.Sprintf("%d.%d.0.0/%d", rnd.Intn(8), rnd.Intn(8), 8+rnd.Intn(24)))
		}
	}
	ipText := mustLoad(t, strings.Join(cidr, "\n"), IPCIDR, Text)
	ipBin, err := Load(encodeMRS(t, ipText), IPCIDR, MRS, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20000; i++ {
		a := fmt.Sprintf("%d.%d.%d.%d", rnd.Intn(8), rnd.Intn(8), rnd.Intn(256), rnd.Intn(256))
		if rnd.Intn(3) == 0 {
			a = fmt.Sprintf("2001:%x:%x::%x", rnd.Intn(64), rnd.Intn(65536), rnd.Intn(65536))
		}
		if matchIP(ipText, a) != matchIP(ipBin, a) {
			t.Fatalf("%s differs", a)
		}
	}
}

// A damaged or hostile file is an error, never a panic or a runaway allocation.
func TestMRSDamage(t *testing.T) {
	good := mustLoad(t, "+.a.example\nb.example\n*.c.example", Domain, Text)
	raw := encodeMRS(t, good)
	rnd := rand.New(rand.NewSource(3))
	for i := 0; i < 300; i++ {
		b := append([]byte(nil), raw...)
		switch i % 3 {
		case 0:
			b = b[:rnd.Intn(len(b))]
		case 1:
			b[rnd.Intn(len(b))] ^= byte(1 + rnd.Intn(255))
		default:
			b[rnd.Intn(len(b))] = byte(rnd.Intn(256))
		}
		if s, err := Load(b, Domain, MRS, Options{}); err == nil {
			matchDomain(s, "x.a.example") // whatever it decoded must be safe to ask
		}
	}
	// Hand-made bodies with lying lengths.
	for _, body := range [][]byte{
		append(append([]byte{'M', 'R', 'S', 1, 0}, make([]byte, 16)...), 1, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
		append(append([]byte{'M', 'R', 'S', 1, 1}, make([]byte, 8)...), 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
		{'M', 'R', 'S', 1, 0},
	} {
		enc := encodeRaw(t, body)
		for _, b := range []Behavior{Domain, IPCIDR} {
			if _, err := Load(enc, b, MRS, Options{}); err == nil {
				t.Errorf("hand-made body loaded as %s", b)
			}
		}
	}
}

func TestMRSDecompressionBound(t *testing.T) {
	// A header that fits and a body that expands past the bound: refused without allocating it.
	big := make([]byte, maxMRSBytes+1<<20)
	copy(big, []byte{'M', 'R', 'S', 1, 0})
	if _, err := Load(encodeRaw(t, big), Domain, MRS, Options{}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("got %v", err)
	}
}

func TestConcurrentMatch(t *testing.T) {
	d := mustLoad(t, "+.a.example\n*.b.example\nc.d.example", Domain, Text)
	i := mustLoad(t, "10.0.0.0/8\n2001:db8::/32", IPCIDR, Text)
	c := mustLoad(t, "DOMAIN-SUFFIX,x.example\nAND,((DST-PORT,80),(DOMAIN-KEYWORD,k))", Classical, Text)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 2000; n++ {
				m := rule.Meta{Domain: "q.a.example", DstIP: netip.MustParseAddr("10.1.1.1"), DstPort: 80}
				if !d.Match(&m) || !i.Match(&m) || !c.Match(&rule.Meta{Domain: "k.x.example"}) || !c.Match(&rule.Meta{Domain: "k", DstPort: 80}) {
					t.Error("lost a match")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestMatchDoesNotAllocate(t *testing.T) {
	d := mustLoad(t, "+.a.example\n*.b.example\nc.d.example", Domain, Text)
	i := mustLoad(t, "10.0.0.0/8\n2001:db8::/32", IPCIDR, Text)
	m := &rule.Meta{Domain: "Www.A.example", DstIP: netip.MustParseAddr("10.1.1.1")}
	if n := testing.AllocsPerRun(100, func() { d.Match(m); i.Match(m) }); n != 0 {
		t.Errorf("%v allocations per match", n)
	}
}

// A small YAML file can name one long scalar thousands of times. The expanded entries are paid for before they are looked at.
func TestYAMLAliasExpansionIsBounded(t *testing.T) {
	big := strings.Repeat("a", 1<<20)
	var b strings.Builder
	b.WriteString("x: &big " + big + "\npayload:\n")
	for i := 0; i < 2048; i++ {
		b.WriteString("  - *big\n")
	}
	for _, behavior := range []Behavior{Domain, IPCIDR, Classical} {
		start := time.Now()
		_, err := Load([]byte(b.String()), behavior, YAML, Options{})
		if !errors.Is(err, ErrTooMany) {
			t.Errorf("%s: %v", behavior, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %v", behavior, d)
		}
	}
	// Below the budget the same shape loads, with the long entries skipped.
	small := "x: &long " + strings.Repeat("b", 400) + "\npayload:\n  - *long\n  - *long\n  - ok.example\n"
	s, err := Load([]byte(small), Domain, YAML, Options{})
	if err != nil || s.Count() != 1 || s.Skipped() != 2 || !matchDomain(s, "ok.example") {
		t.Fatalf("small: %v", err)
	}
}

func TestYAMLNestedAnchorsAreBounded(t *testing.T) {
	// Anchors inside anchors, the way a "billion laughs" file is built; the decoder's own ratio check or our budget stops it.
	var b strings.Builder
	b.WriteString("a: &a [x, x, x, x, x, x, x, x, x]\n")
	prev := "a"
	for i := 0; i < 12; i++ {
		cur := fmt.Sprintf("l%d", i)
		fmt.Fprintf(&b, "%s: &%s [*%s, *%s, *%s, *%s, *%s, *%s, *%s, *%s, *%s]\n", cur, cur, prev, prev, prev, prev, prev, prev, prev, prev, prev)
		prev = cur
	}
	b.WriteString("big: &s " + strings.Repeat("c", 1<<19) + "\npayload:\n")
	for i := 0; i < 1024; i++ {
		b.WriteString("  - *s\n")
	}
	start := time.Now()
	_, err := Load([]byte(b.String()), Domain, YAML, Options{})
	if err == nil {
		t.Fatal("loaded")
	}
	if err != ErrTooMany && err != ErrInvalid && err != ErrEmpty {
		t.Fatalf("not a fixed error: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestOffsetsStayInRange(t *testing.T) {
	// With a budget bigger than the 32-bit offsets allow, the builder refuses instead of wrapping.
	b := &domainBuilder{over: true}
	if _, err := b.finish(); !errors.Is(err, ErrTooMany) {
		t.Fatalf("finish: %v", err)
	}
	long := strings.Repeat("a", 300) + ".example"
	s := mustLoad(t, "ok.example\n"+long+"\n+."+long+"\n", Domain, Text)
	if s.Count() != 1 || s.Skipped() != 2 {
		t.Fatalf("count %d skipped %d", s.Count(), s.Skipped())
	}
	if _, err := Load([]byte("a.example\nb.example\n"), Domain, Text, Options{MaxBytes: 20}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("budget: %v", err)
	}
}

func TestClassicalEntryLengthAndNesting(t *testing.T) {
	deep := strings.Repeat("NOT,((", 50000) + "DOMAIN,x.example" + strings.Repeat("))", 50000)
	start := time.Now()
	s := mustLoad(t, deep+"\nDOMAIN,keep.example\n", Classical, Text)
	if s.Count() != 1 || s.Skipped() != 1 || !matchDomain(s, "keep.example") {
		t.Fatalf("count %d skipped %d", s.Count(), s.Skipped())
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	// Short but too deep: the rule parser's own limit.
	tooDeep := strings.Repeat("NOT,((", 40) + "DOMAIN,x.example" + strings.Repeat("))", 40)
	s = mustLoad(t, tooDeep+"\nDOMAIN,keep.example\n", Classical, Text)
	if s.Count() != 1 || s.Skipped() != 1 {
		t.Fatalf("too deep: count %d skipped %d", s.Count(), s.Skipped())
	}
	// An entry just under the cap is still read.
	long := "DOMAIN-KEYWORD," + strings.Repeat("k", maxRuleLen-len("DOMAIN-KEYWORD,"))
	s = mustLoad(t, long+"\n"+long+"k\n", Classical, Text)
	if s.Count() != 1 || s.Skipped() != 1 {
		t.Fatalf("length cap: count %d skipped %d", s.Count(), s.Skipped())
	}
}
