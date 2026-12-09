package rule

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// shape is the part of a parsed rule the edge-case tables compare.
type shape struct {
	Type, Payload, Target string
	Params                []string
	NoResolve, Src        bool
	Kids                  []string // the Type and Payload of each part, "TYPE:payload"
}

func shapeOf(r Rule) shape {
	s := shape{r.Type, r.Payload, r.Target, r.Params, r.NoResolve, r.Src, nil}
	for _, k := range r.Children {
		s.Kids = append(s.Kids, k.Type+":"+k.Payload)
	}
	return s
}

// TestParseEdgeCases pins what one line turns into (or why it is refused) for the awkward inputs: stray spaces,
// empty fields, trailing commas, types whose content holds commas and logic rules with nested or broken parentheses.
func TestParseEdgeCases(t *testing.T) {
	type want struct {
		shape
		err string
	}
	ok := func(s shape) want { return want{shape: s} }
	bad := func(msg string) want { return want{err: msg} }
	cases := []struct {
		line string
		want want
	}{
		// spaces
		{"DOMAIN,a.com,G", ok(shape{Type: "DOMAIN", Payload: "a.com", Target: "G"})},
		{"  domain-suffix , a.com , G  ", ok(shape{Type: "DOMAIN-SUFFIX", Payload: "a.com", Target: "G"})},
		{"DOMAIN,\ta.com,G", ok(shape{Type: "DOMAIN", Payload: "\ta.com", Target: "G"})}, // only spaces are trimmed inside a line
		{"DOMAIN,a.com,G # not a comment", ok(shape{Type: "DOMAIN", Payload: "a.com", Target: "G # not a comment"})},
		// empty fields and trailing commas
		{"DOMAIN", bad("no target")},
		{"DOMAIN,a.com", bad("no target")},
		{"DOMAIN,a.com,", bad("no target")},
		{"DOMAIN,a.com,,G", bad("no target")},
		{"DOMAIN,,G", bad("no content")},
		{",a.com,G", bad("unsupported type")},
		{"DOMAIN,a.com,G,", ok(shape{Type: "DOMAIN", Payload: "a.com", Target: "G", Params: []string{""}})},
		{"DOMAIN,a.com,G,,x", ok(shape{Type: "DOMAIN", Payload: "a.com", Target: "G", Params: []string{"", "x"}})},
		{"DOMAIN,a.com,G,   ", ok(shape{Type: "DOMAIN", Payload: "a.com", Target: "G", Params: []string{""}})},
		// MATCH takes only its target
		{"MATCH", bad("no target")},
		{"MATCH,", bad("no target")},
		{"MATCH,,G", bad("no target")},
		{"match, G ", ok(shape{Type: "MATCH", Target: "G"})},
		{"MATCH,G,ignored,more", ok(shape{Type: "MATCH", Target: "G"})},
		// parameters
		{"IP-CIDR,1.0.0.0/8,G,no-resolve", ok(shape{Type: "IP-CIDR", Payload: "1.0.0.0/8", Target: "G", Params: []string{"no-resolve"}, NoResolve: true})},
		{"IP-CIDR,1.0.0.0/8,G,src", ok(shape{Type: "IP-CIDR", Payload: "1.0.0.0/8", Target: "G", Params: []string{"src"}, NoResolve: true, Src: true})},
		{"IP-CIDR,1.0.0.0/8,G,no-resolve,src", ok(shape{Type: "IP-CIDR", Payload: "1.0.0.0/8", Target: "G", Params: []string{"no-resolve", "src"}, NoResolve: true, Src: true})},
		{"IP-CIDR,1.0.0.0/8,G,NO-RESOLVE", ok(shape{Type: "IP-CIDR", Payload: "1.0.0.0/8", Target: "G", Params: []string{"NO-RESOLVE"}})},
		{"RULE-SET,s,G,no-resolve", ok(shape{Type: "RULE-SET", Payload: "s", Target: "G", Params: []string{"no-resolve"}, NoResolve: true})},
		{"DOMAIN,a.com,G,no-resolve", ok(shape{Type: "DOMAIN", Payload: "a.com", Target: "G", Params: []string{"no-resolve"}})},
		{"SRC-IP-CIDR,1.0.0.0/8,G", ok(shape{Type: "SRC-IP-CIDR", Payload: "1.0.0.0/8", Target: "G", NoResolve: true, Src: true})},
		{"SRC-IP-SUFFIX,1.2.3.0/24,G,x", ok(shape{Type: "SRC-IP-SUFFIX", Payload: "1.2.3.0/24", Target: "G", Params: []string{"x"}, NoResolve: true, Src: true})},
		// content with commas: the target is the last field, the pieces are trimmed and joined again
		{"DOMAIN-REGEX,^a{1,3}b$,G", ok(shape{Type: "DOMAIN-REGEX", Payload: "^a{1,3}b$", Target: "G"})},
		{"DOMAIN-REGEX, ^a , b$ , G", ok(shape{Type: "DOMAIN-REGEX", Payload: "^a,b$", Target: "G"})},
		{"PROCESS-NAME-REGEX,a,b,c,G", ok(shape{Type: "PROCESS-NAME-REGEX", Payload: "a,b,c", Target: "G"})},
		{"PROCESS-PATH-REGEX,/a/(b|c),G,extra", ok(shape{Type: "PROCESS-PATH-REGEX", Payload: "/a/(b|c),G", Target: "extra"})},
		{"DOMAIN-REGEX,G", bad("no content")},
		{"DOMAIN-REGEX,a,", bad("no target")},
		{"DOMAIN-REGEX", bad("no target")},
		{"DOMAIN-REGEX,,G", bad("no content")},
		// logic rules
		{"AND,((DOMAIN,a.com),(DST-PORT,443)),G", ok(shape{Type: "AND", Payload: "((DOMAIN,a.com),(DST-PORT,443))", Target: "G", Kids: []string{"DOMAIN:a.com", "DST-PORT:443"}})},
		{"or, ( (DOMAIN, a.com) , (DST-PORT,443) ) , G", ok(shape{Type: "OR", Payload: "( (DOMAIN,a.com),(DST-PORT,443) )", Target: "G", Kids: []string{"DOMAIN:a.com", "DST-PORT:443"}})},
		{"NOT,((DST-PORT,53)),G", ok(shape{Type: "NOT", Payload: "((DST-PORT,53))", Target: "G", Kids: []string{"DST-PORT:53"}})},
		{"AND,((OR,((DOMAIN,a),(DOMAIN,b))),(NOT,((DST-PORT,53)))),G", ok(shape{Type: "AND", Payload: "((OR,((DOMAIN,a),(DOMAIN,b))),(NOT,((DST-PORT,53))))", Target: "G", Kids: []string{"OR:((DOMAIN,a),(DOMAIN,b))", "NOT:((DST-PORT,53))"}})},
		{"AND,((DOMAIN,a)(DOMAIN,b)),G", ok(shape{Type: "AND", Payload: "((DOMAIN,a)(DOMAIN,b))", Target: "G", Kids: []string{"DOMAIN:a", "DOMAIN:b"}})},
		{"AND,((DOMAIN,a),junk,(DOMAIN,b)),G", ok(shape{Type: "AND", Payload: "((DOMAIN,a),junk,(DOMAIN,b))", Target: "G", Kids: []string{"DOMAIN:a", "DOMAIN:b"}})},
		{"AND,((IP-CIDR,1.0.0.0/8,no-resolve)),G", ok(shape{Type: "AND", Payload: "((IP-CIDR,1.0.0.0/8,no-resolve))", Target: "G", Kids: []string{"IP-CIDR:1.0.0.0/8"}})},
		{"AND,((DOMAIN-REGEX,a,b)),G", ok(shape{Type: "AND", Payload: "((DOMAIN-REGEX,a,b))", Target: "G", Kids: []string{"DOMAIN-REGEX:a,b"}})},
		{"AND,((DOMAIN,a)),", bad("no target")},
		{"AND,((DOMAIN,a))", bad("payload format")}, // `a))` is taken for the target
		{"AND,((DOMAIN,a),G", bad("unbalanced parentheses")},
		{"AND,((DOMAIN,a)))),G", bad("unbalanced parentheses")},
		{"AND,(((DOMAIN,a)),G", bad("unsupported type")}, // the part is `(DOMAIN,a)`
		{"AND,x,G", bad("payload format")},
		{"AND,(DOMAIN,a),G", bad("no parts")},
		{"AND,(),G", bad("no parts")},
		{"AND,,G", bad("no content")},
		{"NOT,((DOMAIN,a),(DOMAIN,b)),G", bad("NOT needs exactly one part")},
		{"AND,((MATCH,G)),G", bad("MATCH inside a logic rule")},
		{"AND,((MATCH)),G", bad("MATCH inside a logic rule")},
		{"AND,((FOO,a)),G", bad("unsupported type")},
		{"AND,((),(DOMAIN,a)),G", bad("unsupported type")},
		{"AND,((DOMAIN)),G", bad("no content")},
		// types the proxy engine knows but the matcher does not
		{"GEOIP,CN,G", bad("unsupported type")},
		{"AND,((GEOIP,CN)),G", bad("unsupported type")},
	}
	for _, c := range cases {
		rules, err := Parse(c.line)
		if c.want.err != "" {
			var pe *ParseError
			if err == nil || !asParseError(err, &pe) || pe.Msg != c.want.err || pe.Line != 1 {
				t.Errorf("%q: error %v, want %q on line 1", c.line, err, c.want.err)
			}
			continue
		}
		if err != nil || len(rules) != 1 {
			t.Errorf("%q: %v %v", c.line, rules, err)
			continue
		}
		if got := shapeOf(rules[0]); !reflect.DeepEqual(got, c.want.shape) {
			t.Errorf("%q:\n got  %+v\n want %+v", c.line, got, c.want.shape)
		}
	}
}

func asParseError(err error, pe **ParseError) bool {
	p, ok := err.(*ParseError)
	*pe = p
	return ok
}

// TestParseLineNumbers pins that a blank line, a comment and a CRLF count as lines and that spaces before `#` still make a comment.
func TestParseLineNumbers(t *testing.T) {
	rules, err := Parse("\n  # one\r\n\r\nDOMAIN,a,G\r\n\t\nMATCH,G")
	if err != nil || len(rules) != 2 || rules[0].Line != 4 || rules[1].Line != 6 {
		t.Fatalf("%+v %v", rules, err)
	}
	if _, err := Parse("MATCH,G\n\nDOMAIN,,G"); err == nil || err.Error() != "rule on line 3: no content" {
		t.Errorf("%v", err)
	}
}

func TestParsePortsEdgeCases(t *testing.T) {
	r := func(p ...uint16) []portRange {
		var out []portRange
		for i := 0; i < len(p); i += 2 {
			out = append(out, portRange{p[i], p[i+1]})
		}
		return out
	}
	long := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprint(1000 + i)
		}
		return strings.Join(parts, "/")
	}
	cases := []struct {
		in   string
		want []portRange
		err  string
	}{
		{"80", r(80, 80), ""},
		{"0", r(0, 0), ""},
		{"65535", r(65535, 65535), ""},
		{"080", r(80, 80), ""},
		{"80-90", r(80, 90), ""},
		{"90-80", r(80, 90), ""}, // a descending range is the same range
		{"80-80", r(80, 80), ""},
		{"0-65535", r(0, 65535), ""},
		{"80/443/8000-9000", r(80, 80, 443, 443, 8000, 9000), ""},
		{"80,443,8000-9000", r(80, 80, 443, 443, 8000, 9000), ""},
		{"80,443/8000-9000", r(80, 80, 443, 443, 8000, 9000), ""},
		{" 80 / 443 ", r(80, 80, 443, 443), ""},
		{"80 - 90", r(80, 90), ""},
		{"[80]", r(80, 80), ""},
		{"[80-90]", r(80, 90), ""},
		{"80//443", r(80, 80, 443, 443), ""}, // empty pieces are skipped
		{"80/", r(80, 80), ""},
		{"/80", r(80, 80), ""},
		{"80,,443", r(80, 80, 443, 443), ""},
		{"80-90/85-95", r(80, 90, 85, 95), ""}, // overlapping ranges are both kept
		{"80/80", r(80, 80, 80, 80), ""},
		{"", nil, "no ports"},
		{"   ", nil, "no ports"},
		{"/", nil, "no ports"},
		{",", nil, "no ports"},
		{"* ", nil, "no ports"},
		{"*", nil, "no ports"},
		{"*/80", nil, "invalid port"},
		{"/*/", nil, "invalid port"},
		{"65536", nil, "invalid port"},
		{"99999", nil, "invalid port"},
		{"-1", nil, "invalid port"},
		{"80-", nil, "invalid port"},
		{"-80", nil, "invalid port"},
		{"+80", nil, "invalid port"},
		{"0x50", nil, "invalid port"},
		{"8_0", nil, "invalid port"},
		{"a", nil, "invalid port"},
		{"80-90-100", nil, "invalid port range"},
		{"80--90", nil, "invalid port range"},
		{"80/443/x", nil, "invalid port"},
	}
	for _, c := range cases {
		got, err := parsePorts(c.in)
		switch {
		case c.err != "":
			if err == nil || err.Error() != c.err {
				t.Errorf("%q: error %v, want %q", c.in, err, c.err)
			}
		case err != nil || !reflect.DeepEqual(got, c.want):
			t.Errorf("%q: got %v %v, want %v", c.in, got, err, c.want)
		}
	}
	// The cap on a list is ours (maxPortRanges); empty pieces do not count toward it.
	if got, err := parsePorts(long(maxPortRanges) + "//"); err != nil || len(got) != maxPortRanges {
		t.Errorf("%d ranges: %d %v", maxPortRanges, len(got), err)
	}
	if _, err := parsePorts(long(maxPortRanges + 1)); err == nil || err.Error() != "too many ranges" {
		t.Errorf("%d ranges: %v", maxPortRanges+1, err)
	}
}

// TestPortRulesEndToEnd pins the port lists through the whole rule path: where the comma belongs to the line and not to the list.
func TestPortRulesEndToEnd(t *testing.T) {
	m := compile(t, "DST-PORT,80/443/8000-9000,A\nDST-PORT,90-80,B\nSRC-PORT, 53 ,C\nMATCH,Z", nil)
	cases := []struct {
		meta Meta
		want int
	}{
		{Meta{DstPort: 80}, 0}, {Meta{DstPort: 443}, 0}, {Meta{DstPort: 8500}, 0}, {Meta{DstPort: 9001}, 3},
		{Meta{DstPort: 85}, 1}, {Meta{DstPort: 81}, 1}, {Meta{DstPort: 91}, 3}, {Meta{SrcPort: 53}, 2},
	}
	for _, c := range cases {
		c := c
		if got := first(m, &c.meta); got != c.want {
			t.Errorf("%+v: rule %d, want %d", c.meta, got, c.want)
		}
	}
	// the second field is the target, the third a parameter: a valid line
	if _, err := Compile("DST-PORT,80,443,G", nil); err != nil {
		t.Errorf("DST-PORT,80,443,G: %v", err)
	}
	for _, text := range []string{"DST-PORT,80-,G", "DST-PORT,,G", "DST-PORT,1-2-3,G"} {
		if _, err := Compile(text, nil); err == nil {
			t.Errorf("%q compiled", text)
		}
	}
}

func TestLogicNestingIsBounded(t *testing.T) {
	nest := func(n int) string {
		return strings.Repeat("NOT,((", n) + "DOMAIN,x.example" + strings.Repeat("))", n)
	}
	if _, err := Parse(nest(maxLogicDepth) + ",T"); err != nil {
		t.Fatalf("depth %d: %v", maxLogicDepth, err)
	}
	var pe *ParseError
	if _, err := Parse(nest(maxLogicDepth+1) + ",T"); !errors.As(err, &pe) || pe.Line != 1 || strings.Contains(pe.Error(), "x.example") {
		t.Fatalf("one level over: %v", err)
	}
	// The case that was quadratic: it must now fail fast and say nothing of the content.
	start := time.Now()
	if _, err := Parse(nest(50000) + ",T"); err == nil {
		t.Fatal("50000 levels parsed")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}
