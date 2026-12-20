package rule

import (
	"fmt"
	"strings"
	"testing"
)

func keywordRules(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "DOMAIN-KEYWORD,word%05d,REJECT\n", i)
	}
	return b.String()
}

func TestKeywordPriority(t *testing.T) {
	text := "AND,((DOMAIN-KEYWORD,end),(DST-PORT,80)),one\nDOMAIN-SUFFIX,end,two\nDOMAIN-KEYWORD,start,three\nDOMAIN-KEYWORD,star,four\nDOMAIN-KEYWORD,start,five\n" + keywordRules(40) + "MATCH,six"
	m, err := Compile(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rustKeywords && m.steps[0].doms.keywords == nil {
		t.Fatal("index not installed")
	}
	for _, port := range []uint16{80, 443} {
		meta := Meta{Domain: "start.word00010.end", DstPort: port}
		for from := 0; from < len(m.rules); from++ {
			want := 45
			for _, i := range []int{0, 1, 2, 3, 4, 15} {
				if i >= from && (i != 0 || port == 80) {
					want = i
					break
				}
			}
			if got := m.Next(&meta, from); got != want {
				t.Fatalf("from=%d port=%d got=%d want=%d", from, port, got, want)
			}
		}
	}
}

func BenchmarkDomainKeywords(b *testing.B) {
	for _, n := range []int{32, 256, 4096} {
		m, err := Compile(keywordRules(n)+"MATCH,DIRECT", nil)
		if err != nil {
			b.Fatal(err)
		}
		hosts := []string{"www.miss.example", "word00000.example", fmt.Sprintf("api.word%05d.example", n-1), "other.test"}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var meta Meta
			for i := 0; b.Loop(); i++ {
				meta.Domain = hosts[i%len(hosts)]
				m.Next(&meta, 0)
			}
		})
	}
}

// Differential coverage for a large ordered list with overlaps, AND filters,
// exact names and suffixes. Compare every resume point with the scalar nodes.
func TestKeywordIndexAgainstScalar(t *testing.T) {
	var buf strings.Builder
	for i := 0; i < 100; i++ {
		switch i % 7 {
		case 0:
			fmt.Fprintf(&buf, "DOMAIN,api%d.test,DIRECT\n", i%9)
		case 1:
			fmt.Fprintf(&buf, "DOMAIN-SUFFIX,site%d.test,REJECT\n", i%6)
		case 2:
			fmt.Fprintf(&buf, "AND,((DOMAIN-KEYWORD,api),(DST-PORT,%d)),DIRECT\n", i+1)
		default:
			fmt.Fprintf(&buf, "DOMAIN-KEYWORD,%d,REJECT\n", i%13)
		}
	}
	m, err := Compile(buf.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	scalar := make([]node, len(m.rules))
	for i := range m.rules {
		scalar[i], err = newNode(&m.rules[i], nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, host := range []string{"api2.test", "api.site3.test", "api11.site4.test", "api.site22.test", "a\x0012", "", "unmatched.test"} {
		for _, port := range []uint16{3, 10, 443} {
			meta := Meta{Domain: host, DstPort: port}
			want := -1
			for from := len(scalar) - 1; from >= 0; from-- {
				if scalar[from].eval(&meta) {
					want = from
				}
				if got := m.Next(&meta, from); got != want {
					t.Fatalf("host=%q port=%d from=%d got=%d want=%d", host, port, from, got, want)
				}
			}
		}
	}
}
