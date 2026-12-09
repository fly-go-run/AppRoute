package ruleset

import (
	"os"
	"testing"
)

func BenchmarkLoadGeositeCN(b *testing.B) {
	buf, err := os.ReadFile("../../TransparentProxy/RuleSets/geosite-cn.txt")
	if err != nil {
		b.Skip(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Load(buf, Domain, Text, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
