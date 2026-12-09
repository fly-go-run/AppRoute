package group

import (
	"context"
	"testing"
)

// The group's own cost with fake members (a pipe per dial dominates); the comparison with mihomo is in core/engine
// (BenchmarkAutoDial).
func BenchmarkAutoDialRace(b *testing.B) {
	for _, mode := range []Mode{ModeURLTest, ModeFallback} {
		a, c := newFM("A"), newFM("B")
		a.set(true, 50)
		c.set(true, 60)
		g, _ := NewAuto("G", []Checked{a, c}, AutoOptions{Mode: mode, URL: "u"})
		b.Run(map[Mode]string{ModeURLTest: "urltest", ModeFallback: "fallback"}[mode], func(b *testing.B) {
			ctx := context.Background()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				r, err := g.DialTCP(ctx, &Dial{})
				if err != nil {
					b.Fatal(err)
				}
				_ = r.Conn.Close()
			}
		})
	}
}
