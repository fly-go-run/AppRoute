package engine

import "testing"

// The registry sits on every flow's path: one Join, the byte counting of the relay (two adds per packet), one Close. V2-R9 S3
// recorded these against mihomo's statistic manager (docs/specs/V2-R9-standalone.md, S3 implementation record).

func BenchmarkRegistryJoinLeave(b *testing.B) {
	reg := newConnRegistry()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		chain := []string{"节点选择", "香港 01"}
		for pb.Next() {
			tr := reg.Join(ConnInfo{Network: "tcp", Rule: "Match", Chain: chain}, nil, func() {})
			_ = tr.Close()
		}
	})
}

func BenchmarkRegistryCountBytes(b *testing.B) {
	reg := newConnRegistry()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		tr := reg.Join(ConnInfo{Network: "tcp"}, nil, func() {})
		for pb.Next() {
			tr.AddUp(1400)
			tr.AddDown(1400)
		}
		_ = tr.Close()
	})
}

func BenchmarkRegistrySnapshot1000(b *testing.B) {
	reg := newConnRegistry()
	for range 1000 {
		reg.Join(ConnInfo{Network: "tcp", Chain: []string{"节点选择", "香港 01"}}, nil, func() {})
	}
	b.ReportAllocs()
	for b.Loop() {
		reg.Connections()
	}
}
