package vless

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
)

// Xray's log calls neither reach a handler nor build their message while ours is registered.
func TestXrayLoggingIsQuietAndCheap(t *testing.T) {
	if got := log.GetSeverity(); got != log.Severity_Unknown {
		t.Fatalf("severity %v: Xray would build messages for it", got)
	}
	ctx := context.Background()
	allocs := testing.AllocsPerRun(1000, func() {
		errors.LogInfo(ctx, "tunneling request to ", "example.com:443", " via ", 1)
		errors.LogDebugInner(ctx, nil, "padding ", 3)
	})
	// The arguments are boxed into the variadic slice (and nothing else happens).
	if allocs > 2 {
		t.Errorf("%.0f allocations for two suppressed log calls", allocs)
	}
}

// plainDiscard is the handler this package had before it reported a severity: it drops the message, after Xray built it.
type plainDiscard struct{}

func (plainDiscard) Handle(log.Message) {}

func BenchmarkSuppressedXrayLog(b *testing.B) {
	ctx := context.Background()
	run := func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			errors.LogInfo(ctx, "tunneling request to ", "example.com:443", " via ", i)
		}
	}
	b.Run("severity-unknown", run)
	b.Run("handler-without-severity", func(b *testing.B) {
		log.RegisterHandler(plainDiscard{})
		defer log.RegisterHandler(discardLog{})
		run(b)
	})
}
