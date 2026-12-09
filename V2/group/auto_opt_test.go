package group

import (
	"errors"
	"testing"
	"time"
)

func TestAutoGroupNoteSuccessZeroLockFastPath(t *testing.T) {
	m := newFM("A")
	m.set(true, 10)
	g, err := NewAuto("AUTO", []Checked{m}, AutoOptions{
		Mode:           ModeURLTest,
		Timeout:        time.Second,
		MaxFailedTimes: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if g.hasFailures.Load() {
		t.Fatal("new AutoGroup should start with hasFailures=false")
	}

	// Lock failMu and call noteSuccess(): must return immediately without contending on failMu.
	g.failMu.Lock()
	done := make(chan struct{})
	go func() {
		g.noteSuccess()
		close(done)
	}()
	select {
	case <-done:
		g.failMu.Unlock()
	case <-time.After(time.Second):
		g.failMu.Unlock()
		t.Fatal("noteSuccess blocked on failMu when hasFailures was false")
	}

	// Record a failure, then clear it via noteSuccess().
	g.noteFailure(m, errors.New("boom"))
	if !g.hasFailures.Load() {
		t.Fatal("expected hasFailures=true after noteFailure")
	}
	g.noteSuccess()
	if g.hasFailures.Load() || g.failedTimes != 0 {
		t.Fatalf("expected failures cleared after noteSuccess: hasFailures=%v failedTimes=%d", g.hasFailures.Load(), g.failedTimes)
	}
}

func BenchmarkAutoGroupNoteSuccessFastPath(b *testing.B) {
	m := newFM("A")
	m.set(true, 10)
	g, err := NewAuto("AUTO", []Checked{m}, AutoOptions{Mode: ModeURLTest})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g.noteSuccess()
	}
}
