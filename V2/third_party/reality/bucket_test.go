package reality

import (
	"testing"
	"time"
)

func TestBucketThrottles(t *testing.T) {
	b := newBucket(100_000, 10_000) // 100 kB/s, 10 kB burst
	start := time.Now()
	b.Wait(10_000) // the burst is free
	if time.Since(start) > 50*time.Millisecond {
		t.Fatalf("burst waited %v", time.Since(start))
	}
	b.Wait(50_000) // 50 kB more at 100 kB/s: about half a second
	if d := time.Since(start); d < 400*time.Millisecond || d > 800*time.Millisecond {
		t.Fatalf("50 kB took %v, want about 500ms", d)
	}
}
