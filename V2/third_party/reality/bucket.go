package reality

import (
	"sync"
	"time"
)

// bucket is a token bucket that takes the place of github.com/juju/ratelimit
// (LGPL-3.0), which this package used only to throttle fallback connections.
// Our file, written from the behaviour the caller relies on: Wait takes count
// tokens at once and sleeps until the deficit has been refilled.
type bucket struct {
	mu       sync.Mutex
	rate     float64 // tokens per second
	capacity float64
	avail    float64
	last     time.Time
}

func newBucket(rate float64, capacity int64) *bucket {
	return &bucket{rate: rate, capacity: float64(capacity), avail: float64(capacity), last: time.Now()}
}

func (b *bucket) Wait(count int64) {
	b.mu.Lock()
	now := time.Now()
	b.avail += now.Sub(b.last).Seconds() * b.rate
	if b.avail > b.capacity {
		b.avail = b.capacity
	}
	b.last = now
	b.avail -= float64(count)
	var wait time.Duration
	if b.avail < 0 {
		wait = time.Duration(-b.avail / b.rate * float64(time.Second))
	}
	b.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
}
