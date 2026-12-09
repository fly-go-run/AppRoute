package dispatch

import (
	"context"
	"math/rand/v2"
	"time"
)

// backoff spaces the attempts of one dial: 10 ms, doubling up to 1 s, each wait a random point between the minimum and
// the step so a burst of failing flows does not retry in lockstep.
type backoff struct{ n int }

const (
	backoffMin = 10 * time.Millisecond
	backoffMax = time.Second
)

// wait sleeps for the next step. It returns false when ctx ended first (the dial's deadline), so the caller stops.
func (b *backoff) wait(ctx context.Context) bool {
	step := backoffMin << min(b.n, 7)
	b.n++
	if step > backoffMax {
		step = backoffMax
	}
	d := backoffMin + rand.N(step-backoffMin+1)
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
