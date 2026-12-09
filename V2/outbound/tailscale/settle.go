package tailscale

import (
	"sync"
	"time"
)

// Streams closed in the last settleSpan may still be in the stack (shortenLingering: TIME_WAIT 2 s, FIN_WAIT_2 5 s).
// Close waits for them to go when there were more than settleCount opened in one window; fewer are harmless. The window
// is tumbling, so a burst that straddles two of them counts at most twice settleCount, still far below the 512 packets
// the stack's queue holds.
const (
	settleSpan  = 6 * time.Second
	settleCount = 200
)

type openWindow struct {
	mu    sync.Mutex
	start time.Time
	last  time.Time
	n     int
}

func (w *openWindow) add() {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if now.Sub(w.start) > settleSpan {
		w.start, w.n = now, 0
	}
	w.n++
	w.last = now
}

// settleDelay is how long Close should wait before shutting the stack down.
func (w *openWindow) settleDelay() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n <= settleCount {
		return 0
	}
	return max(0, settleSpan-time.Since(w.last))
}
