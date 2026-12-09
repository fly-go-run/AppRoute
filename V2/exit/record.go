package exit

import (
	"sync"
	"time"
)

// Record is the shared health history of a node. Its zero value is ready for use.
type Record struct {
	mu     sync.RWMutex
	urls   map[string]recordURL
	latest []Delay
}
type recordURL struct {
	alive   bool
	history []Delay
}

func (r *Record) Health(url string) Health {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.urls[url]
	if !ok {
		return Health{Alive: true, Delay: 0xffff}
	}
	d := uint16(0xffff)
	if len(v.history) > 0 && v.history[len(v.history)-1].Delay > 0 {
		d = v.history[len(v.history)-1].Delay
	}
	return Health{Alive: v.alive, Delay: d}
}

// Add records a completed, current-network probe; callers discard cancelled or stale probes.
func (r *Record) Add(url string, delay uint16, alive bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.urls == nil {
		r.urls = map[string]recordURL{}
	}
	v := r.urls[url]
	v.alive = alive
	if !alive {
		delay = 0
	}
	sample := Delay{Time: time.Now(), Delay: delay}
	r.latest = append(r.latest, sample)
	if len(r.latest) > 10 {
		r.latest = append([]Delay(nil), r.latest[len(r.latest)-10:]...)
	}
	v.history = append(v.history, sample)
	if len(v.history) > 10 {
		v.history = append([]Delay(nil), v.history[len(v.history)-10:]...)
	}
	r.urls[url] = v
}
func (r *Record) History() []Delay {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Delay(nil), r.latest...)
}
