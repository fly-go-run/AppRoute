package group

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// NoDelay is the delay of a member that has none to show: it never answered, or its last check failed.
const NoDelay = 0xffff

// Env is what a group needs to know about the world; the engine owns it (docs/specs/N3: no automatic checks while the
// network is down or settling). Every field may be nil.
type Env struct {
	// ChecksEnabled: automatic checks (background, lazy, started by failed dials, queued tasks that begin late) may run.
	// A manual test is not subject to it. nil: always.
	ChecksEnabled func() bool
	// Generation changes whenever the network did; a check's result is committed only for the generation it began under.
	Generation func() uint64
	// FastFailover: race the next member when the current one is slow to answer. nil: on.
	FastFailover func() bool
}

func (e Env) enabled() bool { return e.ChecksEnabled == nil || e.ChecksEnabled() }
func (e Env) generation() uint64 {
	if e.Generation == nil {
		return 0
	}
	return e.Generation()
}
func (e Env) failover() bool { return e.FastFailover == nil || e.FastFailover() }

// checkParallel is how many members are measured at once in one check.
const checkParallel = 10

// checkReuse is how long a finished check answers a plain Check without running again.
const checkReuse = time.Second

type checkerOptions struct {
	url      string
	expected string
	interval time.Duration // 0: no background checks
	lazy     bool          // background checks only while the group was used within one interval
	timeout  time.Duration // one member's probe: dial, TLS and the response together
	reuse    time.Duration // a plain check within this of the last one's end joins it
	env      Env
	done     func() // after each finished check
}

// checker measures a group's members. One check at a time; Check joins one in flight, CheckFresh never reuses one.
type checker struct {
	members []Checked
	o       checkerOptions

	lastTouch atomic.Int64 // unix nanoseconds of the last use of the group

	mu       sync.Mutex
	flight   *checkFlight
	finished time.Time
	closed   bool

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

type checkFlight struct{ done chan struct{} }

func newChecker(members []Checked, o checkerOptions) *checker {
	ctx, cancel := context.WithCancel(context.Background())
	return &checker{members: members, o: o, ctx: ctx, cancel: cancel}
}

func (c *checker) touch() { c.lastTouch.Store(time.Now().UnixNano()) }

// start begins the background loop: one check at once, then one per interval (lazy: only while used). It starts once.
func (c *checker) start() {
	if c.o.interval <= 0 {
		return
	}
	c.once.Do(func() {
		go func() {
			go c.run(false)
			tick := time.NewTicker(c.o.interval)
			defer tick.Stop()
			for {
				select {
				case <-tick.C:
					if !c.o.lazy || time.Since(time.Unix(0, c.lastTouch.Load())) < c.o.interval {
						c.run(false)
					}
				case <-c.ctx.Done():
					return
				}
			}
		}()
	})
}

// close ends the loop and cancels the probes in flight; later checks do nothing.
func (c *checker) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.cancel()
}

// run is one automatic check. fresh: wait for the one in flight (it began on whatever network was there then), ignore
// the result that ended a moment ago, and measure anew; a check another caller started meanwhile is joined. Not fresh: join
// the one in flight, or take the result of one that ended within checkReuse.
func (c *checker) run(fresh bool) {
	c.runCheck(fresh, c.batch)
}

func (c *checker) runCheck(fresh bool, measure func()) {
	if len(c.members) == 0 || !c.o.env.enabled() {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if fresh {
		if old := c.flight; old != nil {
			c.mu.Unlock()
			<-old.done
			c.mu.Lock()
			if next := c.flight; next != nil && next != old {
				c.mu.Unlock()
				<-next.done
				return
			}
			if c.closed {
				c.mu.Unlock()
				return
			}
		}
	} else {
		if f := c.flight; f != nil {
			c.mu.Unlock()
			<-f.done
			return
		}
		if !c.finished.IsZero() && time.Since(c.finished) < c.o.reuse {
			c.mu.Unlock()
			return
		}
	}
	f := &checkFlight{done: make(chan struct{})}
	c.flight = f
	c.mu.Unlock()

	measure()

	c.mu.Lock()
	if c.flight == f {
		c.flight = nil
	}
	c.finished = time.Now()
	c.mu.Unlock()
	close(f.done)
	if c.o.done != nil {
		c.o.done()
	}
}

// batch probes every member, a few at a time. The generation is taken once for the whole batch: a member queued behind the
// limit starts after an offline event and still answers for the network the batch began on.
func (c *checker) batch() {
	// A check that waited for an earlier one can begin after the network went away.
	if !c.o.env.enabled() {
		return
	}
	generation := c.o.env.generation()
	slots := make(chan struct{}, checkParallel)
	var wg sync.WaitGroup
	for _, m := range c.members {
		slots <- struct{}{}
		// Queued behind the limit: look at the switch again when the task really starts.
		if !c.o.env.enabled() || c.ctx.Err() != nil || generation != c.o.env.generation() {
			<-slots
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			ctx, cancel := context.WithTimeout(c.ctx, c.o.timeout)
			defer cancel()
			_, _ = m.Probe(ctx, c.o.url, c.o.expected, generation)
		}()
	}
	wg.Wait()
}
