package dns

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// flightGroup merges concurrent identical queries into one upstream round trip. The shared lookup runs on its own
// context, not on the first caller's: a caller that gives up leaves the others waiting, and the lookup is cancelled only
// when nobody waits for it any more.
type flightGroup struct {
	mu sync.Mutex
	m  map[flightKey]*flight
}

// flightKey is a question in one generation of the Resolver (Reset starts a new one): a query after a network change
// never joins a lookup that was asked on the old network.
type flightKey struct {
	cacheKey
	gen uint64
}

type flight struct {
	done    chan struct{}
	msg     *dns.Msg
	err     error
	waiters int
	cancel  context.CancelFunc
}

func (g *flightGroup) do(ctx context.Context, k flightKey, timeout time.Duration, fn func(context.Context) (*dns.Msg, error)) (*dns.Msg, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = map[flightKey]*flight{}
	}
	f := g.m[k]
	if f == nil {
		// Preserve passive owner metadata, without inheriting the first caller's deadline or cancellation: other callers
		// may still need this shared flight after that caller has left.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		f = &flight{done: make(chan struct{}), cancel: cancel}
		g.m[k] = f
		go func() {
			f.msg, f.err = fn(fctx)
			cancel()
			g.mu.Lock()
			if g.m[k] == f {
				delete(g.m, k)
			}
			g.mu.Unlock()
			close(f.done)
		}()
	}
	f.waiters++
	g.mu.Unlock()

	select {
	case <-f.done:
		return f.msg, f.err
	case <-ctx.Done():
		g.mu.Lock()
		f.waiters--
		last := f.waiters == 0
		if last && g.m[k] == f {
			delete(g.m, k) // a caller arriving now starts its own lookup instead of joining one that is being cancelled
		}
		g.mu.Unlock()
		if last {
			f.cancel()
		}
		return nil, ctx.Err()
	}
}
