package engine

import (
	"container/list"
	"context"
	"time"

	V2DNS "github.com/fly-go-run/AppRoute/V2/dns"
)

// DNSDiagnosticCounters describes logical resolver questions, including each coalesced caller, not upstream packets.
// Every field is a number; query contents and error text never cross this boundary.
type DNSDiagnosticCounters struct {
	Started          uint64 `json:"started,omitempty"`
	Completed        uint64 `json:"completed,omitempty"`
	Pending          uint64 `json:"pending,omitempty"`
	OldestPendingMs  uint64 `json:"oldestPendingMs,omitempty"`
	TrackingDrops    uint64 `json:"trackingDrops,omitempty"`
	CacheHits        uint64 `json:"cacheHits,omitempty"`
	NoError          uint64 `json:"noError,omitempty"`
	NoData           uint64 `json:"noData,omitempty"`
	NXDomain         uint64 `json:"nxDomain,omitempty"`
	Servfail         uint64 `json:"servfail,omitempty"`
	Refused          uint64 `json:"refused,omitempty"`
	OtherResponses   uint64 `json:"otherResponses,omitempty"`
	Malformed        uint64 `json:"malformed,omitempty"`
	Timeouts         uint64 `json:"timeouts,omitempty"`
	Cancelled        uint64 `json:"cancelled,omitempty"`
	Errors           uint64 `json:"errors,omitempty"`
	ElapsedCount     uint64 `json:"elapsedCount,omitempty"`
	ElapsedSumMs     uint64 `json:"elapsedSumMs,omitempty"`
	ElapsedMaxMs     uint64 `json:"elapsedMaxMs,omitempty"`
	StaleCompletions uint64 `json:"staleCompletions,omitempty"`
}

const diagnosticDNSLimit = 4096

var diagnosticDNSRoles = [...]string{"plain", "direct", "bootstrap", "domestic", "proxy", "unknown"}

type diagnosticDNSRole struct {
	counters DNSDiagnosticCounters
	pending  list.List // *diagnosticDNSQuery in admission order, under the run's mutex
}

type diagnosticDNSState struct {
	roles   [len(diagnosticDNSRoles)]diagnosticDNSRole
	pending int
}

type diagnosticDNSQuery struct {
	run        *networkDiagnosticRun
	role       int
	generation uint64
	at         time.Time
	element    *list.Element // nil after completion, protected by run.mu
}

func diagnosticDNSRoleIndex(role string) int {
	for i, allowed := range diagnosticDNSRoles {
		if role == allowed {
			return i
		}
	}
	return len(diagnosticDNSRoles) - 1
}

// Resolver construction may precede core-start. Capture the run on each query, not when the resolver is made; an
// explicitly bound old/nil owner is preserved by diagnosticOwner and never falls into the replacement run.
func observeDNS(role string) V2DNS.QueryObserver {
	index := diagnosticDNSRoleIndex(role)
	return func(ctx context.Context) func(V2DNS.QueryObservation) {
		d := diagnosticOwner(ctx)
		if d == nil {
			return nil
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.stopped.Load() {
			return nil
		}
		r := &d.dns.roles[index]
		if d.dns.pending >= diagnosticDNSLimit {
			r.counters.TrackingDrops++
			return nil
		}
		q := &diagnosticDNSQuery{run: d, role: index, generation: d.generation, at: time.Now()}
		q.element = r.pending.PushBack(q)
		r.counters.Started++
		d.dns.pending++
		return q.complete
	}
}

func (q *diagnosticDNSQuery) complete(o V2DNS.QueryObservation) {
	d := q.run
	d.mu.Lock()
	defer d.mu.Unlock()
	if q.element == nil {
		return
	}
	r := &d.dns.roles[q.role]
	r.pending.Remove(q.element)
	q.element = nil
	d.dns.pending--
	if d.stopped.Load() {
		return
	}
	c := &r.counters
	c.Completed++
	ms := uint64(max(o.Elapsed.Milliseconds(), 0))
	c.ElapsedCount++
	c.ElapsedSumMs += ms
	c.ElapsedMaxMs = max(c.ElapsedMaxMs, ms)
	if q.generation != d.generation {
		c.StaleCompletions++
		return
	}
	if o.CacheHit {
		c.CacheHits++
	}
	switch o.Result {
	case V2DNS.QueryNoError:
		c.NoError++
		if o.NoData {
			c.NoData++
		}
	case V2DNS.QueryNXDomain:
		c.NXDomain++
	case V2DNS.QueryServfail:
		c.Servfail++
	case V2DNS.QueryRefused:
		c.Refused++
	case V2DNS.QueryOtherResponse:
		c.OtherResponses++
	case V2DNS.QueryMalformed:
		c.Malformed++
	case V2DNS.QueryTimeout:
		c.Timeouts++
	case V2DNS.QueryCancelled:
		c.Cancelled++
	default:
		c.Errors++
	}
}

// Called under run.mu by the ordinary core window/stop flush. The core's TCP heartbeat is sufficient when all DNS
// roles are idle, so empty role records do not spend the file's bounded history.
func (d *networkDiagnosticRun) flushDNSLocked(now time.Time, windowMs int64) {
	for i := range d.dns.roles {
		r := &d.dns.roles[i]
		v := r.counters
		v.Pending = uint64(r.pending.Len())
		if first := r.pending.Front(); first != nil {
			v.OldestPendingMs = uint64(max(now.Sub(first.Value.(*diagnosticDNSQuery).at).Milliseconds(), 0))
		}
		if v == (DNSDiagnosticCounters{}) {
			continue
		}
		d.enqueueLocked(NetworkDiagnostic{Event: "dns-window", DNSRole: diagnosticDNSRoles[i], DNS: &v,
			Generation: d.generation, WindowMs: windowMs, Connectivity: d.connectivity}, now)
		r.counters = DNSDiagnosticCounters{}
	}
}
