package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
	V2F "github.com/fly-go-run/AppRoute/V2/fakeip"
	log "github.com/fly-go-run/AppRoute/core/internal/corelog"
	D "github.com/miekg/dns"
)

// Enhanced mode (docs/specs/E0-enhanced-mode-prototype.md): a DNS proxy provider in the extension answers the system's
// A queries with fake IPs from this core's pool, so a flow that reaches the transparent proxy with only a fake IP can
// be turned back into the domain the app asked for. It is off unless SetEnhancedMode ran before Start; with it off
// nothing in this file runs and the generated configuration is exactly what it was.
//
// Issuing new fake IPs and recognising the ones already out are separate: apps keep a fake IP for as long as they keep
// their DNS answer (and the OS may cache it), so after the switch goes off the core still restores the mappings it has
// (EnhancedRestoreOnly) and the extension still never hands such a flow to the system. No new fake answer is issued then.

// DefaultFakeIPRange is the standard benchmark-network range (RFC 2544) used by Clash/Surge/Shadowrocket clients.
const DefaultFakeIPRange = "198.18.0.1/16"

// EnhancedMode says what the next Start builds.
type EnhancedMode int

const (
	// EnhancedOff: the plain DNS service the core always had.
	EnhancedOff EnhancedMode = 0
	// EnhancedOn: the fake-ip DNS service; DNSExchange issues fake IPs and flows to them are restored.
	EnhancedOn EnhancedMode = 1
	// EnhancedRestoreOnly: the same pool (kept on disk) so flows to a fake IP issued earlier are still restored or
	// fail with "fake-ip-missing", but DNSExchange answers nothing.
	EnhancedRestoreOnly EnhancedMode = 2
)

// ErrNotFake is returned by DNSExchange for a query the core does not answer with a fake: the caller forwards the
// original query unchanged to the server the system chose.
var ErrNotFake = errors.New("query is not answered with a fake ip")

var defaultFakePrefix = netip.MustParsePrefix(DefaultFakeIPRange).Masked()

var enhanced struct {
	mu        sync.Mutex
	mode      EnhancedMode
	fakeRange string
}

// enhancedFakePrefix caches the masked netip.Prefix of enhanced.fakeRange for lock-free reads on the hot path.
var enhancedFakePrefix atomic.Pointer[netip.Prefix]

func init() {
	p := defaultFakePrefix
	enhancedFakePrefix.Store(&p)
}

var (
	// fakeActive: the running core has a fake-ip pool (EnhancedOn or EnhancedRestoreOnly).
	fakeActive atomic.Bool
	// fakeIssuing: the running core answers DNS queries with fake IPs (EnhancedOn).
	fakeIssuing atomic.Bool
)

// fakeQuery orders DNS queries against the core's lifecycle. A query holds it shared from the check of the running
// state to the end of the exchange; stop, reload, the periodic save and (through stop) every start take it exclusively,
// so a query never allocates from a pool whose cursor was already saved (the next start would hand that address to
// another domain) and the pool is never rebuilt under a query.
var fakeQuery sync.RWMutex

// SetEnhancedMode chooses what the next Start builds and the range of the fake IPs (an IPv4 prefix; empty =
// DefaultFakeIPRange). The setting is kept until changed, so every later Start and Reload uses it.
func SetEnhancedMode(mode EnhancedMode, fakeRange string) error {
	if fakeRange == "" {
		fakeRange = DefaultFakeIPRange
	}
	prefix, err := netip.ParsePrefix(fakeRange)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("invalid fake ip range")
	}
	if mode < EnhancedOff || mode > EnhancedRestoreOnly {
		return fmt.Errorf("invalid enhanced mode")
	}
	masked := prefix.Masked()
	enhanced.mu.Lock()
	defer enhanced.mu.Unlock()
	enhanced.mode, enhanced.fakeRange = mode, fakeRange
	enhancedFakePrefix.Store(&masked)
	return nil
}

func enhancedSettings() (mode EnhancedMode, fakeRange string) {
	enhanced.mu.Lock()
	defer enhanced.mu.Unlock()
	if enhanced.fakeRange == "" {
		return enhanced.mode, DefaultFakeIPRange
	}
	return enhanced.mode, enhanced.fakeRange
}

// DNSExchange answers one DNS query message with the core's fake-ip service (resolver.ServeMsg: a plain exchange would
// skip the fake-ip middleware):
//
//   - A: a fake IP;
//   - AAAA, HTTPS, SVCB: an empty NOERROR (no IPv6 pool in E0; HTTPS records would reveal real addresses and ECH keys);
//   - use-application-dns.net: NXDOMAIN, which switches off only Firefox's automatic DoH.
//
// Anything else returns ErrNotFake (never a lookup through the core's resolvers: that would send a name the system
// meant for its own resolver to public ones). The same error comes back while the core is not running or was started
// without issuing (EnhancedOff, EnhancedRestoreOnly). Safe for concurrent use; stop and reload wait for queries in flight.
func DNSExchange(query []byte) ([]byte, error) {
	fakeQuery.RLock()
	defer fakeQuery.RUnlock()
	if !running.Load() || !fakeIssuing.Load() {
		return nil, ErrNotFake
	}
	var req D.Msg
	if err := req.Unpack(query); err != nil {
		return nil, err
	}
	if len(req.Question) != 1 || req.Opcode != D.OpcodeQuery || req.Question[0].Qclass != D.ClassINET {
		return nil, ErrNotFake
	}
	s := cur.Load()
	if s == nil || s.names == nil || s.names.pool == nil {
		return nil, ErrNotFake
	}
	resp, err := (V2D.Local{Records: s.names, Pool: s.names.pool}).Answer(&req)
	if err != nil {
		return nil, ErrNotFake
	}
	return resp.Pack()
}

// Each allocation appends its mapping and cursor. Sync also makes those
// appends durable. Mobile shares the existing minute timer for this work.
var fakeStateInterval = 30 * time.Second

var fakeState struct {
	mu   sync.Mutex
	stop chan struct{}
}

func startFakePoolSaver() {
	fakeState.mu.Lock()
	defer fakeState.mu.Unlock()
	stopFakePoolSaverLocked()
	stop := make(chan struct{})
	fakeState.stop = stop
	interval := fakeStateInterval
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				fakeQuery.Lock()
				if fakeActive.Load() { // a stop may have run between the tick and the lock
					syncFakePool()
				}
				fakeQuery.Unlock()
			}
		}
	}()
}

func stopFakePoolSaverLocked() {
	if fakeState.stop != nil {
		close(fakeState.stop)
		fakeState.stop = nil
	}
}

// saveChangedFakePool skips clean files but keeps retrying failed saves,
// including the confirmation that clears a previous persistence warning.
func saveChangedFakePool() {
	if !fakeActive.Load() {
		return
	}
	fakeQuery.Lock()
	defer fakeQuery.Unlock()
	n := liveNames()
	if !fakeActive.Load() || n == nil || n.pool == nil {
		return
	}
	if failing, _ := fakePersistStatus(); failing || n.pool.NeedsSync() {
		syncFakePool()
	}
}

// quiesceFakeQueries blocks new DNS queries and waits for those in flight; call the result to let them continue.
// Reload holds it while it swaps rules and saves the pool, so a rebuilt pool restores from a cursor no query has passed.
func quiesceFakeQueries() (release func()) {
	fakeQuery.Lock()
	return fakeQuery.Unlock
}

// persistFakePoolLocked saves the pool's cursor. The caller holds fakeQuery exclusively. A no-op unless the running core
// has a fake pool.
func persistFakePoolLocked() {
	if fakeActive.Load() {
		syncFakePool()
	}
}

func syncFakePool() {
	if n := liveNames(); n != nil && n.pool != nil {
		sampleFakePersist(n.pool, n.pool.Sync(), true)
	}
}

// Persistence health. The pool keeps answering from memory when its file cannot be written (a full disk, a read-only
// home), so nothing fails at that moment; the mappings are simply gone at the next restart and apps that still hold a
// fake IP then fail with fake-ip-missing. The state is therefore reported (Status().fakeIPPersistFailing) and logged
// once per episode. It is set by any write error since the last look and cleared only by a save that went through with
// no new error, so a status poll between two saves does not make it flap.
var fakePersist struct {
	mu      sync.Mutex
	pool    *V2F.Pool // the pool the counters belong to: a rebuilt pool starts at zero
	seen    uint64
	errors  uint64
	failing bool
}

// sampleFakePersist looks at pool's error counter. err is the result of the Sync or Close just made (nil for a plain look);
// mayClear says a clean result ends the episode (a save, not a status poll).
func sampleFakePersist(pool *V2F.Pool, err error, mayClear bool) {
	fakePersist.mu.Lock()
	defer fakePersist.mu.Unlock()
	if fakePersist.pool != pool {
		fakePersist.pool, fakePersist.seen, fakePersist.errors, fakePersist.failing = pool, 0, 0, false
	}
	total := pool.PersistErrors()
	bad := err != nil || total > fakePersist.seen
	fakePersist.seen = total
	switch {
	case bad:
		fakePersist.errors = max(total, fakePersist.errors, 1)
		if !fakePersist.failing {
			fakePersist.failing = true
			log.Warnln("[R9] fake-IP state cannot be saved; mappings may be lost at the next restart")
		}
	case mayClear && fakePersist.failing:
		fakePersist.failing = false
		log.Warnln("[R9] fake-IP state is saved again")
	}
}

func resetFakePersist() {
	fakePersist.mu.Lock()
	fakePersist.pool, fakePersist.seen, fakePersist.errors, fakePersist.failing = nil, 0, 0, false
	fakePersist.mu.Unlock()
}

// fakePersistStatus is what Status reports: whether saving the pool is failing and how many writes failed.
func fakePersistStatus() (failing bool, errors uint64) {
	if n := liveNames(); n != nil && n.pool != nil {
		sampleFakePersist(n.pool, nil, false)
	}
	fakePersist.mu.Lock()
	defer fakePersist.mu.Unlock()
	return fakePersist.failing, fakePersist.errors
}

// enhancedStarted runs after a successful Start.
func enhancedStarted() {
	mode, _ := enhancedSettings()
	if mode == EnhancedOff {
		return
	}
	fakeQuery.Lock()
	defer fakeQuery.Unlock()

	fakeActive.Store(true)
	fakeIssuing.Store(mode == EnhancedOn)
	if !mobileMaintenance {
		startFakePoolSaver()
	}
}

// enhancedStopping runs at the start of every stop, while the pool still exists: no query is in flight once it holds
// the lock, and none can start (fakeIssuing is false) before the next start has built the new pool.
func enhancedStopping() {
	fakeQuery.Lock()
	defer fakeQuery.Unlock()
	if fakeActive.Load() {
		syncFakePool()
		fakeActive.Store(false)
		fakeIssuing.Store(false)
		fakeState.mu.Lock()
		stopFakePoolSaverLocked()
		fakeState.mu.Unlock()
	}
	if n := liveNames(); n != nil && n.pool != nil {
		// The last look: after this close the state is not saved any more, so this is the last chance to say it failed.
		sampleFakePersist(n.pool, n.pool.Close(), true)
	}
	resetFakePersist()
}
