package group

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
)

// Mode is how an automatic group chooses.
type Mode uint8

const (
	// ModeURLTest uses the member with the lowest delay; a new fastest member must beat the current one by more than the
	// tolerance before it replaces it (a stable exit, no flapping).
	ModeURLTest Mode = iota
	// ModeFallback uses the first member that passed its last check.
	ModeFallback
)

// AutoOptions configures an Auto group.
type AutoOptions struct {
	Mode Mode
	// URL is what the checks fetch; Expected the status it must answer ("" or "*": any).
	URL      string
	Expected string
	// Interval between background checks; 0 switches them off. Lazy: only while the group was used within one interval.
	Interval time.Duration
	Lazy     bool
	// Timeout of one member's probe (default 5 s). It is also the window in which MaxFailedTimes failed dials start a
	// check.
	Timeout time.Duration
	// MaxFailedTimes failed dials within Timeout start a check of the group (default 5). "Connection refused" starts one at
	// once.
	MaxFailedTimes int
	// Tolerance in milliseconds (url-test only).
	Tolerance uint16
	// DisableUDP makes the group carry no UDP whatever its members do.
	DisableUDP bool
	Env        Env
	// CheckReuse is how long a plain check joins the result of the last one (default 1 s; negative: never).
	CheckReuse time.Duration
	// OnChange is told that the choice may have changed: Manual from Set, Auto after a check moved it. It runs on the
	// goroutine that noticed and must not block. ForceSet (restoring a stored choice) is silent.
	OnChange func(name string, r Reason)
}

// AutoGroup is a url-test or fallback group. It owns the health check of its members (not their records, see Health), picks the
// member for TCP and, separately, for UDP, and races the next member when the current one is slow to answer.
type AutoGroup struct {
	name    string
	members []Checked
	cands   []Member // members as exits, for exit.MayEndDirect
	index   map[string]int
	rejects bool // some member is a REJECT: such a group is raced only after looking at the whole candidate list
	o       AutoOptions
	chk     *checker

	selected atomic.Pointer[string] // the member picked by hand, nil for none

	pickMu  sync.Mutex // the url-test choice is stateful (tolerance)
	current Checked
	cache   atomic.Pointer[pickCache]

	failMu      sync.Mutex
	failedTimes int
	failedAt    time.Time
	hasFailures atomic.Bool
	testing     atomic.Bool

	annMu      sync.Mutex
	annTCP     string // what the last check left the choices at, to tell whether it moved them
	annUDP     string
	announceOK bool
}

type pickCache struct {
	m  Checked
	at time.Time
}

// pickTTL is how long the url-test choice is reused without looking at the members again (a finished check, a manual
// pick and a dial of the choice that failed all reset it).
const pickTTL = 10 * time.Second

// NewAuto makes an automatic group over members, which must not be empty. Start begins its background checks.
func NewAuto(name string, members []Checked, o AutoOptions) (*AutoGroup, error) {
	if len(members) == 0 {
		return nil, errors.New("group: an automatic group needs members")
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.MaxFailedTimes <= 0 {
		o.MaxFailedTimes = 5
	}
	if o.CheckReuse == 0 {
		o.CheckReuse = checkReuse
	} else if o.CheckReuse < 0 {
		o.CheckReuse = 0
	}
	a := &AutoGroup{name: name, members: append([]Checked(nil), members...), index: make(map[string]int, len(members)), o: o}
	a.cands = make([]Member, len(a.members))
	for i, m := range a.members {
		a.cands[i] = m
		if _, dup := a.index[m.Name()]; !dup {
			a.index[m.Name()] = i
		}
		if m.Kind() == KindReject {
			a.rejects = true
		}
	}
	a.chk = newChecker(a.members, checkerOptions{
		url: o.URL, expected: o.Expected, interval: o.Interval, lazy: o.Lazy, timeout: o.Timeout, reuse: o.CheckReuse, env: o.Env,
		done: a.afterCheck,
	})
	return a, nil
}

func (a *AutoGroup) Name() string { return a.name }
func (a *AutoGroup) Kind() Kind   { return KindGroup }

// Members are the group's members in order.
func (a *AutoGroup) Members() []Checked { return a.members }

// Candidates are the members a dial may reach: the choice, and the ones a race or a failover moves on to.
func (a *AutoGroup) Candidates() []Member { return a.cands }

// URL is what the group's checks fetch.
func (a *AutoGroup) URL() string { return a.o.URL }

// Start begins the background checks (one at once, then one per interval). Close ends them.
func (a *AutoGroup) Start() {
	a.annMu.Lock()
	if !a.announceOK { // what the first check will be compared with
		a.annTCP = a.chooseNow().Name()
		if m := a.udpMember(false); m != nil {
			a.annUDP = m.Name()
		}
		a.announceOK = true
	}
	a.annMu.Unlock()
	a.chk.start()
}

// Close ends the background checks and cancels the probes in flight; it is idempotent.
func (a *AutoGroup) Close() error { a.chk.close(); return nil }

// ResetSession does nothing: a group holds no transport session.
func (a *AutoGroup) ResetSession() {}

// Touch counts a use of the group, for the lazy checks.
func (a *AutoGroup) Touch() { a.chk.touch() }

// Check measures the members, joining a check in flight or taking one that ended within the last second.
func (a *AutoGroup) Check() { a.chk.run(false) }

// CheckFresh waits for the check in flight and measures again, whatever ended a moment ago: the first look at a network
// that has just become ready must not be an answer from the old one.
func (a *AutoGroup) CheckFresh() { a.chk.run(true) }

// CheckPath revalidates the current exit after a mobile network change. Use
// the normal single-flight and cancellation rules, but stop at the first
// healthy member. Full checks remain available on repeated dial failures.
func (a *AutoGroup) CheckPath(generation uint64) {
	a.chk.runCheck(true, func() {
		var previous Checked
		for range 2 {
			if !a.o.Env.enabled() || generation != a.o.Env.generation() || a.chk.ctx.Err() != nil {
				return
			}
			m := a.chooseNow()
			if previous != nil && previous.Name() == m.Name() {
				// Unmeasured and failed members both have NoDelay. In a
				// tie, try a distinct alternate, preferring a live one.
				m = nil
				for _, candidate := range a.members {
					if candidate.Kind() == KindProxy && candidate.Name() != previous.Name() {
						if m == nil {
							m = candidate
						}
						if candidate.Health(a.o.URL).Alive {
							m = candidate
							break
						}
					}
				}
			}
			if m == nil || m.Kind() != KindProxy {
				return
			}
			ctx, cancel := context.WithTimeout(a.chk.ctx, a.o.Timeout)
			_, err := m.Probe(ctx, a.o.URL, a.o.Expected, generation)
			cancel()
			if err == nil && m.Health(a.o.URL).Alive {
				return
			}
			previous = m
		}
	})
}

func (a *AutoGroup) selectedName() string {
	if p := a.selected.Load(); p != nil {
		return *p
	}
	return ""
}

// Fixed is the member picked by hand, "" when the group chooses by itself.
func (a *AutoGroup) Fixed() string { return a.selectedName() }

// Set picks a member by hand until ForceSet("") or, for a fallback group, until the member is no longer alive.
func (a *AutoGroup) Set(name string) error {
	i, ok := a.index[name]
	if !ok {
		return errors.New("proxy not exist")
	}
	a.selected.Store(&name)
	a.cache.Store(nil)
	if m := a.members[i]; a.o.Mode == ModeFallback && !m.Health(a.o.URL).Alive {
		// A fallback group drops a hand-picked member that is not alive: measure it before the pick counts.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = m.Probe(ctx, a.o.URL, a.o.Expected, a.o.Env.generation())
		cancel()
	}
	if f := a.o.OnChange; f != nil {
		f(a.name, Manual)
	}
	return nil
}

// ForceSet restores a stored choice without telling anyone; "" or a name that is no member leaves the group choosing.
func (a *AutoGroup) ForceSet(name string) {
	if _, ok := a.index[name]; ok {
		a.selected.Store(&name)
	} else {
		a.selected.Store(nil)
	}
	a.cache.Store(nil)
}

// --- choosing ---

// fastest is the url-test choice: the lowest delay among the alive members, kept until another beats it by the tolerance.
// fresh looks at the members now instead of the choice of the last ten seconds.
func (a *AutoGroup) fastest(touch, fresh bool) Checked {
	if touch {
		a.chk.touch()
	}
	if !fresh {
		if c := a.cache.Load(); c != nil && time.Since(c.at) < pickTTL {
			return c.m
		}
	}
	a.pickMu.Lock()
	defer a.pickMu.Unlock()
	m := a.computeFastest()
	a.cache.Store(&pickCache{m: m, at: time.Now()})
	return m
}

func (a *AutoGroup) computeFastest() Checked {
	url := a.o.URL
	if sel := a.selectedName(); sel != "" {
		if i, ok := a.index[sel]; ok && a.members[i].Health(url).Alive {
			a.current = a.members[i]
			return a.current
		}
	}
	best, bestDelay := a.members[0], int(a.members[0].Health(url).Delay)
	for _, m := range a.members[1:] {
		h := m.Health(url)
		if h.Alive && int(h.Delay) < bestDelay {
			best, bestDelay = m, int(h.Delay)
		}
	}
	// The current choice stays while it is alive and within the tolerance of the best. (mihomo forgets this when the
	// current choice is the group's first member and takes the lowest delay every time; here it is a member like any other.)
	if cur := a.current; cur != nil {
		if h := cur.Health(url); h.Alive && int(h.Delay) <= bestDelay+int(a.o.Tolerance) {
			return cur
		}
	}
	a.current = best
	return best
}

// firstAlive is the fallback choice: the hand-picked member while it is alive, else the first alive member, else the first.
func (a *AutoGroup) firstAlive(touch bool) Checked {
	if touch {
		a.chk.touch()
	}
	url := a.o.URL
	if sel := a.selectedName(); sel != "" {
		if i, ok := a.index[sel]; ok && a.members[i].Health(url).Alive {
			return a.members[i]
		}
		a.selected.Store(nil) // the picked member is down: back to the order of the group
	}
	for _, m := range a.members {
		if m.Health(url).Alive {
			return m
		}
	}
	return a.members[0]
}

// choose is the member TCP uses now.
func (a *AutoGroup) choose(touch bool) Checked {
	if a.o.Mode == ModeFallback {
		return a.firstAlive(touch)
	}
	return a.fastest(touch, false)
}

// chooseNow is choose after looking at the members again.
func (a *AutoGroup) chooseNow() Checked {
	if a.o.Mode == ModeFallback {
		return a.firstAlive(false)
	}
	return a.fastest(false, true)
}

// udpCapable: a member the group may hand UDP to when its own choice cannot carry it. A member that is itself a group
// counts by where it ends up: DIRECT and REJECT never do, so a node without UDP gives "no UDP", not a silent direct exit.
func (a *AutoGroup) udpCapable(m Checked) bool {
	exit := Member(m)
	for i := 0; i < 16; i++ {
		next := exit.Unwrap(UDP, false)
		if next == nil {
			break
		}
		exit = next
	}
	if k := exit.Kind(); k == KindDirect || k == KindReject {
		return false
	}
	return m.SupportsUDP() && m.Health(a.o.URL).Alive
}

// udpMember is the member UDP uses: the group's own choice when it carries UDP (as TCP's, whatever that is), else the
// fastest alive member that does (url-test) or the first one after the choice (fallback). nil when none can.
func (a *AutoGroup) udpMember(touch bool) Checked {
	own := a.choose(touch)
	if own.SupportsUDP() {
		return own
	}
	url := a.o.URL
	if a.o.Mode == ModeURLTest {
		var best Checked
		bestDelay := 0
		for _, m := range a.members {
			if !a.udpCapable(m) {
				continue
			}
			if d := int(m.Health(url).Delay); best == nil || d < bestDelay {
				best, bestDelay = m, d
			}
		}
		return best
	}
	passed := false
	for _, m := range a.members {
		if m == own {
			passed = true
			continue
		}
		if passed && a.udpCapable(m) {
			return m
		}
	}
	return nil
}

// Choice is the member TCP uses now (the members are looked at again, so a finished check counts at once) and whether it
// passed the group's last check.
func (a *AutoGroup) Choice() (string, bool) {
	m := a.chooseNow()
	return m.Name(), m.Health(a.o.URL).Alive
}

// UDPChoice is the same for UDP; ok is false when no member can carry UDP, which is no choice.
func (a *AutoGroup) UDPChoice() (name string, alive, ok bool) {
	if a.o.DisableUDP {
		return "", false, false
	}
	m := a.udpMember(false)
	if m == nil {
		return "", false, false
	}
	return m.Name(), m.Health(a.o.URL).Alive, true
}

// Now is the name of the member TCP uses.
func (a *AutoGroup) Now() string { return a.choose(false).Name() }

func (a *AutoGroup) SupportsUDP() bool {
	return !a.o.DisableUDP && a.udpMember(false) != nil
}

// Unwrap is the member UDP or TCP would use now.
func (a *AutoGroup) Unwrap(n Network, touch bool) Member {
	if n == UDP {
		if m := a.udpMember(touch); m != nil {
			return m
		}
	}
	return a.choose(touch)
}

// --- dialling ---

func (a *AutoGroup) DialTCP(ctx context.Context, d *Dial) (TCPResult, error) {
	if first, more, ok := a.raceSet(); ok {
		return a.race(ctx, d, first, more)
	}
	m := a.choose(true)
	if d.Dest.Strict && m.Kind() == KindDirect {
		return TCPResult{}, ErrStrictDirect
	}
	actx, cancel := exit.AttemptContext(ctx, m, d)
	r, err := m.DialTCP(actx, d)
	cancel()
	if err != nil {
		a.noteFailure(m, err)
		return TCPResult{}, err
	}
	r.Chain = prepend(a.name, r.Chain)
	if r.Consumed > 0 {
		a.noteSuccess() // the member wrote the first packet inside its attempt: nobody else will report that it worked
	}
	return r, nil
}

func (a *AutoGroup) ListenUDP(ctx context.Context, d *Dial) (UDPResult, error) {
	if a.o.DisableUDP {
		return UDPResult{}, ErrNoUDP
	}
	m := a.udpMember(true)
	if m == nil {
		m = a.choose(true) // no member carries UDP: the dial says so
	}
	if d.Dest.Strict && m.Kind() == KindDirect {
		return UDPResult{}, ErrStrictDirect
	}
	r, err := m.ListenUDP(ctx, d)
	if err != nil {
		if a.o.Mode == ModeURLTest {
			a.noteFailure(m, err)
		}
		return UDPResult{}, err
	}
	r.Chain = prepend(a.name, r.Chain)
	return r, nil
}

// --- failures and checks ---

func (a *AutoGroup) noteSuccess() {
	if !a.hasFailures.Load() || a.testing.Load() {
		return
	}
	a.failMu.Lock()
	a.failedTimes = 0
	a.hasFailures.Store(false)
	a.failMu.Unlock()
}

// noteFailure counts a failed dial against the group: enough of them within the window, or a refused connection, start a
// check. Policy refusals, DIRECT and REJECT never count, and nothing counts while checks are off (the network is down or
// settling, where every dial fails).
func (a *AutoGroup) noteFailure(m Member, err error) {
	if !a.o.Env.enabled() || !memberFault(err) {
		return
	}
	if k := m.Kind(); k == KindDirect || k == KindReject {
		return
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused") {
		go a.healthCheck()
		return
	}
	now := time.Now()
	a.failMu.Lock()
	if a.failedTimes == 0 || now.Sub(a.failedAt) > a.o.Timeout {
		a.failedTimes, a.failedAt = 1, now
	} else {
		a.failedTimes++
	}
	a.hasFailures.Store(true)
	n := a.failedTimes
	a.failMu.Unlock()
	if n >= a.o.MaxFailedTimes {
		go a.healthCheck()
	}
}

// healthCheck is the check a failed dial starts: one at a time, and the choice is looked at again before and after.
func (a *AutoGroup) healthCheck() {
	if !a.testing.CompareAndSwap(false, true) {
		return
	}
	a.cache.Store(nil)
	a.chk.run(false)
	a.cache.Store(nil)
	a.testing.Store(false)
	a.failMu.Lock()
	a.failedTimes = 0
	a.hasFailures.Store(false)
	a.failMu.Unlock()
}

// afterCheck runs when a check ended: the cached choice is stale, and if the check moved the choice (for TCP or for UDP)
// the embedder is told, so it can close what ran through the member the group left.
func (a *AutoGroup) afterCheck() {
	a.cache.Store(nil)
	f := a.o.OnChange
	if f == nil {
		return
	}
	tcp := a.chooseNow().Name()
	udp := ""
	if m := a.udpMember(false); m != nil {
		udp = m.Name()
	}
	a.annMu.Lock()
	changed := a.announceOK && (tcp != a.annTCP || udp != a.annUDP)
	a.annTCP, a.annUDP, a.announceOK = tcp, udp, true
	a.annMu.Unlock()
	if changed {
		f(a.name, Auto)
	}
}

var (
	_ Member          = (*AutoGroup)(nil)
	_ exit.Candidates = (*AutoGroup)(nil)
)
