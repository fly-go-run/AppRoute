package vless

import (
	"sync"
	"time"
)

// The memory behind KeyExchangeAuto (RL1). Servers differ in what they accept: Xray from v26.9 rejects a Reality
// ClientHello without an X25519MLKEM768 share, older ones do not cope with it. An auto node starts without the share
// and, when a handshake ends with a certificate that is not Reality-signed, dials once more with the other form; the
// form that worked is remembered per node for the life of the process (a node removed and added again keeps it).
// The same behaviour as the mihomo adapter this replaces, so a node does not change with the implementation.

var (
	// formSwitchInterval is the shortest time between two switches of a node, so an erratic server cannot make the
	// form flip back and forth.
	formSwitchInterval = 10 * time.Minute
	// formProbeInterval is the shortest time between two second attempts of a node, so a node that fails for another
	// reason (wrong key, a blocked path) does not get a double handshake on every dial.
	formProbeInterval = 30 * time.Second
	// formProbeWindow bounds how long a second attempt counts as under way: dials that failed with the old form
	// meanwhile (a browser opens several connections at once) join it instead of failing.
	formProbeWindow = 10 * time.Second

	formNow = time.Now
)

type formEntry struct {
	keep       bool
	lastSwitch time.Time
	lastProbe  time.Time
	probeUntil time.Time
}

type formStore struct {
	mu sync.Mutex
	m  map[string]*formEntry
}

var forms = &formStore{m: map[string]*formEntry{}}

// form is the remembered form of a node; unknown nodes start without the share.
func (s *formStore) form(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.m[key]; e != nil {
		return e.keep
	}
	return false
}

func (s *formStore) entry(key string) *formEntry {
	e := s.m[key]
	if e == nil {
		e = &formEntry{}
		s.m[key] = e
	}
	return e
}

// retry decides whether an attempt with form `used` that ended in an authentication failure gets a second one, and
// with which form.
func (s *formStore) retry(key string, used bool, now time.Time) (keep, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entry(key)
	if e.keep != used { // another dial of the node switched meanwhile
		return e.keep, true
	}
	if !e.lastSwitch.IsZero() && now.Sub(e.lastSwitch) < formSwitchInterval {
		return false, false
	}
	if now.Before(e.probeUntil) {
		return !used, true
	}
	if !e.lastProbe.IsZero() && now.Sub(e.lastProbe) < formProbeInterval {
		return false, false
	}
	e.lastProbe = now
	e.probeUntil = now.Add(formProbeWindow)
	return !used, true
}

// commit remembers the form of a second attempt that succeeded.
func (s *formStore) commit(key string, keep bool, logf func(string)) {
	s.mu.Lock()
	e := s.entry(key)
	e.probeUntil = time.Time{}
	changed := e.keep != keep
	if changed {
		e.keep = keep
		e.lastSwitch = formNow()
	}
	s.mu.Unlock()
	if changed && logf != nil {
		// No node name, server or key: the line only says that a form changed.
		if keep {
			logf("REALITY node now uses X25519MLKEM768")
		} else {
			logf("REALITY node no longer uses X25519MLKEM768")
		}
	}
}

// probeFailed ends the window of a second attempt that failed too.
func (s *formStore) probeFailed(key string) {
	s.mu.Lock()
	if e := s.m[key]; e != nil {
		e.probeUntil = time.Time{}
	}
	s.mu.Unlock()
}

// resetForms forgets every remembered form (tests).
func resetForms() {
	forms.mu.Lock()
	forms.m = map[string]*formEntry{}
	forms.mu.Unlock()
}

// ResetKeyExchangeMemory forgets what the nodes learnt about their servers; for tests of the embedder.
func ResetKeyExchangeMemory() { resetForms() }

// SetKeyExchangeIntervals changes the limits of the key exchange memory (switch, probe, and the window a second attempt
// counts as under way) and returns the function that restores them; for tests of the embedder.
func SetKeyExchangeIntervals(switchEvery, probeEvery time.Duration) (restore func()) {
	s, p := formSwitchInterval, formProbeInterval
	formSwitchInterval, formProbeInterval = switchEvery, probeEvery
	return func() { formSwitchInterval, formProbeInterval = s, p }
}
