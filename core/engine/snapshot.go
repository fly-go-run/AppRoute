package engine

import (
	"sync/atomic"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// snapshot is the one published view of the running configuration that V2's dispatcher reads (docs/specs/V2-R9-S0-interfaces.md
// §1): the rules and the exits they point at, in one immutable object, so a flow's match and its exit lookup always come
// from the same version. It implements V2D.Config. Only what the dispatcher needs is here yet; the rest of the engine's
// state joins it as the steps of V2-R9 take over the readers.
type snapshot struct {
	// Version counts publishes: from 1 in a process, never reset by a stop, never reused. It is not the start generation
	// (ReserveGeneration) nor the network generation (C.CheckGeneration).
	Version uint64
	dns     *dnsSet
	names   *nameTables

	matcher *V2R.Matcher        // V2's compiled rules; required before publication
	rules   []V2D.RuleInfo      // rule i as a decision shows it
	exits   map[string]V2X.Exit // every policy name a rule can point at: DIRECT, REJECT, nodes, groups
	order   []string            // GLOBAL's controller display order; native groups replace only exits
	sets    map[string]*ruleSet // the loaded rule sets by name, for the controller's /providers/rules
}

var (
	cur      atomic.Pointer[snapshot]
	versions atomic.Uint64
)

func publishNative(next *snapshot) {
	next.Version = versions.Add(1)
	cur.Store(next)
}

// unpublish withdraws the snapshot (Stop): a flow that still asks gets no configuration and fails.
func unpublish() { cur.Store(nil) }

func (s *snapshot) Next(m *V2R.Meta, from int) int {
	if s.matcher != nil {
		return s.matcher.Next(m, from)
	}
	return -1 // An uncompiled configuration is never published.
}

func (s *snapshot) Rule(i int) V2D.RuleInfo { return s.rules[i] }

func (s *snapshot) Exit(policy string) (V2X.Exit, bool) {
	x, ok := s.exits[policy]
	return x, ok
}

// exitNamed is the exit a policy name has in the published configuration now (false when nothing is published or the
// name is not an exit). Whoever needs an exit later than the decision (a DNS answer per query, a download, a strict DoH
// dial) looks it up again here, so a group that was rebuilt or switched since is the one it asks.
func exitNamed(name string) (V2X.Exit, bool) {
	s := cur.Load()
	if s == nil {
		return nil, false
	}
	return s.Exit(name)
}

// capability finds an optional ability of an exit. It never asks the pool, which a later publish has already pruned.
func capability[T any](s *snapshot, x V2X.Exit) (T, bool) {
	if v, ok := x.(T); ok {
		return v, true
	}
	var zero T
	return zero, false
}

// choosers lists the groups of a snapshot that pick one member at a time (select, url-test, fallback, GLOBAL) by name. Whoever
// watches or switches choices reads them here.
func choosers(s *snapshot) map[string]V2X.Chooser {
	out := map[string]V2X.Chooser{}
	if s == nil {
		return out
	}
	for name, x := range s.exits {
		if x.Kind() != V2X.KindGroup {
			continue
		}
		ch, ok := capability[V2X.Chooser](s, x)
		if !ok {
			continue
		}
		out[name] = ch
	}
	return out
}

// checkers lists the url-test and fallback groups of a snapshot by name (自动选择, the hidden fallback groups and the
// profile groups of UI6; select groups have nothing to check).
func checkers(s *snapshot) map[string]V2X.Checker {
	out := map[string]V2X.Checker{}
	if s == nil {
		return out
	}
	for name, x := range s.exits {
		if x.Kind() != V2X.KindGroup {
			continue
		}
		if c, ok := capability[V2X.Checker](s, x); ok {
			out[name] = c
		}
	}
	return out
}

// snapSource hands the dispatcher the current snapshot.
type snapSource struct{}

func (snapSource) Current() V2D.Config {
	if s := cur.Load(); s != nil {
		return s
	}
	return nil // not `return cur.Load()`: a nil *snapshot in the interface is not nil, and ErrNoConfig would never fire
}

func (s *snapshot) Names() V2D.Names {
	if s.names == nil {
		return nil
	}
	return s.names
}
func (s *snapshot) Resolver() V2D.Resolver {
	if s.dns == nil {
		return nil
	}
	return snapshotResolver{s}
}
