package engine

import V2R "github.com/fly-go-run/AppRoute/V2/rule"

type setLookup map[string]*ruleSet

func (s setLookup) Lookup(name string) (V2R.Set, bool) {
	p, ok := s[name]
	if !ok || p == nil {
		return nil, false
	}
	return p, true
}
