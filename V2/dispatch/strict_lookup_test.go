package dispatch

import (
	"net/netip"
	"testing"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// A strict flow's name is not resolved while the rules are matched: no exit is known yet, and the plain resolver must not
// see the name. The rule that needs the address gets none; an ordinary flow with the same name does get one.
func TestStrictFlowIsNotResolvedByRuleLookups(t *testing.T) {
	for _, strict := range []bool{true, false} {
		res := &fakeResolver{ips: map[string]netip.Addr{"example.com": netip.MustParseAddr("203.0.113.7")}}
		var seen netip.Addr
		rules := []fakeRule{
			{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool { m.ResolveIP(); seen = m.DstIP; return false }},
			{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool { return true }},
		}
		meta := defaultMeta("example.com", 443)
		meta.Strict = strict
		r := newRig(t, rigOptions{meta: meta, rules: rules, exits: map[string]Exit{"A": echoExit(t, "A")}, resolve: res})
		<-r.obs.estCh
		if strict && (res.calls.Load() != 0 || seen.IsValid()) {
			t.Errorf("strict: %d lookups, address %v", res.calls.Load(), seen)
		}
		if !strict && (res.calls.Load() != 1 || !seen.IsValid()) {
			t.Errorf("not strict: %d lookups, address %v", res.calls.Load(), seen)
		}
		r.app.Close()
		r.wait()
	}
}
