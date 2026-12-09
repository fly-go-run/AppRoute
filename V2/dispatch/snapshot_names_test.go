package dispatch

import (
	"github.com/fly-go-run/AppRoute/V2/rule"
	"net/netip"
	"testing"
)

type namesConfig struct {
	Config
	n Names
	r Resolver
}

func (c namesConfig) Names() Names       { return c.n }
func (c namesConfig) Resolver() Resolver { return c.r }

type countedConfigSource struct {
	calls         int
	first, second Config
}

func (s *countedConfigSource) Current() Config {
	s.calls++
	if s.calls == 1 {
		return s.first
	}
	return s.second
}
func TestDecisionUsesOneSnapshotForNamesRulesAndLookup(t *testing.T) {
	a, b := echoExit(t, "A"), echoExit(t, "B")
	oldNames := fakeNamesFor("old.test", "198.18.0.7")
	newNames := fakeNamesFor("new.test", "198.18.0.7")
	oldResolver := &fakeResolver{ips: map[string]netip.Addr{"old.test": netip.MustParseAddr("192.0.2.1")}}
	newResolver := &fakeResolver{ips: map[string]netip.Addr{"new.test": netip.MustParseAddr("192.0.2.2")}}
	cfg := func(n Names, r Resolver, x Exit) Config {
		return namesConfig{Config: &fakeConfig{rules: []fakeRule{{info: RuleInfo{Type: "Domain", Policy: x.Name()}, match: func(m *rule.Meta) bool {
			m.ResolveIP()
			return m.Domain == "old.test" && m.DstIP == netip.MustParseAddr("192.0.2.1")
		}}}, exits: map[string]Exit{x.Name(): x, "DIRECT": x}}, n: n, r: r}
	}
	src := &countedConfigSource{first: cfg(oldNames, oldResolver, a), second: cfg(newNames, newResolver, b)}
	d := New(Options{Source: src})
	result, e := d.Decide(&Flow{Meta: Meta{IP: netip.MustParseAddr("198.18.0.7"), Port: 443}}, rule.TCP)
	if e != nil || src.calls != 1 || result.Meta.Host != "old.test" || result.Exit != a || result.Rule.Type != "Domain" || oldResolver.calls.Load() != 1 || newResolver.calls.Load() != 0 {
		t.Fatalf("%+v calls=%d err=%v", result, src.calls, e)
	}
}
