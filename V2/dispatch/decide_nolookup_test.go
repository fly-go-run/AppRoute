package dispatch

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// BP1: Decide with Flow.NoLookup answers from the metadata alone. The resolver counts its calls; none is ever made.

// ipRule matches the address 203.0.113.9 and asks for it the way an IP rule does.
func ipRule(policy string) fakeRule {
	return fakeRule{info: RuleInfo{Type: "IPCIDR", Payload: "203.0.113.0/24", Policy: policy}, match: func(m *rule.Meta) bool {
		m.ResolveIP()
		return m.DstIP == netip.MustParseAddr("203.0.113.9")
	}}
}

func domainRule(suffix, policy string) fakeRule {
	return fakeRule{info: RuleInfo{Type: "DomainSuffix", Payload: suffix, Policy: policy}, match: func(m *rule.Meta) bool {
		return strings.HasSuffix(m.Domain, suffix)
	}}
}

func noLookupDispatcher(t *testing.T, names Names, rules []fakeRule) (*Dispatcher, *fakeResolver, Exit, Exit) {
	t.Helper()
	proxy, direct := echoExit(t, "P"), echoExit(t, "DIRECT")
	direct.direct = true
	res := &fakeResolver{ips: map[string]netip.Addr{"a.example.net": netip.MustParseAddr("203.0.113.9")}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{rules: rules, exits: map[string]Exit{"P": proxy, "DIRECT": direct}})
	return New(Options{Source: src, Names: names, Resolver: res, IsLocal: local}), res, proxy, direct
}

func TestDecideNoLookupNeverLooksUp(t *testing.T) {
	rules := []fakeRule{domainRule("example.com", "DIRECT"), ipRule("DIRECT")}
	d, res, _, direct := noLookupDispatcher(t, nil, rules)

	// A domain rule decides before any IP rule asks: answered, no lookup.
	got, err := d.Decide(&Flow{Meta: defaultMeta("a.example.com", 443), NoLookup: true}, rule.TCP)
	if err != nil || got.Exit != direct || got.Rule.Type != "DomainSuffix" {
		t.Fatalf("domain rule: %+v %v", got, err)
	}
	// The IP the system resolved is in the metadata: the IP rule reads it, no lookup.
	m := defaultMeta("a.example.net", 443)
	m.IP = netip.MustParseAddr("203.0.113.9")
	got, err = d.Decide(&Flow{Meta: m, NoLookup: true}, rule.TCP)
	if err != nil || got.Exit != direct || got.Rule.Type != "IPCIDR" {
		t.Fatalf("ip rule with the address: %+v %v", got, err)
	}
	// A name and no address, and an IP rule that wants one: no answer, and the resolver is never asked.
	if _, err = d.Decide(&Flow{Meta: defaultMeta("a.example.net", 443), NoLookup: true}, rule.TCP); !errors.Is(err, ErrUndecidable) {
		t.Fatalf("ip rule without the address: %v, want ErrUndecidable", err)
	}
	if n := res.calls.Load(); n != 0 {
		t.Fatalf("%d lookups", n)
	}

	// Control: the same flow without the option does look it up, once, and decides.
	got, err = d.Decide(&Flow{Meta: defaultMeta("a.example.net", 443)}, rule.TCP)
	if err != nil || got.Rule.Type != "IPCIDR" || res.calls.Load() != 1 {
		t.Fatalf("control: %+v %v, %d lookups, want one", got, err, res.calls.Load())
	}
}

// An earlier rule that asked for the address makes the whole answer unknown, also when a later rule would have matched.
func TestDecideNoLookupRefusesAnAnswerThatRestsOnAMissingAddress(t *testing.T) {
	rules := []fakeRule{ipRule("P"), domainRule("example.net", "DIRECT")}
	d, res, _, _ := noLookupDispatcher(t, nil, rules)
	if _, err := d.Decide(&Flow{Meta: defaultMeta("a.example.net", 443), NoLookup: true}, rule.TCP); !errors.Is(err, ErrUndecidable) {
		t.Fatalf("%v, want ErrUndecidable", err)
	}
	if res.calls.Load() != 0 {
		t.Fatal("a lookup was made")
	}
}

func TestDecideNoLookupNeedsANameOrAnAddress(t *testing.T) {
	d, res, _, direct := noLookupDispatcher(t, nil, []fakeRule{domainRule("example.net", "P"), ipRule("DIRECT")})
	// Neither a name nor an address: nothing to decide on.
	if _, err := d.Decide(&Flow{Meta: Meta{Port: 443, SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 40000}, NoLookup: true}, rule.TCP); !errors.Is(err, ErrUndecidable) {
		t.Fatalf("nothing: %v, want ErrUndecidable", err)
	}
	// Only an address (BP2): decided by it, the domain rule cannot match, and nothing is looked up.
	got, err := d.Decide(&Flow{Meta: ipMeta("203.0.113.9", 443), NoLookup: true}, rule.TCP)
	if err != nil || got.Exit != direct || got.Rule.Type != "IPCIDR" {
		t.Fatalf("address only: %+v %v", got, err)
	}
	if res.calls.Load() != 0 {
		t.Fatal("a lookup was made")
	}
}

// The real dial of a name the hosts table maps goes to the table's address, which the system would not use.
func TestDecideNoLookupRefusesAHostsEntry(t *testing.T) {
	names := &fakeNames{mapping: true, addr: map[string]netip.Addr{"pinned.example.com": netip.MustParseAddr("10.0.0.5")}}
	d, _, _, _ := noLookupDispatcher(t, names, []fakeRule{domainRule("example.com", "DIRECT")})
	if _, err := d.Decide(&Flow{Meta: defaultMeta("pinned.example.com", 443), NoLookup: true}, rule.TCP); !errors.Is(err, ErrUndecidable) {
		t.Fatalf("hosts entry: %v, want ErrUndecidable", err)
	}
	// A name the table does not hold is decided.
	if _, err := d.Decide(&Flow{Meta: defaultMeta("other.example.com", 443), NoLookup: true}, rule.TCP); err != nil {
		t.Fatalf("other name: %v", err)
	}
}

// The pooled match state does not carry the option into the next match.
func TestDecideNoLookupDoesNotLeakIntoTheNextMatch(t *testing.T) {
	d, res, _, _ := noLookupDispatcher(t, nil, []fakeRule{ipRule("DIRECT")})
	_, _ = d.Decide(&Flow{Meta: defaultMeta("a.example.net", 443), NoLookup: true}, rule.TCP)
	got, err := d.Decide(&Flow{Meta: defaultMeta("a.example.net", 443)}, rule.TCP)
	if err != nil || got.Rule.Type != "IPCIDR" || res.calls.Load() != 1 {
		t.Fatalf("%+v %v, %d lookups", got, err, res.calls.Load())
	}
}

// BP2 review: a by-address Decide with NoLookup must not take the locks of the fake pool or of an auto group. The stubs fail the test
// when asked.
type tripNames struct {
	fakeNames
	t *testing.T
}

func (n *tripNames) HostByIP(netip.Addr) (string, bool) {
	n.t.Error("HostByIP called under NoLookup")
	return "", false
}

type tripGroup struct {
	*fakeExit
	t *testing.T
}

func (g *tripGroup) SupportsUDP() bool {
	g.t.Error("SupportsUDP called under NoLookup")
	return false
}

func (g *tripGroup) Unwrap(exit.Network, bool) Exit {
	g.t.Error("Unwrap called under NoLookup")
	return nil
}

func TestDecideNoLookupByAddressRestoresNoName(t *testing.T) {
	names := &tripNames{fakeNames: fakeNames{mapping: true, fake: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("198.18.0.9") }}, t: t}
	d, _, _, direct := noLookupDispatcher(t, names, []fakeRule{ipRule("DIRECT")})
	got, err := d.Decide(&Flow{Meta: ipMeta("203.0.113.9", 443), NoLookup: true}, rule.TCP)
	if err != nil || got.Exit != direct {
		t.Fatalf("%+v %v", got, err)
	}
	// An address the table calls fake is refused without a name being asked for.
	if _, err := d.Decide(&Flow{Meta: ipMeta("198.18.0.9", 443), NoLookup: true}, rule.TCP); !errors.Is(err, ErrFakeIPMissing) {
		t.Fatalf("fake address: %v, want ErrFakeIPMissing", err)
	}
}

// The matched exit is not asked whether it carries UDP when the caller must not wait.
func TestDecideNoLookupUDPDoesNotAskTheExitAboutUDP(t *testing.T) {
	d, _, _, _ := noLookupDispatcher(t, nil, []fakeRule{ipRule("G")})
	grp := &tripGroup{fakeExit: echoExit(t, "G"), t: t}
	grp.next = echoExit(t, "P")
	d.o.Source.(*fakeSource).cfg.Load().exits["G"] = grp
	got, err := d.Decide(&Flow{Meta: ipMeta("203.0.113.9", 53), NoLookup: true}, rule.UDP)
	if err != nil || got.Exit != Exit(grp) || got.NoUDP {
		t.Fatalf("%+v %v", got, err)
	}
}
