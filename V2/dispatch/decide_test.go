package dispatch

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// decider is a dispatcher over a configuration of fake rules and exits, with nothing served.
func decider(t *testing.T, names Names, rules []fakeRule, exits map[string]Exit) (*Dispatcher, *fakeSource) {
	t.Helper()
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{rules: rules, exits: exits})
	return New(Options{Source: src, Names: names, IsLocal: local}), src
}

func TestDecideMatchesTheRulesWithoutDialling(t *testing.T) {
	proxy, direct := echoExit(t, "P"), echoExit(t, "DIRECT")
	direct.direct = true
	rules := []fakeRule{{info: RuleInfo{Type: "DomainSuffix", Payload: "example.com", Policy: "P"}, match: func(m *rule.Meta) bool { return strings.HasSuffix(m.Domain, "example.com") }}}
	d, _ := decider(t, nil, rules, map[string]Exit{"P": proxy, "DIRECT": direct})

	got, err := d.Decide(&Flow{Meta: defaultMeta("a.example.com", 443)}, rule.TCP)
	if err != nil || got.Exit != Exit(proxy) || got.Rule.Type != "DomainSuffix" || got.Rule.Policy != "P" || got.Config == nil {
		t.Fatalf("decision %+v err %v", got, err)
	}
	got, err = d.Decide(&Flow{Meta: defaultMeta("other.net", 443)}, rule.TCP)
	if err != nil || got.Exit != Exit(direct) || got.Rule.Type != "" {
		t.Fatalf("default decision %+v err %v", got, err)
	}
	if proxy.calls.Load()+direct.calls.Load() != 0 {
		t.Error("a decision dialled")
	}
}

// The decision carries the configuration it was made from, and its exit is that configuration's: a later publish does
// not change either.
func TestDecideCarriesItsConfigurationVersion(t *testing.T) {
	a, b := echoExit(t, "A"), echoExit(t, "B")
	rules := func(policy string) []fakeRule {
		return []fakeRule{{info: RuleInfo{Type: "Match", Policy: policy}, match: func(*rule.Meta) bool { return true }}}
	}
	d, src := decider(t, nil, rules("A"), map[string]Exit{"A": a, "B": b})
	first, err := d.Decide(&Flow{Meta: defaultMeta("x.example.com", 80)}, rule.TCP)
	if err != nil {
		t.Fatal(err)
	}
	src.cfg.Store(&fakeConfig{rules: rules("B"), exits: map[string]Exit{"A": a, "B": b}})
	second, _ := d.Decide(&Flow{Meta: defaultMeta("x.example.com", 80)}, rule.TCP)
	if first.Exit != Exit(a) || second.Exit != Exit(b) || first.Config == second.Config {
		t.Errorf("first %v second %v", first.Exit.Name(), second.Exit.Name())
	}
	if got, ok := first.Config.Exit("A"); !ok || got != Exit(a) {
		t.Error("the decision's configuration does not hold its own exit")
	}
}

func TestDecideRestoresNamesAndRefusesAnUnmappedFakeIP(t *testing.T) {
	exit := echoExit(t, "A")
	names := fakeNamesFor("restored.example.com", "198.18.0.7")
	d, _ := decider(t, names, []fakeRule{{info: RuleInfo{Type: "Match", Policy: "A"}, match: func(*rule.Meta) bool { return true }}}, map[string]Exit{"A": exit})

	got, err := d.Decide(&Flow{Meta: ipMeta("198.18.0.7", 443)}, rule.TCP)
	if err != nil || got.Meta.Host != "restored.example.com" || got.Meta.IP.IsValid() || got.Meta.Via != NameFake || got.Dest.Host != "restored.example.com" {
		t.Fatalf("restored %+v err %v", got.Meta, err)
	}
	_, err = d.Decide(&Flow{Meta: ipMeta("198.18.0.99", 443)}, rule.TCP)
	if !errors.Is(err, ErrFakeIPMissing) {
		t.Errorf("unmapped fake IP: %v", err)
	}
	if exit.calls.Load() != 0 {
		t.Error("a decision dialled")
	}
}

// A UDP decision stops at the rule whose exit carries no UDP and says so; the destination is judged the way UDP is.
func TestDecideUDPAndStrict(t *testing.T) {
	proxy := echoExit(t, "P") // SupportsUDP is false
	direct := echoExit(t, "DIRECT")
	direct.direct = true
	d, _ := decider(t, nil, []fakeRule{{info: RuleInfo{Type: "Match", Policy: "P"}, match: func(*rule.Meta) bool { return true }}}, map[string]Exit{"P": proxy, "DIRECT": direct})
	got, err := d.Decide(&Flow{Meta: defaultMeta("example.com", 443)}, rule.UDP)
	if err != nil || !got.NoUDP || got.Exit != Exit(proxy) {
		t.Fatalf("udp decision %+v err %v", got, err)
	}

	// A strict flow: Dest.Strict says whether the exits must refuse DIRECT for it (the local network aside).
	strict := func(ip string, port uint16, nw rule.Network) bool {
		m := ipMeta(ip, port)
		m.Strict = true
		got, err := d.Decide(&Flow{Meta: m}, nw)
		if err != nil {
			t.Fatal(err)
		}
		return got.Dest.Strict
	}
	for _, nw := range []rule.Network{rule.TCP, rule.UDP} {
		if strict("192.168.1.9", 8080, nw) {
			t.Errorf("network %v: a private address is the local-network exception", nw)
		}
		for _, c := range []struct {
			ip   string
			port uint16
		}{{"203.0.113.9", 443}, {"192.168.1.9", 53}} {
			if !strict(c.ip, c.port, nw) {
				t.Errorf("network %v: %s:%d must stay strict", nw, c.ip, c.port)
			}
		}
	}
}

func TestDecideWithNothingPublished(t *testing.T) {
	d := New(Options{Source: &fakeSource{}})
	if _, err := d.Decide(&Flow{Meta: defaultMeta("example.com", 80)}, rule.TCP); !errors.Is(err, ErrNoConfig) {
		t.Errorf("decide: %v", err)
	}
	if _, err := d.DialNamed(context.Background(), "A", "example.com", 80); !errors.Is(err, ErrNoConfig) {
		t.Errorf("dial named: %v", err)
	}
}

func TestDialNamedDialsTheNamedExitOnce(t *testing.T) {
	var got *Dest
	var strict, emptyFirst bool
	a := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		dest := d.Dest
		got, strict = &dest, d.Dest.Strict
		// A first packet must be offered, even an empty one: an exit that finishes its handshake with the first write
		// does it inside the attempt only then.
		emptyFirst = d.First != nil && len(d.First.View()) == 0 && len(d.First.Bytes()) == 0
		return DialResult{Conn: echoConn(t)}, nil
	}}
	failing := &fakeExit{name: "F", dial: func(context.Context, *Dial) (DialResult, error) { return DialResult{}, errors.New("down") }}
	// Rules that would send everything to F are not consulted.
	rules := []fakeRule{{info: RuleInfo{Type: "Match", Policy: "F"}, match: func(*rule.Meta) bool { return true }}}
	d, _ := decider(t, nil, rules, map[string]Exit{"A": a, "F": failing})

	conn, err := d.DialNamed(context.Background(), "A", "updates.example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !emptyFirst {
		t.Error("the dial offered no (empty) first packet")
	}
	if got == nil || got.Host != "updates.example.com" || got.IP.IsValid() || got.Port != 443 || strict {
		t.Errorf("dest %+v", got)
	}
	conn, err = d.DialNamed(context.Background(), "A", "203.0.113.5", 80)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got.Host != "" || got.IP != netip.MustParseAddr("203.0.113.5") {
		t.Errorf("literal dest %+v", got)
	}
	if _, err := d.DialNamed(context.Background(), "F", "example.com", 80); err == nil || failing.calls.Load() != 1 {
		t.Errorf("a failing exit: err %v after %d attempts (one attempt, no retries)", err, failing.calls.Load())
	}
	if _, err := d.DialNamed(context.Background(), "MISSING", "example.com", 80); err == nil {
		t.Error("an unknown exit name dialled")
	}
}
