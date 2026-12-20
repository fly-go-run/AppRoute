package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2G "github.com/fly-go-run/AppRoute/V2/group"
)

var checksEnabled atomic.Bool
var checkGeneration atomic.Uint64
var fastFailover atomic.Bool

func init()                          { checksEnabled.Store(true); fastFailover.Store(true) }
func backgroundChecksEnabled() bool  { return checksEnabled.Load() }
func setBackgroundChecks(v bool) {
	if checksEnabled.Swap(v) != v {
		notifyRecheckWatch()
	}
}
func currentCheckGeneration() uint64 { return checkGeneration.Load() }
func bumpCheckGeneration()           { checkGeneration.Add(1) }
func setFastFailover(v bool)         { fastFailover.Store(v) }

type groupState struct {
	self    V2X.Exit
	kind    string
	hidden  bool
	members []V2X.Exit
	record  V2X.Record
}

func (g *groupState) Health(url string) V2X.Health { return g.record.Health(url) }
func (g *groupState) Probe(ctx context.Context, url, expected string, generation uint64) (uint16, error) {
	d, alive, err := V2G.Probe(ctx, url, func(ctx context.Context, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		dest := V2X.Dest{Host: host, Port: uint16(p)}
		if ip, err := netip.ParseAddr(host); err == nil {
			dest.Host = ""
			dest.IP = ip
		}
		r, err := g.self.DialTCP(ctx, &V2X.Dial{Dest: dest})
		return r.Conn, err
	}, probeStatus(expected))
	ms := uint16(min(d.Milliseconds(), 0xfffe))
	if !errors.Is(ctx.Err(), context.Canceled) && generation == currentCheckGeneration() {
		g.record.Add(url, ms, alive && err == nil)
	}
	return ms, err
}
func (g *groupState) Info() V2X.Info {
	all := make([]string, 0, len(g.members))
	for _, m := range g.members {
		all = append(all, m.Name())
	}
	return V2X.Info{Name: g.self.Name(), Type: g.kind, Now: g.self.(V2X.Chooser).Now(), All: all, History: g.record.History(), Hidden: g.hidden, UDP: g.self.SupportsUDP()}
}

type nativeSelect struct {
	*V2G.Select
	*groupState
}

func (g *nativeSelect) Members() []V2X.Exit             { return append([]V2X.Exit(nil), g.members...) }
func (g *nativeSelect) Choice() (string, bool)          { return g.Now(), true }
func (g *nativeSelect) UDPChoice() (string, bool, bool) { return g.Now(), true, g.SupportsUDP() }

type nativeAuto struct {
	*V2G.AutoGroup
	*groupState
}

func (g *nativeAuto) Members() []V2X.Exit { return append([]V2X.Exit(nil), g.members...) }

// groupKind is how a group picks among its members.
type groupKind uint8

const (
	kindSelect groupKind = iota
	kindURLTest
	kindFallback
)

// restType is the type string the REST controller reports (groupState.kind).
func (k groupKind) restType() string {
	switch k {
	case kindSelect:
		return "selector"
	case kindURLTest:
		return "urltest"
	}
	return "fallback"
}

// groupSpec is one group before its members exist as exits: what the node set, the profile, the chains and the policy
// fallbacks produce and buildNativeGroups consumes.
type groupSpec struct {
	Name    string
	Kind    groupKind
	Members []string // member names in order; empty when Empty
	// Empty marks a hollow group that only a generated placeholder has: no members, routes REJECT internally, REST shows no
	// members. A user group whose member is REJECT is not empty: it lists REJECT.
	Empty     bool
	Hidden    bool
	URL       string // url-test / fallback probe; "" = autoTestURL
	Expected  string // expected status, e.g. "204"
	Interval  int    // seconds
	Tolerance int    // ms, url-test only
	MaxFailed int
}

func nativeGroup(spec groupSpec, members []V2X.Exit) (V2X.Exit, error) {
	state := &groupState{kind: spec.Kind.restType(), hidden: spec.Hidden, members: append([]V2X.Exit(nil), members...)}
	internal := members
	if spec.Empty || len(internal) == 0 {
		state.members = []V2X.Exit{}
		internal = []V2X.Exit{theReject}
	}
	onChange := func(_ string, r V2G.Reason) { kickChoices(r == V2G.Manual) }
	if spec.Kind == kindSelect {
		s, err := V2G.NewSelect(spec.Name, internal, V2G.SelectOptions{OnChange: onChange})
		if err != nil {
			return nil, err
		}
		g := &nativeSelect{Select: s, groupState: state}
		state.self = g
		return g, nil
	}
	checked := make([]V2G.Checked, len(internal))
	for i, m := range internal {
		v, ok := m.(V2G.Checked)
		if !ok {
			return nil, errors.New("group member cannot be checked")
		}
		checked[i] = v
	}
	mode := V2G.ModeURLTest
	if spec.Kind == kindFallback {
		mode = V2G.ModeFallback
	}
	url := spec.URL
	if url == "" {
		url = autoTestURL
	}
	a, err := V2G.NewAuto(spec.Name, checked, V2G.AutoOptions{Mode: mode, URL: url, Expected: spec.Expected, Interval: time.Duration(spec.Interval) * time.Second, Lazy: true, MaxFailedTimes: spec.MaxFailed, Tolerance: uint16(spec.Tolerance), Env: V2G.Env{ChecksEnabled: backgroundChecksEnabled, Generation: currentCheckGeneration, FastFailover: fastFailover.Load}, OnChange: onChange})
	if err != nil {
		return nil, err
	}
	g := &nativeAuto{AutoGroup: a, groupState: state}
	state.self = g
	return g, nil
}

func buildNativeGroups(ns nodeSet, fallback []string, nodes map[string]*nodeExit, old *snapshot, rebuild bool) (map[string]V2X.Exit, []string, error) {
	exits := map[string]V2X.Exit{"DIRECT": theDirect, "REJECT": theReject, "REJECT-DROP": theRejectDrop}
	for name, n := range nodes {
		exits[name] = n
	}
	defs := append(append([]groupSpec(nil), ns.groups...), fallbackGroupConfigs(fallback, ns.targets)...)
	specs := map[string]groupSpec{}
	for _, g := range defs {
		specs[g.Name] = g
	}
	visiting := map[string]bool{}
	var build func(string) (V2X.Exit, error)
	build = func(name string) (V2X.Exit, error) {
		if x := exits[name]; x != nil {
			return x, nil
		}
		spec, ok := specs[name]
		if !ok || visiting[name] {
			return nil, errors.New("invalid group dependency")
		}
		if !rebuild && old != nil {
			if x := old.exits[name]; x != nil {
				exits[name] = x
				return x, nil
			}
		}
		visiting[name] = true
		var members []V2X.Exit
		for _, n := range spec.Members {
			m, err := build(n)
			if err != nil {
				return nil, err
			}
			members = append(members, m)
		}
		x, err := nativeGroup(spec, members)
		if err != nil {
			return nil, err
		}
		exits[name] = x
		delete(visiting, name)
		return x, nil
	}
	order := []string{"DIRECT", "REJECT"}
	for _, d := range ns.nodes {
		order = append(order, d.Name)
	}
	for _, d := range defs {
		if _, err := build(d.Name); err != nil {
			closeNativeGroups(exits, old)
			return nil, nil, err
		}
		order = append(order, d.Name)
	}
	if old != nil {
		if !rebuild {
			order = append([]string(nil), old.order...)
		} else {
			// Apply historically rebuilds GLOBAL with the two built-in groups
			// dependency-first; preserve the controller's recorded ordering.
			for i, name := range order {
				if name == SelectGroup && i+1 < len(order) && order[i+1] == AutoGroup {
					order[i], order[i+1] = order[i+1], order[i]
					break
				}
			}
		}
	}
	return exits, order, nil
}

// These compatibility built-ins still belong to the pre-S8 parser. They
// retain their existing routing/reporting semantics during this step.

func startNativeGroups(exits map[string]V2X.Exit) {
	for _, x := range exits {
		if s, ok := x.(V2X.Starter); ok {
			s.Start()
		}
	}
}
func closeNativeGroups(exits map[string]V2X.Exit, keep *snapshot) {
	for name, x := range exits {
		if x.Kind() == V2X.KindGroup && (keep == nil || keep.exits[name] != x) {
			_ = x.Close()
		}
	}
}
func probeStatus(expected string) func(int) bool {
	return func(code int) bool {
		if expected == "" || expected == "*" {
			return true
		}
		for _, part := range strings.Split(expected, "/") {
			bounds := strings.SplitN(part, "-", 2)
			lo, e := strconv.Atoi(bounds[0])
			if e != nil {
				continue
			}
			hi := lo
			if len(bounds) == 2 {
				hi, e = strconv.Atoi(bounds[1])
				if e != nil {
					continue
				}
			}
			if code >= lo && code <= hi {
				return true
			}
		}
		return false
	}
}
func nativeCheckableGroups() []string {
	var out []string
	for n := range checkers(cur.Load()) {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (x *direct) Health(url string) V2X.Health { return x.record.Health(url) }
func (x *direct) Probe(ctx context.Context, url, expected string, gen uint64) (uint16, error) {
	g := groupState{self: x}
	ms, err := g.Probe(ctx, url, expected, gen)
	if gen == currentCheckGeneration() && !errors.Is(ctx.Err(), context.Canceled) {
		x.record.Add(url, ms, g.Health(url).Alive)
	}
	return ms, err
}
func (x *direct) Info() V2X.Info {
	return V2X.Info{Name: x.Name(), Type: "direct", UDP: true, History: x.record.History()}
}
func (x *reject) Health(url string) V2X.Health { return x.record.Health(url) }
func (x *reject) Probe(ctx context.Context, url, expected string, gen uint64) (uint16, error) {
	if gen == currentCheckGeneration() && !errors.Is(ctx.Err(), context.Canceled) {
		x.record.Add(url, 0, false)
	}
	return 0, errors.New("rejected")
}
func (x *reject) Info() V2X.Info {
	kind := "reject"
	if x.Name() == "REJECT-DROP" {
		kind = "rejectdrop"
	}
	return V2X.Info{Name: x.Name(), Type: kind, UDP: true, History: x.record.History()}
}

func checkedGroups() map[string]V2X.Checker { return checkers(cur.Load()) }
