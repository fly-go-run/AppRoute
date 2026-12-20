package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
)

// SelectMobileNode switches the built-in selector without opening a REST listener.
func SelectMobileNode(name string) bool { return SelectMobileGroup(SelectGroup, name) }

// SelectMobileGroup switches a select group (节点选择 or a profile's select group).
// As with restSelect, publish only after the selection is durably stored.
func SelectMobileGroup(group, name string) bool {
	// Read under mu before selectionTxn, never the other way round.
	if group != SelectGroup && mobileGroupKind(group) != groupTypeSelect {
		return false
	}
	selectionTxn.Lock()
	defer selectionTxn.Unlock()
	s := cur.Load()
	if s == nil || s.exits[group] == nil || s.exits[group].Kind() != V2X.KindGroup {
		return false
	}
	ch, ok := capability[V2X.Chooser](s, s.exits[group])
	if !ok || !chooserHas(ch, name) {
		return false
	}
	values := copyMap(selections.values)
	values[group] = name
	if selections.commit(values, func() { _ = ch.Set(name) }) != nil {
		return false
	}
	evaluateChoices(false)
	return true
}

// MobileGroup is one of the profile's groups as the phone lists it: what it uses now and what it can use.
type MobileGroup struct {
	Name string   `json:"name"`
	Type string   `json:"type"` // select, url-test or fallback
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

func mobileGroupKind(name string) string {
	mu.RLock()
	defer mu.RUnlock()
	for _, g := range currentNode.profileGroups {
		if g.name == name {
			return g.kind
		}
	}
	return ""
}

// MobileGroups lists the profile's groups in profile order; hollow ones are left out, as in every member list.
func MobileGroups() []MobileGroup {
	mu.RLock()
	rendered := currentNode.profileGroups
	mu.RUnlock()
	s := cur.Load()
	if s == nil {
		return nil
	}
	var out []MobileGroup
	for _, g := range rendered {
		if g.empty {
			continue
		}
		rep, ok := capability[V2X.Reporter](s, s.exits[g.name])
		if !ok {
			continue
		}
		info := rep.Info()
		out = append(out, MobileGroup{Name: g.name, Type: g.kind, Now: info.Now, All: append([]string(nil), info.All...)})
	}
	return out
}

// MobileSubscriptionSummaries omits node details and rename history. Called
// under the same read lock as Status, without building unrelated diagnostics.
func MobileSubscriptionSummaries() map[string]SubscriptionStatus {
	mu.RLock()
	defer mu.RUnlock()
	out := make(map[string]SubscriptionStatus, len(subList))
	for _, s := range subList {
		out[s.id] = s.summary()
	}
	return out
}

// MobileSelection reads the current selection without copying the whole member list.
func MobileSelection() string {
	if s := cur.Load(); s != nil {
		if ch, ok := capability[V2X.Chooser](s, s.exits[SelectGroup]); ok {
			return ch.Now()
		}
	}
	return ""
}

// MobileSelectMembers are 节点选择's members, in order.
func MobileSelectMembers() (all []string, now string) {
	s := cur.Load()
	if s == nil {
		return nil, ""
	}
	rep, ok := capability[V2X.Reporter](s, s.exits[SelectGroup])
	if !ok {
		return nil, ""
	}
	info := rep.Info()
	return append([]string(nil), info.All...), info.Now
}

// SetMobileTrafficZone runs before engine.Start, while the counter is stopped.
// Go's Android time.Local is UTC even when the phone is in another time zone.
func SetMobileTrafficZone(id string, offset int) {
	loc, err := time.LoadLocation(id)
	if err != nil || id == "" {
		loc = time.FixedZone(id, offset)
	}
	traffic.now = func() time.Time { return time.Now().In(loc) }
}

// MobileTraffic keeps rate counters current. Only a visible dashboard needs
// to settle open connections between minute boundaries.
func MobileTraffic(visible bool) (up, down, today int64) {
	up, down, _ = theConns.ConnSummary()
	return up, down, traffic.todaySnapshot(visible).Proxy
}

// MobileAutoChoice reports the current TCP selection. An untested candidate
// (initial Health.Alive=true, Delay=0xffff) is not a verified member.
func MobileAutoChoice() string {
	s := cur.Load()
	if s == nil {
		return ""
	}
	g, ok := s.exits[AutoGroup].(V2X.Chooser)
	if !ok {
		return ""
	}
	name, alive := g.Choice()
	if !alive {
		return ""
	}
	n, ok := s.exits[name].(V2X.Checked)
	if !ok {
		return ""
	}
	h := n.Health(autoTestURL)
	if !h.Alive || h.Delay == 0xffff {
		return ""
	}
	return name
}

// Positive values are milliseconds. These codes are shared with Android's delay label.
const (
	ProbeFailed      = 0
	ProbeTimeout     = -1
	ProbeUnsupported = -2
)

func probeMobile(ctx context.Context, n V2X.Checked) int {
	ms, err := n.Probe(ctx, autoTestURL, "204", currentCheckGeneration())
	var timeout net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return ProbeTimeout
	}
	if err != nil || !n.Health(autoTestURL).Alive {
		return ProbeFailed
	}
	return max(1, int(ms))
}

func ProbeMobileNode(ctx context.Context, name string) int {
	s := cur.Load()
	if s == nil || s.exits[name] == nil {
		return ProbeFailed
	}
	n, ok := capability[V2X.Checked](s, s.exits[name])
	if !ok {
		return ProbeUnsupported
	}
	return probeMobile(ctx, n)
}

// ProbeOfflineNode uses a single disposable outbound. It does not publish
// an engine snapshot, bind a listener, or mutate the active selector.
func ProbeOfflineNode(ctx context.Context, d V2N.Def) int {
	if !d.Supported() || d.DialerProxy != "" {
		return ProbeUnsupported
	}
	family, pref := "ip", preferNone
	switch d.Dial.IPVersion {
	case "ipv4":
		family = "ip4"
	case "ipv6":
		family = "ip6"
	case "ipv4-prefer":
		pref = prefer4
	case "ipv6-prefer":
		pref = prefer6
	}
	resolve := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, family, host)
	}
	sd := serverDialer{s: &netSockets{iface: d.Dial.Interface}, resolve: resolve, pref: pref}
	ob, err := nativeOpen(d, V2O.Dialer{Resolve: resolve, DialTCP: sd.dialTCP, ListenPacket: sd.listenPacket})
	if err != nil {
		return ProbeFailed
	}
	n := &nodeExit{def: d, ob: ob}
	defer n.Close()
	return probeMobile(ctx, n)
}
