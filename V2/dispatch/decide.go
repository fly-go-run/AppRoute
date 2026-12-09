package dispatch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// ErrFakeIPMissing: the destination is a fake IP whose name nobody knows any more, so it stands for nothing and is never
// dialled.
var ErrFakeIPMissing = errors.New("dispatch: fake IP without a name")

// Decision is where a flow would go: the answer of Decide.
type Decision struct {
	// Config is the published configuration the decision was made from; Exit belongs to it.
	Config Config
	// Meta is the flow's metadata after names were restored (a fake IP back to its name).
	Meta Meta
	// Rule is the matched rule; empty when no rule matched and the flow takes the default exit.
	Rule RuleInfo
	Exit exit.Exit
	// NoUDP: a UDP decision whose matched exit carries no UDP (matching stops at that rule; Exit says where it would have
	// gone).
	NoUDP bool
	// Dest is the destination as the exits get it for this network, Strict included: a strict flow with Dest.Strict set
	// cannot end at DIRECT.
	Dest exit.Dest
}

// Decide runs the first steps of a flow's life and no more: names restored, an unmapped fake IP refused, the rules matched
// and the exit looked up, all from one published configuration. It does not sniff, dial or report anything, so what it
// says is what the real path would choose except for a name only the first bytes of the stream give. It changes f.Meta the
// way Serve does.
//
// With f.NoLookup it also never waits and never does I/O: a flow with neither a Host nor an IP, a Host the hosts table maps to an
// address (the real dial uses that address, which the metadata does not carry) and a rule that asks for the destination address
// when f.Meta.IP is empty all fail with ErrUndecidable (BP1). A flow with an IP and no Host is decided by address (BP2): its domain rules
// cannot match, as on the real path when sniffing finds no name, and no fake IP is turned back into its name (that takes the pool's
// lock). A rule that names a group is never asked whether the group carries UDP (an auto group would take its pick lock).
func (d *Dispatcher) Decide(f *Flow, nw rule.Network) (Decision, error) {
	cfg := d.o.Source.Current()
	if cfg == nil {
		return Decision{}, ErrNoConfig
	}
	m := &f.Meta
	d.restoreNamesUnless(m, cfg, f.NoLookup) // under NoLookup no name is restored: HostByIP would take the pool's lock
	if f.NoLookup {
		if m.Host == "" && !m.IP.IsValid() {
			return Decision{}, ErrUndecidable
		}
		if m.names != nil {
			if _, ok := m.names.HostAddr(m.Host); ok {
				return Decision{}, ErrUndecidable
			}
		}
	}
	if m.Host == "" && m.IP.IsValid() && m.names != nil && m.names.IsFake(m.IP) {
		return Decision{}, ErrFakeIPMissing
	}
	if d.o.PrepareFlow != nil {
		d.o.PrepareFlow(m)
	}
	rt, err := d.route(f, nw, cfg)
	if err != nil {
		return Decision{}, err
	}
	en := exit.TCP
	if nw == rule.UDP {
		en = exit.UDP
	}
	return Decision{Config: rt.cfg, Meta: *m, Rule: rt.info, Exit: rt.exit, NoUDP: rt.noUDP, Dest: d.dest(m, en)}, nil
}

// emptyFirst is the first packet of a stream that has none yet. An exit whose dial finishes with the first write (a lazy
// connection, a handshake that travels with the first bytes) writes it inside the attempt, under the attempt's
// cancellation, so a node that cannot be reached fails there and a group falls back to its next member. Without it the
// dial would report success and the failure would appear at the caller's first write, past the group's fallback.
type emptyFirst struct{}

func (emptyFirst) Bytes() []byte { return nil }
func (emptyFirst) View() []byte  { return nil }

// DialNamed connects to host:port through the exit called name, with one attempt: no rules, no sniffing, no retries, no
// events, no entry in the connection list. It is for the engine's own traffic (downloads of rule sets and subscriptions
// through the hidden update group), which is not an app's flow: it is not strict, and a group may fall back to DIRECT as
// it is built to. ctx bounds the attempt, handshake included (see emptyFirst).
func (d *Dispatcher) DialNamed(ctx context.Context, name, host string, port uint16) (net.Conn, error) {
	cfg := d.o.Source.Current()
	if cfg == nil {
		return nil, ErrNoConfig
	}
	x, ok := cfg.Exit(name)
	if !ok {
		return nil, fmt.Errorf("dispatch: no exit %q", name)
	}
	dst := exit.Dest{Port: port}
	if ip, err := netip.ParseAddr(host); err == nil {
		dst.IP = ip.Unmap()
	} else {
		dst.Host = host
	}
	res, err := x.DialTCP(ctx, &exit.Dial{Dest: dst, First: emptyFirst{}})
	if err != nil {
		return nil, err
	}
	if res.Conn == nil {
		return nil, errors.New("dispatch: exit returned no connection")
	}
	return res.Conn, nil
}
