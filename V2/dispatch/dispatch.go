// Package dispatch is AppRoute's own TCP dispatcher: the life of one app connection from the moment the core receives
// it to the moment it ends. It restores names (fake IPs, hosts), sniffs the destination name when the app gave none,
// matches the rules, asks the chosen exit to dial (retrying what is worth retrying, within one deadline), and relays the
// bytes both ways. It imports nothing outside the standard library and V2/rule (V2/PLAN.md §0); everything that belongs
// to a proxy engine (the exits, the name tables, the statistics, the events) comes in through the interfaces below.
//
// The order of a connection is fixed (docs/specs/V2-R4-dispatcher.md): names restored from fake IPs and the hosts
// table, then the destination name sniffed (only for a flow that still has none), then an unrestored fake IP refused,
// then the rules, then the dial, then the relay. The strict rule is the exit's job at its DIRECT dial boundary; the
// dispatcher only fails early for the plain case.
package dispatch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// NameSource says how a flow got the name it is judged and dialled by.
type NameSource uint8

const (
	NameApp     NameSource = iota // the app connected by this name (or by an address, with no name)
	NameFake                      // restored from a fake IP
	NameMapping                   // name associated with a real address by the system or the mapping table
	NameSniffed                   // read from the first bytes of the stream
)

// Meta is what the dispatcher knows about one TCP flow. The caller fills it before Serve; Serve changes Host, IP,
// SniffHost and Via as it restores and sniffs names, and nothing else.
type Meta struct {
	names Names // captured with this decision, never reloaded while dialing

	// OpenHost and OpenIP are the destination as the app gave it: the host name it used, or the address when it used
	// none. They are never changed, so a decision can say what a rewrite replaced, and a DIRECT dial of a sniffed name
	// can still go to the address the app chose (Dest.AppAddr).
	OpenHost string
	OpenIP   netip.Addr

	// Host is the name the flow is matched and dialled by ("" for a bare address); IP the address of the destination
	// when known (the app's own, a restored one, or what a rule's lookup found; never used to dial a flow that has a
	// Host). Port is the destination port.
	Host string
	IP   netip.Addr
	Port uint16
	// Zone is the interface scope of a link-local IPv6 destination, kept apart from IP so rules see the plain address.
	Zone string
	// SystemAddr is the address the system resolved for a Host the app used; a hint for a DIRECT dial that the exit
	// may use and no rule reads.
	SystemAddr netip.Addr
	// SniffHost is the name read from the stream; rules judge it before Host.
	SniffHost string
	Via       NameSource

	SrcIP   netip.Addr
	SrcPort uint16

	InName      string
	InUser      string
	Process     string
	ProcessPath string

	// Strict: the flow never leaves DIRECT (the local network aside). Direct: the flow goes DIRECT without rules.
	Strict bool
	Direct bool
}

// RuleHost is the name rules judge: the sniffed one when there is one.
func (m *Meta) RuleHost() string {
	if m.SniffHost != "" {
		return m.SniffHost
	}
	return m.Host
}

// Flow is one connection handed to Serve.
type Flow struct {
	// Conn is the app side. Serve always closes it.
	Conn net.Conn
	Meta Meta
	// Ext is the caller's own state for this flow; the dispatcher hands it back in every call that concerns the flow.
	Ext any
	// Context ends the dial when it is done (the core stopped): a dial nobody waits for must not go on to its deadline.
	// nil: only the deadline and the app ends it.
	Context context.Context
	// NoLookup makes Decide a pure function of what the metadata carries (BP1): it does no lookup, restores no name and
	// never sniffs. A decision that would need any of them (a rule that wants the destination address when there is none, a
	// flow without a name, a name the hosts table gives an address of its own) fails with ErrUndecidable instead, so a caller
	// that must not wait gets "unknown" and never a guess. Serve ignores it.
	NoLookup bool
}

// Names is the table of names the proxy engine keeps: the fake-IP pool (and the plain address-to-name mapping) and the
// hosts file. A nil Names means none of it exists.
type Names interface {
	// Mapping says addresses may stand for names (a fake pool exists, or it only restores).
	Mapping() bool
	// HostByIP is the name an address stands for.
	HostByIP(ip netip.Addr) (host string, ok bool)
	// IsFake says the address is in the fake range.
	IsFake(ip netip.Addr) bool
	// HostAddr is the address the hosts table gives host.
	HostAddr(host string) (netip.Addr, bool)
}

// Resolver looks a name up for a rule that needs the address.
type Resolver interface {
	Lookup(ctx context.Context, host string) (netip.Addr, error)
}

// The exit types live in V2/exit, which groups and the engine share with the dispatcher; the names below keep the
// dispatcher's own vocabulary.
type (
	// Exit is where a rule sends a flow: DIRECT, REJECT, a node, a group. Groups pick their member inside DialTCP.
	Exit = exit.Exit
	// Dial is what an attempt gets; Dest the destination in it.
	Dial = exit.Dial
	Dest = exit.Dest
	// DialResult is a successful TCP attempt.
	DialResult = exit.TCPResult
)

// DialError is a failed attempt, classified by the exit.
type DialError = exit.DialError

// The failure kinds, as the events carry them.
const (
	KindOffline      = exit.FailOffline
	KindRefused      = exit.FailRefused
	KindTimeout      = exit.FailTimeout
	KindAuth         = exit.FailAuth
	KindDNS          = exit.FailDNS
	KindRejected     = exit.FailRejected
	KindStrictDirect = exit.FailStrictDirect
	KindUnknown      = exit.FailUnknown

	// ReasonFakeIPMissing: the destination was a fake IP whose name is gone, so nothing was dialled.
	ReasonFakeIPMissing = exit.ReasonFakeIPMissing
)

// Config is one published configuration: the rules and the exits they point at. The dispatcher takes one per flow and
// uses it for the match and the exit lookup, so a rule never reaches an exit of another version.
type Config interface {
	// Next is the index of the first rule at or after from that matches m, or -1.
	Next(m *rule.Meta, from int) int
	// Rule describes rule i: its type name, payload and the policy it names.
	Rule(i int) RuleInfo
	// Exit looks a policy name up.
	Exit(policy string) (Exit, bool)
}

// NameConfig binds name restoration and lazy resolution to one routing snapshot.
type NameConfig interface {
	Names() Names
	Resolver() Resolver
}

// RuleInfo is a rule as a decision shows it.
type RuleInfo struct {
	Type    string
	Payload string
	Policy  string
}

// ConfigSource publishes the current Config.
type ConfigSource interface{ Current() Config }

// Observer receives what the dispatcher found out about a flow. It is the one place results leave the dispatcher, so
// whoever keeps events, statistics and the connection list does it from here and nowhere else.
type Observer interface {
	// Established is called once the destination is connected and before the first byte moves. The returned Tracker
	// counts the bytes and is closed when the connection ends.
	Established(f *Flow, e *Established) Tracker
	// Failed is called when the flow ends without a connection to the destination: no tracker exists then.
	Failed(f *Flow, e *Failed)
}

// Established describes a connection that exists.
type Established struct {
	Rule, Payload string
	Chain         []string // outermost first
	Entry         []string
	Initial       int64 // bytes of the first packet already sent
	Remote        net.Conn
	// Kill ends the connection from outside: it closes both sides and wakes the relay. Safe to call at any time, any
	// number of times.
	Kill func()
}

// Failed describes a flow that never reached its destination.
type Failed struct {
	Rule, Payload string // empty when no rule had been matched
	Chain         []string
	Elapsed       time.Duration
	Kind, Reason  string
}

// Tracker counts a connection's bytes and registers its end.
type Tracker interface {
	AddUp(n int64)
	AddDown(n int64)
	// Close is called when the relay ended, and may also be called by whoever ends the connection from outside (after
	// which the relay's own call is a no-op).
	Close() error
}

// Sniffing configures the destination-name sniffer. The zero value is off.
type Sniffing struct {
	// Active is asked per flow (the engine can switch sniffing off); nil means off.
	Active func() bool
	// Skip says a destination is never sniffed (a tailnet, the local network, link-local: a rewrite would take away the
	// address that the rules and the strict exception match on).
	Skip func(ip netip.Addr) bool
}

// Options configures a Dispatcher.
type Options struct {
	Source   ConfigSource
	Observer Observer
	Names    Names    // may be nil
	Resolver Resolver // may be nil: a rule that needs an address does not get one
	Sniff    Sniffing
	UDP      UDPConfig // used by UDP sessions only
	// IsLocal says an address is on the local network (the strict exception); the port is checked by the dispatcher.
	IsLocal func(netip.Addr) bool
	// PrepareFlow, when set, adjusts a flow's metadata (such as destination-based Strict or Direct flags) after
	// name restoration and sniffing and before rule matching. It must be fast and lock-free because Decide calls it
	// under NoLookup as well.
	PrepareFlow func(m *Meta)
	// DialTimeout is the node budget: it bounds one attempt at a node (Dial.NodeTimeout, which groups apply to their
	// members too) and the whole dial of a flow whose exit cannot end at DIRECT, retries included (5 s in the proxy
	// engine). DirectTimeout bounds the whole dial of a flow whose exit may end at DIRECT (exit.MayEndDirect; a strict flow
	// never does): the OS gives its own connect 75 s, and a lossy network is slow, not down (A1). 0: DialTimeout.
	// LookupTimeout bounds one lookup for a rule.
	DialTimeout   time.Duration
	DirectTimeout time.Duration
	LookupTimeout time.Duration
	// Hangup watches the app side of a flow while its dial is pending and calls gone once the app has closed it for good;
	// a half-close (the app finished sending and still waits for the answer) is not a hangup. stop ends the watch and
	// returns once it no longer touches the connection. nil: only the deadline and Flow.Context end a dial.
	Hangup func(app net.Conn, gone func()) (stop func())
	// Classify turns the error of a failed attempt at x into the *DialError the retry policy and the events read (kind,
	// reason, whether retrying can help). It is where the engine's own classification and its log line live, once per
	// attempt of the exit a rule named; a group's members return plain errors. nil: errors that are not a *DialError
	// are kind unknown and retried.
	Classify func(nw exit.Network, f *Flow, x Exit, err error) error
	// Logf is optional, for debug lines that carry no address or name.
	Logf func(format string, args ...any)
}

// ErrUndecidable: Decide with Flow.NoLookup could not answer from the metadata alone.
var ErrUndecidable = errors.New("dispatch: the decision needs a lookup, a name or the hosts table")

// ErrNoConfig is what a flow fails with when nothing is published.
var ErrNoConfig = errors.New("dispatch: no configuration")
