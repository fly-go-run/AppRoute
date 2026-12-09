// Package exit is the one interface of where a flow can go: DIRECT, REJECT, a node, a group of those
// (docs/specs/V2-R9-S0-interfaces.md §2). The dispatcher (V2/dispatch) asks an Exit to dial, the groups (V2/group) are
// Exits that choose between Exits, and the engine gives both its own implementations. It imports nothing outside the
// standard library, so every side can depend on it without depending on each other.
package exit

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Network is the transport an exit is asked about: a group may pick differently for TCP and UDP.
type Network uint8

const (
	TCP Network = iota
	UDP
)

// Kind is what an exit is.
type Kind uint8

const (
	KindProxy  Kind = iota // a node
	KindDirect             // the DIRECT adapter itself (a group that may choose it is KindGroup)
	KindReject             // REJECT and its relatives: the policy's answer, not a node
	KindGroup              // a group; Unwrap says what it picks
)

// Errors an exit or a group returns itself. A member's own errors pass through unchanged.
var (
	// ErrStrictDirect: the flow is strict and the choice is DIRECT. A policy refusal, never a node failure.
	ErrStrictDirect = errors.New("group: a strict flow does not take DIRECT")
	// ErrNoUDP: the chosen member carries no UDP (or the group has UDP switched off). It never falls back to another member
	// or to DIRECT.
	ErrNoUDP = errors.New("group: the chosen member carries no UDP")
)

// PolicyRefusal wraps an error that is the policy's answer, not the exit's fault (a strict flow refused at DIRECT, a
// protocol the exit does not carry, a link-local destination through a proxy). A group neither counts it against the
// member nor starts a check for it.
type PolicyRefusal struct{ Err error }

func (e *PolicyRefusal) Error() string { return e.Err.Error() }
func (e *PolicyRefusal) Unwrap() error { return e.Err }

// Health is what the checks found about one node for one probe URL. The record itself lives with the node, so the
// background checks, a manual speed test, every group that lists the node and the controller's history all read and
// write one place; a group keeps no copy.
type Health struct {
	// Alive: the last check for the URL passed, or the node was never checked (a new node counts as alive until a check
	// says otherwise).
	Alive bool
	// Delay in milliseconds of the last passed check, 0xffff when there is none.
	Delay uint16
}

// Dest is the destination of one attempt. It is a value: an exit never changes it, and a race copies it freely.
type Dest struct {
	Host string // a name; "" when the flow goes by address
	IP   netip.Addr
	Port uint16
	// Zone is the interface scope of a link-local IPv6 destination, kept apart from IP so rules see the plain address.
	Zone string
	// SystemAddr is the address the system resolved for Host; a hint that only DIRECT uses (A1: a candidate for every
	// name, and the one address of an intranet name).
	SystemAddr netip.Addr
	// AppAddr is the address the app itself connected to, when the app gave no name and the core sniffed one (Host). Only
	// DIRECT reads it: it dials this address first and resolves Host only when it does not connect (SN1). Rules and proxy
	// exits go by Host.
	AppAddr netip.Addr
	// Strict: the dial must not end at DIRECT (the local network aside; the caller has already applied that exception).
	Strict bool
	// Exempt: the flow is strict and the local-network exception applied to this destination, so Strict is false. An exit
	// that dials DIRECT still holds the destination to what the exception was judged on: an address literal, not a name
	// (a name would be resolved again, possibly to another address).
	Exempt bool
}

// First is the start of the app's stream, which an exit may write into its connection during the attempt.
type First interface {
	// Bytes is a stable copy (a race gives every candidate its own write).
	Bytes() []byte
	// View is the bytes read so far without a copy; the caller must not keep or change them.
	View() []byte
}

// Dial is what one attempt gets.
type Dial struct {
	Dest  Dest
	First First // TCP only; nil: there is none
	// Ext is the caller's own state for this flow. Exits that need the engine's per-flow state find it there.
	Ext any
	// Raced: the dial is one candidate of a race. An exit whose dial depends on state it must not share with a sibling
	// attempt takes its own copy.
	Raced bool
	// NodeTimeout bounds one attempt at a node (KindProxy), wherever it is made: the dispatcher for a node a rule named, a
	// group for the member it dials (AttemptContext). A node must fail fast so the fallback order and the UI see it, while
	// a DIRECT attempt of the same flow may take the OS's time (A1). 0: the caller's context alone.
	NodeTimeout time.Duration
}

// AttemptContext is the context of one attempt at m within ctx: a node's is bounded by d.NodeTimeout, anything else
// (DIRECT, a nested group, which bounds its own members) gets ctx as it is. The cancel must be called when the attempt is
// over.
func AttemptContext(ctx context.Context, m Exit, d *Dial) (context.Context, context.CancelFunc) {
	if d.NodeTimeout > 0 && m.Kind() == KindProxy {
		return context.WithTimeout(ctx, d.NodeTimeout)
	}
	return ctx, func() {}
}

// TCPResult is a successful TCP attempt.
type TCPResult struct {
	// Conn is the stream to the destination. CloseWrite, when the protocol has it, must be reachable on this value itself
	// (a wrapper must forward it), or the relay closes the whole stream where it should half-close.
	Conn net.Conn
	// Chain is what the connection really went through, outermost first, node last; Entry the entry a chained node
	// really used, outermost first. Both describe the attempt that won, never a prediction.
	Chain []string
	Entry []string
	// Consumed is how many bytes of the app's first packet the exit already wrote into the stream.
	Consumed int
}

// UDPResult is a successful UDP attempt.
type UDPResult struct {
	Conn  PacketConn
	Chain []string // as TCPResult.Chain
	// Direct: the node it ended at is DIRECT.
	Direct bool
}

// PacketConn is an exit's packet connection.
type PacketConn interface {
	// WriteTo sends one datagram to an address (a link-local one carries its zone).
	WriteTo(p []byte, to netip.AddrPort) (int, error)
	// ReadFrom waits for the next datagram. done, when not nil, hands the buffer back and is called once the data has been
	// used. from is invalid when the exit does not say where it came from.
	ReadFrom() (data []byte, done func(), from netip.AddrPort, err error)
	SetReadDeadline(t time.Time) error
	// Resolve is the address a datagram for d goes to at this exit when d is a name.
	Resolve(ctx context.Context, d *Dest) (netip.AddrPort, error)
	Close() error
}

// Exit is where a rule sends a flow, and what a group chooses between.
type Exit interface {
	Name() string
	Kind() Kind
	// SupportsUDP: a UDP dial through the exit can succeed. For a group, by the member it would pick now.
	SupportsUDP() bool
	// Unwrap is what this exit picks for n: nil for a node, DIRECT and REJECT. It changes nothing; touch says the caller is
	// about to use the answer, so a group that checks its members lazily counts the use.
	Unwrap(n Network, touch bool) Exit
	// DialTCP and ListenUDP make one attempt, honouring ctx. An exit that dials DIRECT refuses d.Dest.Strict.
	DialTCP(ctx context.Context, d *Dial) (TCPResult, error)
	ListenUDP(ctx context.Context, d *Dial) (UDPResult, error)
	// ResetSession drops a transport session that belongs to the old network; the exit stays usable and connects anew on
	// the next dial. Groups, DIRECT and REJECT do nothing.
	ResetSession()
	// Close ends the exit for good. It is idempotent.
	Close() error
}

// Optional abilities, each with one consumer; found by a type assertion.

// Info is what the controller shows of an exit.
type Info struct {
	Name, Type  string   // Type is lower case
	Unsupported []string // fixed option names; absent for usable exits
	Now         string
	All         []string
	History     []Delay
	Hidden      bool
	UDP         bool
}

// Delay is one entry of an exit's check history.
type Delay struct {
	Time  time.Time
	Delay uint16
}

// Reporter describes an exit to the controller.
type Reporter interface{ Info() Info }

// Chooser is a group whose member can be picked (select, url-test, fallback).
type Chooser interface {
	Now() string
	Members() []Exit
	Set(name string) error
	ForceSet(name string)
	Choice() (string, bool)
	UDPChoice() (member string, alive, ok bool)
}

// Checked is a node the checks can measure.
type Checked interface {
	// Health is the node's record for url.
	Health(url string) Health
	// Probe measures the node once for url through its own dial and records the result in its Health, unless the network
	// changed since generation or ctx was cancelled (a result of the old network says nothing about the node). expected is
	// the status the URL must answer ("" or "*": any). The delay is in milliseconds; a probe that got an unexpected status
	// still returns the delay and no error, and records the node as not alive.
	Probe(ctx context.Context, url, expected string, generation uint64) (uint16, error)
}

// Checker is a group that checks its members (url-test, fallback).
type Checker interface {
	Check()
	CheckFresh()
	URL() string
	Members() []Exit
}

// Starter begins a group's background work; it starts once.
type Starter interface{ Start() }

// maxDepth bounds the walk down nested groups.
const maxDepth = 16

// PredictChain is where a dial for n would go now: x, then what each group resolves to, outermost first. It is a
// prediction, used to describe a failed dial; the chain of a connection that exists is TCPResult.Chain.
func PredictChain(x Exit, n Network) []string {
	var chain []string
	for e := x; e != nil && len(chain) < maxDepth; e = e.Unwrap(n, false) {
		chain = append(chain, e.Name())
	}
	return chain
}

// Candidates is a group whose dial may go to other members than the one it would pick now: a url-test or fallback group
// races the next member and fails over, down to the last. A group without it dials what Unwrap says.
type Candidates interface{ Candidates() []Exit }

// MayEndDirect says a dial through x for n can end at DIRECT: x is DIRECT, or a group whose pick (a select group) or any
// of whose candidates (a url-test or fallback group) may, nested groups included. It decides the budget of a flow's dial
// (A1): DIRECT gets the OS's patience, a dial that can only end at a node keeps the node's.
func MayEndDirect(x Exit, n Network) bool { return mayEndDirect(x, n, 0) }

func mayEndDirect(x Exit, n Network, depth int) bool {
	if x == nil || depth >= maxDepth {
		return false
	}
	switch x.Kind() {
	case KindDirect:
		return true
	case KindGroup:
	default:
		return false
	}
	if c, ok := x.(Candidates); ok {
		for _, m := range c.Candidates() {
			if mayEndDirect(m, n, depth+1) {
				return true
			}
		}
		return false
	}
	return mayEndDirect(x.Unwrap(n, false), n, depth+1)
}

// Leaf is the exit x ends at once its groups are unwrapped, without counting as a use of them.
func Leaf(x Exit, n Network) Exit {
	last := x
	for i := 0; i < maxDepth; i++ {
		next := last.Unwrap(n, false)
		if next == nil {
			break
		}
		last = next
	}
	return last
}
