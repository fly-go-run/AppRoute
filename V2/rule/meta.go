// Package rule is AppRoute's own rule matcher: it reads the rules text the core hands to the proxy engine and finds,
// for a connection, the first rule that matches. It imports nothing outside the standard library (V2/PLAN.md §0).
package rule

import "net/netip"

// Network is the transport of a connection.
type Network uint8

const (
	TCP Network = iota + 1
	UDP
)

// Meta is what the matcher knows about one connection. The caller owns it for the duration of a match and uses a fresh
// (or Reset) one per connection: the state of the lazy lookup lives in it.
type Meta struct {
	Network Network
	// Domain is the name domain rules judge (the sniffed one when there is one); empty for a bare IP.
	Domain  string
	DstIP   netip.Addr
	DstPort uint16
	SrcIP   netip.Addr
	SrcPort uint16

	InPort      uint16
	InType      string // upper case, e.g. "TUNNEL"
	InUser      string
	InName      string
	Process     string
	ProcessPath string

	// Resolve looks the destination IP up. It is called when a rule needs the IP, the connection has only a name and
	// the rule is not marked no-resolve, at most once per Meta; the address it returns (invalid on failure) is written
	// to DstIP.
	Resolve func() netip.Addr

	// Ext is the caller's own context for its Sets (the matcher never reads it).
	Ext any

	resolved  bool // Resolve was called (successful or not)
	noResolve bool // the rule being evaluated forbids a lookup
	swapped   bool // a `src` RULE-SET is being asked: source and destination are exchanged
}

// NoResolve reports whether the rule being evaluated forbids a lookup (a Set must not resolve then; ResolveIP already
// refuses).
func (m *Meta) NoResolve() bool { return m.noResolve }

// Swapped reports whether the Set is asked about the source side: DstIP / DstPort hold the source, SrcIP / SrcPort the destination.
func (m *Meta) Swapped() bool { return m.swapped }

// Reset forgets the lookup state so the Meta can describe another connection. The fields are the caller's to set.
func (m *Meta) Reset() { m.resolved, m.noResolve, m.swapped = false, false, false }

// ResolveIP makes sure DstIP is filled when the connection has only a name. Rules that read the destination IP call
// it; a Set whose entries are addresses calls it too. It does nothing under a no-resolve rule.
func (m *Meta) ResolveIP() {
	if m.resolved || m.noResolve || m.Resolve == nil || m.DstIP.IsValid() || m.Domain == "" {
		return
	}
	m.resolved = true
	if ip := m.Resolve(); ip.IsValid() {
		m.DstIP = ip
	}
}
