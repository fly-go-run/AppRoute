package engine

import (
	"net"
	"net/netip"
	"strconv"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

// The TCP dial budgets (A1, docs/specs/A1-direct-dial-budget.md); variables so tests can shorten them before the
// dispatcher is made.
var (
	// nodeDialTimeout bounds one attempt at a node, and the whole dial of a flow that cannot end at DIRECT: a node must
	// fail fast so the fallback order and the UI see it.
	nodeDialTimeout = 5 * time.Second
	// directDialTimeout bounds the whole dial of a flow that may end at DIRECT, lookup and retries included: the OS gives
	// its own connect 75 s (net.inet.tcp.keepinit), and in a lossy network a direct connection that needs ten SYNs still
	// connects (2026-11-08: 38 s) where a 5 s budget turned every slow one into a failure.
	directDialTimeout = 75 * time.Second
)

const defaultUDPTimeout = 5 * time.Second

type dnsPreference uint8

const (
	dnsAny dnsPreference = iota
	dnsV4
	dnsV6
	dnsPrefer4
	dnsPrefer6
)

// flowMetadata is the event-boundary state of an accepted NE flow: the destination and identity it was opened with, which
// the dispatcher's own copy (V2D.Flow.Meta, a value of its own) starts from. v2Flow.sync brings Host, IP, SniffHost and Via
// back from the dispatcher's copy, field by field and only when one changed: a raced dial candidate may be reading.
type flowMetadata struct {
	V2D.Meta
	Network string // "tcp" or "udp"
}

func (m *flowMetadata) Clone() *flowMetadata           { c := *m; return &c }
func (m *flowMetadata) SourceAddrPort() netip.AddrPort { return netip.AddrPortFrom(m.SrcIP, m.SrcPort) }
func (m *flowMetadata) SourceDetail() string           { return m.SourceAddrPort().String() }
func (m *flowMetadata) RemoteAddress() string {
	h := m.Host
	if h == "" {
		h = m.IP.String()
	}
	return net.JoinHostPort(h, strconv.Itoa(int(m.Port)))
}
func (m *flowMetadata) SetRemoteAddress(address string) error {
	d, err := nodeDest(address)
	if err != nil {
		return err
	}
	m.Host, m.IP, m.Port = d.Host, d.IP, d.Port
	return nil
}

type dialFailure struct {
	Metadata          *flowMetadata
	Rule, RulePayload string
	Chain             []string
	Elapsed           time.Duration
	Kind, Reason      string
}
