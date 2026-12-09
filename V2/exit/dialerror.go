package exit

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
)

// The failure kinds, as the events carry them (the Swift side matches these words). A dial error holds one of them and
// never the raw error text, which may carry addresses.
const (
	FailOffline      = "offline"       // no route to the network / the network is down
	FailRefused      = "refused"       // the node or the destination refused the connection
	FailTimeout      = "timeout"       // nothing answered in time
	FailAuth         = "auth"          // the node closed or rejected the handshake (auth, TLS, protocol)
	FailDNS          = "dns"           // the destination name could not be resolved
	FailRejected     = "rejected"      // the rule's policy is REJECT
	FailStrictDirect = "strict-direct" // a strict flow reached DIRECT, which refuses it before opening anything
	FailUnknown      = "unknown"

	// The two a UDP flow can end with without a dial error.
	FailUDPUnsupported = "udp-unsupported" // the matched node cannot carry UDP (never retried on another rule or DIRECT)
	FailQUICBlocked    = "quic-blocked"    // UDP/443 whose final policy is a proxy: closed so the client falls back to TCP
)

// Fixed tokens for a cause the kind alone does not say.
const (
	// ReasonFakeIPMissing: the destination was a fake IP whose name is gone, so nothing was dialled. The kind is FailDNS.
	ReasonFakeIPMissing = "fake-ip-missing"
	// ReasonLinkLocalViaProxy: a link-local IPv6 neighbour is only reachable directly. The kind is FailRefused.
	ReasonLinkLocalViaProxy = "link-local-via-proxy"
)

var (
	// ErrLinkLocalViaProxy: a node was asked for a link-local destination, which no proxy server can reach.
	ErrLinkLocalViaProxy = errors.New("link-local destination cannot go through a proxy")
	// ErrLoopback: the flow comes from a socket this process opened itself; dialling for it would feed the exit its own
	// traffic.
	ErrLoopback = errors.New("reject loopback connection")
	// ErrNoAddress: the name has no address (or none of the wanted family).
	ErrNoAddress = errors.New("no address for the host")
	// ErrClosed: the exit was closed for good (Exit.Close); it dials nothing any more.
	ErrClosed = errors.New("exit closed")
)

// DialError is a failed attempt, classified by the exit that made it.
type DialError struct {
	// Kind is the coarse cause shown to the user (the Fail constants); Reason a fixed token for a cause the kind alone does
	// not say. Neither carries addresses.
	Kind   string
	Reason string
	// Final: retrying cannot change the outcome (strict refusal, an address that does not exist, a failed scoped dial, a
	// closed exit).
	Final bool
	Err   error
}

func (e *DialError) Error() string { return e.Err.Error() }
func (e *DialError) Unwrap() error { return e.Err }

// MarkFinal returns err as a final failure: the same classification, and no retry. A typed error stays typed; any other is
// classified for an exit of the given kind first.
func MarkFinal(err error, k Kind) *DialError {
	de := Classify(err, k)
	if de.Final {
		return de
	}
	cp := *de
	cp.Final = true
	return &cp
}

// Classify is the typed error of a failed dial at an exit of kind k. An error that already is one passes through (the
// exit that made it knew best). Otherwise the kind comes from the error: the policy's own answers first, then the
// network's (offline, name, timeout, refusal), then what a handshake says; the text is the last resort for errors that
// libraries do not type.
func Classify(err error, k Kind) *DialError {
	if err == nil {
		return &DialError{Kind: FailUnknown, Err: errors.New("no error")}
	}
	var de *DialError
	if errors.As(err, &de) {
		return de
	}
	out := &DialError{Kind: FailUnknown, Err: err}
	switch {
	case errors.Is(err, ErrStrictDirect):
		out.Kind, out.Final = FailStrictDirect, true
	case errors.Is(err, ErrLinkLocalViaProxy):
		out.Kind, out.Reason, out.Final = FailRefused, ReasonLinkLocalViaProxy, true
	case errors.Is(err, ErrLoopback):
		out.Kind, out.Final = FailRejected, true
	case k == KindReject:
		out.Kind = FailRejected
	case errors.Is(err, ErrClosed):
		out.Final = true
	default:
		out.Kind, out.Final = byNetwork(err)
	}
	return out
}

func byNetwork(err error) (kind string, final bool) {
	msg := strings.ToLower(err.Error())
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETDOWN) ||
		strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is down") {
		return FailOffline, false
	}
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, ErrNoAddress):
		return FailDNS, true
	case errors.As(err, &dnsErr), strings.Contains(msg, "no such host"), strings.Contains(msg, "dns request"):
		return FailDNS, false
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) ||
		strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") {
		return FailTimeout, false
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "connection refused") {
		return FailRefused, false
	}
	for _, s := range []string{"auth", "unauthorized", "forbidden", "handshake", "tls:", "x509", "certificate", "reality",
		"eof", "reset by peer", "broken pipe", "invalid", "protocol"} {
		if strings.Contains(msg, s) {
			return FailAuth, false
		}
	}
	return FailUnknown, false
}
