// Package node reads the proxy nodes a user imports (share links, base64 subscription bodies, Clash `proxies:` entries)
// into AppRoute's own node definitions, each carrying the configuration of the V2 outbound that serves it. It imports
// nothing from the proxy engine the core still links and holds no state: parsing only (V2-R9 S4b).
//
// The vocabulary of the intermediate form is the Clash proxy schema (`type`, `server`, `ws-opts`, ...): it is the format
// subscriptions publish and the one the product imports as YAML, so share links are read into it and one set of
// builders turns it into a Def. The share-link readers are written from the link conventions (SIP002, the V2RayN and
// Xray share-link documents, the Hysteria 2, TUIC and AnyTLS URI documents), not from any other converter.
//
// A node that carries an option the V2 outbounds do not implement is returned with the names of those options in
// Unsupported and no Config, so the import can list it instead of dropping it silently. Errors name the field that was
// wrong, never its value: a link holds credentials.
package node

import (
	"errors"
	"strings"

	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls"
	"github.com/fly-go-run/AppRoute/V2/outbound/httpproxy"
	"github.com/fly-go-run/AppRoute/V2/outbound/shadowsocks"
	"github.com/fly-go-run/AppRoute/V2/outbound/socks5"
	"github.com/fly-go-run/AppRoute/V2/outbound/trojan"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless"
	"github.com/fly-go-run/AppRoute/V2/outbound/vmess"
)

// The node types a Config exists for. Other types a source may name (hysteria, ssr, ...) come back with
// Unsupported == ["type"].
const (
	TypeShadowsocks = "ss"
	TypeVMess       = "vmess"
	TypeVLess       = "vless"
	TypeTrojan      = "trojan"
	TypeHysteria2   = "hysteria2"
	TypeTUIC        = "tuic"
	TypeAnyTLS      = "anytls"
	TypeSocks5      = "socks5"
	TypeHTTP        = "http"
)

// Def is one node.
type Def struct {
	// Fields preserves the source schema for local import storage; never expose it in status.
	Fields map[string]any `json:"-" yaml:"-"`
	// Name is the node's name in its source ("" when the source names none).
	Name string
	Type string
	// Server and Port are the node's address; Port is 0 for a Hysteria 2 node that only lists hop ports.
	Server string
	Port   int
	// UDP says the node is meant to carry UDP (the source's `udp`; always true for Hysteria 2 and TUIC).
	UDP  bool
	Dial DialOptions
	// DialerProxy is the name of the node this one is reached through (Clash `dialer-proxy`); "" for none. The
	// subscription readers skip nodes that name one (the chain is the profile's to set); a single entry keeps it.
	DialerProxy string
	// Unsupported names, in a fixed order, the options of the node that no V2 outbound implements. When it is not empty
	// Config is nil.
	Unsupported []string
	// Config is the V2 outbound's configuration, without Dialer and Logf (Open fills them): one of vless.Config,
	// vmess.Config, trojan.Config, shadowsocks.Config, V2O.Hysteria2Config, tuic.Config, anytls.Config, socks5.Config,
	// httpproxy.Config. nil when the node is unsupported.
	Config any
}

// DialOptions are how the node's own connection to its server is made (Clash `tfo`, `mptcp`, `interface-name`,
// `routing-mark`, `ip-version`). The dialer that Open is given applies them.
type DialOptions struct {
	TFO         bool
	MPTCP       bool
	Interface   string
	RoutingMark int
	// IPVersion is "", "dual", "ipv4", "ipv6", "ipv4-prefer" or "ipv6-prefer".
	IPVersion string
}

// Supported says a V2 outbound serves the node.
func (d *Def) Supported() bool { return d.Config != nil }

// ParseError is a rejected entry: the field that was wrong and a fixed reason, never any value.
type ParseError struct {
	Field  string
	Reason string
}

func (e *ParseError) Error() string {
	if e.Field == "" {
		return "node: " + e.Reason
	}
	return "node: " + e.Field + ": " + e.Reason
}

func bad(field, reason string) *ParseError { return &ParseError{Field: field, Reason: reason} }

// Open builds the outbound for a supported node. dialer is how it reaches its server (nil fields: the system's);
// logf receives the one-line notices of the outbounds that have any (nil: silent). A node that is not supported has no
// outbound.
func (d *Def) Open(dialer V2O.Dialer, logf func(string)) (V2O.Outbound, error) {
	switch c := d.Config.(type) {
	case vless.Config:
		c.Dialer, c.Logf = dialer, logf
		return vless.New(c)
	case vmess.Config:
		c.Dialer = dialer
		return vmess.New(c)
	case trojan.Config:
		c.Dialer = dialer
		return trojan.New(c)
	case shadowsocks.Config:
		c.Dialer = dialer
		return shadowsocks.New(c)
	case V2O.Hysteria2Config:
		c.Dialer = dialer
		return V2O.NewHysteria2(c)
	case tuic.Config:
		c.Dialer = dialer
		return tuic.New(c)
	case anytls.Config:
		c.Dialer, c.Logf = dialer, logf
		return anytls.New(c)
	case socks5.Config:
		c.Dialer = dialer
		return socks5.New(c)
	case httpproxy.Config:
		c.Dialer = dialer
		return httpproxy.New(c)
	}
	return nil, errors.New("node: no configuration (unsupported node)")
}

// finish validates a built Def the way the outbound will: a supported node must be accepted by its outbound's own
// checks. The fixed reason does not quote the outbound's message (it can carry a value).
func (d *Def) finish() error {
	if d.Config == nil {
		return nil
	}
	ob, err := d.Open(V2O.Dialer{}, nil)
	if err != nil {
		return bad("options", "not accepted")
	}
	_ = ob.Close()
	return nil
}

// Result is what a body of nodes yields.
type Result struct {
	Nodes []Def
	// Skipped counts the entries that gave no node: invalid ones, other kinds of entries (direct, reject, ...),
	// chained ones (`dialer-proxy`), and nodes without a name in a subscription.
	Skipped int
	// InvalidLines are the 1-based lines of a share-link text that gave no node (ParseLinks only).
	InvalidLines []int
}

var nonProxyTypes = map[string]bool{"direct": true, "reject": true, "reject-drop": true, "pass": true, "dns": true, "compatible": true}

func lower(s string) string { return strings.ToLower(s) }
