package node

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The links of the plain URL shape scheme://[userinfo@]host[:port][/…][?query][#name]: Trojan, AnyTLS and the SOCKS5 /
// HTTP(S) proxies. They are read from their own documents:
//
//   - Trojan: the Trojan-Go URL scheme draft (p4gefau1t.github.io/trojan-go/developer/url/): the password is the userinfo
//     and must be percent-encoded, the port defaults to 443, `sni` defaults to the host, TLS is always on and its
//     verification cannot be switched off by the link; `type` is original or ws (`host`, `path`), `encryption` is an
//     extra Shadowsocks layer. The transport and security parameters beyond that (`security`, `alpn`, `fp`, `pcs`, …)
//     are the Xray share-link standard's (XTLS/Xray-core discussion #716), read by readXrayQuery like VLESS's.
//   - AnyTLS: the URI document of anytls/anytls-go (docs/uri_scheme.md): anytls://[auth@]hostname[:port]/?sni=…&insecure=1
//     with the port defaulting to 443; auth is the whole userinfo and the fragment is the percent-encoded display name.
//     The pin parameter `hpkp` (the certificate's SHA-256) is read as well, so a link that carries one never loses it.
//   - SOCKS5 and HTTP proxies: RFC 3986 URIs. The userinfo is `user:password`, percent-encoded; the credentials may be
//     absent. Another spelling seen in exported lists, base64(user:password) as the userinfo, is read too. The port is
//     required: a URL without one is a web page (a subscription body lists such lines), not a proxy. The link says nothing
//     about UDP, and SOCKS5 servers often lack UDP ASSOCIATE, so the node is TCP only.

// linkParts is a link cut along RFC 3986's lines. Nothing in it is interpreted yet.
type linkParts struct {
	userinfo string // as written, still percent-encoded; "" when there is none
	host     string // without the brackets of an IPv6 literal
	portText string // what follows the host's colon; "" when there is none
	query    url.Values
	name     string // the decoded fragment
}

func splitLink(line string) (linkParts, error) {
	scheme, rest, _ := strings.Cut(line, "://")
	rest, fragment, _ := strings.Cut(rest, "#")
	rest, rawQuery, _ := strings.Cut(rest, "?")
	authority, _, hasSlash := strings.Cut(rest, "/")
	// Standard base64 can contain '/'. Prefer the complete SOCKS payload
	// when it decodes to an endpoint, retaining ordinary URL path handling.
	if hasSlash && strings.HasPrefix(lower(scheme), "socks") && !strings.ContainsAny(rest, ":@") {
		if raw, ok := decodeBase64(rest); ok && utf8.Valid(raw) {
			addr := string(raw)
			if _, endpoint, found := cutLast(addr, "@"); found {
				addr = endpoint
			}
			if addressOK(addr) {
				authority = rest
			}
		}
	}

	var p linkParts
	hostPart := authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		p.userinfo, hostPart = authority[:at], authority[at+1:]
	}
	var err error
	if p.host, p.portText, err = splitHostPortSpec(hostPart); err != nil {
		return linkParts{}, err
	}
	if p.host == "" {
		return linkParts{}, bad("server", "missing")
	}
	if p.query, err = url.ParseQuery(rawQuery); err != nil {
		return linkParts{}, bad("query", "malformed")
	}
	p.name = unescape(fragment)
	if p.name == "" {
		p.name = p.query.Get("remarks")
	}
	return p, nil
}

// port reads the port text; fallback is the port of a link that gives none (0: the link must give one).
func (p linkParts) port(fallback int) (int, error) {
	if p.portText == "" {
		if fallback == 0 {
			return 0, bad("port", "missing")
		}
		return fallback, nil
	}
	n, ok := portNumber(p.portText)
	if !ok {
		return 0, bad("port", "invalid")
	}
	return n, nil
}

// unescape decodes percent escapes (and only those: `+` stays a plus). Text that is not valid escaping is kept as it is,
// because passwords are often pasted into links without encoding.
func unescape(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

// displayName is the name a node gets when its link has no fragment: its address. A subscription drops nodes without a
// name, so a link that omits the fragment must not lose its node.
func displayName(name, host string, port int) string {
	if name != "" {
		return name
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// --- Trojan ---

func linkTrojan(line string) (map[string]any, error) {
	p, err := splitLink(line)
	if err != nil {
		return nil, err
	}
	port, err := p.port(443)
	if err != nil {
		return nil, err
	}
	password := unescape(p.userinfo)
	if password == "" {
		return nil, bad("password", "missing")
	}
	q := p.query
	if q.Get("plugin") != "" {
		return nil, bad("plugin", "not supported") // the draft reserves it; no document says what it would do
	}

	s := readXrayQuery(q)
	switch s.network {
	case "original":
		s.network = "tcp"
	}
	switch s.security {
	case "", "tls":
		s.security = "tls" // Trojan has no plain mode
	case "reality":
	default:
		return nil, bad("security", "not supported")
	}
	if s.sni == "" {
		s.sni = q.Get("peer") // the spelling Shadowrocket exports (see shadowrocket.go)
	}
	m := map[string]any{"type": TypeTrojan, "name": displayName(p.name, p.host, port), "server": p.host, "port": port, "password": password, "udp": true}
	if err := s.apply(m, "chrome"); err != nil {
		return nil, err
	}
	// The Trojan outbound names the TLS server name `sni`; apply writes the VLESS spelling.
	if v, ok := m["servername"]; ok {
		delete(m, "servername")
		m["sni"] = v
	}
	// `encryption=ss;method:password` is an extra Shadowsocks layer inside Trojan that no outbound here carries.
	if enc := q.Get("encryption"); enc != "" && lower(enc) != "none" {
		m["ss-opts"] = map[string]any{"enabled": true}
	}
	return m, nil
}

// --- AnyTLS ---

func linkAnyTLS(line string) (map[string]any, error) {
	p, err := splitLink(line)
	if err != nil {
		return nil, err
	}
	port, err := p.port(443)
	if err != nil {
		return nil, err
	}
	auth := unescape(p.userinfo)
	if auth == "" {
		return nil, bad("password", "missing")
	}
	m := map[string]any{
		"type": TypeAnyTLS, "name": displayName(p.name, p.host, port), "server": p.host, "port": port, "password": auth, "udp": true,
		"skip-cert-verify": skipVerify(p.query),
	}
	if sni := p.query.Get("sni"); sni != "" {
		m["sni"] = sni
	}
	// hpkp is the certificate's SHA-256, which the node pins. A pin is checked even when `insecure` is set (the outbound
	// replaces the trust check with the pin), so a link that pins and opts out of verification still refuses a
	// certificate that does not match.
	if pin := p.query.Get("hpkp"); pin != "" {
		m["fingerprint"] = pin
	}
	return m, nil
}

// --- SOCKS5 and HTTP(S) proxies ---

func linkProxy(line, scheme string) (map[string]any, error) {
	p, err := splitLink(line)
	if err != nil {
		return nil, err
	}
	user, password := proxyCredentials(p.userinfo)
	// Shadowrocket exports SOCKS5 as socks://base64(user:pass@host:port)?remarks=… (or base64(host:port)).
	if strings.HasPrefix(scheme, "socks") && p.userinfo == "" && p.portText == "" {
		if b, ok := decodeBase64(p.host); ok && utf8.Valid(b) {
			decoded := string(b)
			if creds, addr, found := cutLast(decoded, "@"); found && addressOK(addr) {
				if h, pt, splitErr := splitHostPortSpec(addr); splitErr == nil && h != "" {
					p.host, p.portText = h, pt
					if strings.Contains(creds, ":") {
						user, password, _ = strings.Cut(creds, ":")
					} else {
						user = creds
					}
				}
			} else if addressOK(decoded) {
				if h, pt, splitErr := splitHostPortSpec(decoded); splitErr == nil && h != "" {
					p.host, p.portText = h, pt
				}
			}
		}
	}
	port, err := p.port(0)
	if err != nil {
		return nil, err
	}

	m := map[string]any{"name": displayName(p.name, p.host, port), "server": p.host, "port": port, "skip-cert-verify": skipVerify(p.query)}
	if user != "" {
		m["username"] = user
	}
	if password != "" {
		m["password"] = password
	}
	if strings.HasPrefix(scheme, "socks") {
		m["type"] = TypeSocks5
		if parseBool(p.query.Get("tls")) {
			m["tls"] = true
		}
		return m, nil
	}
	m["type"], m["tls"] = TypeHTTP, scheme == "https"
	if sni := p.query.Get("sni"); sni != "" {
		m["sni"] = sni
	}
	return m, nil
}

// proxyCredentials reads the userinfo of a proxy link. `user:password` is the standard form; without a colon the text may
// be base64(user:password) (it counts only when it decodes to text with a colon, so a plain user name stays one).
func proxyCredentials(raw string) (user, password string) {
	if raw == "" {
		return "", ""
	}
	if !strings.Contains(raw, ":") {
		if b, ok := decodeBase64(unescape(raw)); ok && utf8.Valid(b) && strings.Contains(string(b), ":") {
			user, password, _ = strings.Cut(string(b), ":")
			return user, password
		}
	}
	user, password, _ = strings.Cut(raw, ":")
	return unescape(user), unescape(password)
}
