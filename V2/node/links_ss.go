package node

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// Shadowsocks links, from SIP002 (shadowsocks.org/doc/sip002.html):
//
//	ss://userinfo@host:port[/][?plugin=…][#name]
//
// where userinfo is websafe-base64(method:password) or, plain, the percent-encoded method and password joined by a colon
// (SIP022 requires the plain form for the 2022 ciphers, because their keys are base64 themselves). The older form puts
// everything in the base64 text: ss://base64(method:password@host:port)#name. The plugin value is SIP003's: the plugin
// name, then `key=value` options, separated by semicolons, with backslash escaping.
//
// No document defines a UDP-over-TCP parameter for the link, so one that a link carries anyway (the spellings in use are
// udp-over-tcp and uot) makes the node unsupported instead of being guessed at. Other parameters are ignored, as SIP002
// asks.

func linkShadowsocks(line string) (map[string]any, error) {
	_, rest, _ := strings.Cut(line, "://")
	rest, fragment, _ := strings.Cut(rest, "#")
	rest, rawQuery, _ := strings.Cut(rest, "?")
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, bad("query", "malformed")
	}

	method, password, hostPart, err := ssCredentials(rest)
	if err != nil {
		return nil, err
	}
	hostPart, _, _ = strings.Cut(hostPart, "/")
	host, portText, err := splitHostPortSpec(hostPart)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, bad("server", "missing")
	}
	port, err := linkParts{portText: portText}.port(0)
	if err != nil {
		return nil, err
	}

	name := unescape(fragment)
	if name == "" {
		name = q.Get("remarks")
	}
	m := map[string]any{
		"type": TypeShadowsocks, "name": displayName(name, host, port), "server": host, "port": port,
		"cipher": lower(method), "password": password, "udp": true,
	}
	if plugin := q.Get("plugin"); plugin != "" {
		name, opts := splitPlugin(plugin)
		if name == "" {
			name = plugin
		}
		m["plugin"] = name
		if len(opts) > 0 {
			m["plugin-opts"] = opts
		}
	}
	for _, k := range []string{"udp-over-tcp", "udp_over_tcp", "uot"} {
		if parseBool(q.Get(k)) {
			m["udp-over-tcp"] = true
		}
	}
	return m, nil
}

// ssCredentials separates the credentials from the address in the part of the link before `?`, in either form.
func ssCredentials(rest string) (method, password, hostPart string, err error) {
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		method, password, err = ssUserinfo(rest[:at])
		return method, password, rest[at+1:], err
	}
	// The whole-link form. A slash after the base64 text is the path separator (ss://base64/#name) unless it is the last
	// base64 digit of an unpadded text, so the text without it is tried first and the one with it only when that does not
	// give an address.
	candidates := []string{rest}
	if trimmed := strings.TrimSuffix(rest, "/"); trimmed != rest {
		candidates = []string{trimmed, rest}
	}
	for _, c := range candidates {
		plain, ok := decodeBase64(c)
		if !ok || !utf8.Valid(plain) {
			continue
		}
		creds, addr, found := cutLast(string(plain), "@")
		if !found || !addressOK(addr) {
			continue
		}
		if method, password, err = splitMethodPassword(creds); err != nil {
			continue
		}
		return method, password, addr, nil
	}
	return "", "", "", bad("link", "malformed")
}

// addressOK says the text is host:port with a port in range.
func addressOK(addr string) bool {
	host, portText, err := splitHostPortSpec(addr)
	if err != nil || host == "" {
		return false
	}
	_, ok := portNumber(portText)
	return ok
}

// ssUserinfo reads the userinfo of the SIP002 form: plain (a colon in it) or base64.
func ssUserinfo(raw string) (method, password string, err error) {
	if strings.Contains(raw, ":") {
		m, p, _ := strings.Cut(raw, ":")
		return checkMethodPassword(unescape(m), unescape(p))
	}
	b, ok := decodeBase64(unescape(raw))
	if !ok || !utf8.Valid(b) {
		return "", "", bad("userinfo", "malformed")
	}
	return splitMethodPassword(string(b))
}

// splitMethodPassword splits "method:password" at the first colon: a method name has none, a password may.
func splitMethodPassword(s string) (method, password string, err error) {
	m, p, found := strings.Cut(s, ":")
	if !found {
		return "", "", bad("userinfo", "malformed")
	}
	return checkMethodPassword(m, p)
}

func checkMethodPassword(method, password string) (string, string, error) {
	if method == "" {
		return "", "", bad("method", "missing")
	}
	if password == "" {
		return "", "", bad("password", "missing")
	}
	return method, password, nil
}

func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// splitPlugin reads a SIP003 plugin value: "name;key=value;flag". A backslash makes the next character literal. An option
// without `=` is a flag and reads as true.
func splitPlugin(s string) (name string, opts map[string]any) {
	type entry struct {
		key, val string
		hasVal   bool
	}
	var entries []entry
	var cur strings.Builder
	var key string
	inValue := false
	flush := func() {
		if inValue {
			entries = append(entries, entry{key, cur.String(), true})
		} else {
			entries = append(entries, entry{cur.String(), "", false})
		}
		cur.Reset()
		inValue = false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case c == ';':
			flush()
		case c == '=' && !inValue:
			key, inValue = cur.String(), true
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	name = entries[0].key
	for _, e := range entries[1:] {
		if e.key == "" {
			continue
		}
		if opts == nil {
			opts = map[string]any{}
		}
		if e.hasVal {
			opts[e.key] = e.val
		} else {
			opts[e.key] = true
		}
	}
	return name, opts
}
