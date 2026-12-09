package node

import (
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"
)

// decodeBase64 reads standard or URL-safe base64, padded or not.
func decodeBase64(s string) ([]byte, bool) {
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// ParseLink reads one share link into a node. The error names the field that was wrong, never its value.
func ParseLink(line string) (Def, error) {
	line = strings.TrimSpace(line)
	scheme, _, found := strings.Cut(line, "://")
	if !found {
		return Def{}, bad("link", "not a link")
	}
	scheme = lower(scheme)
	line, err := normalizeVless(line)
	if err != nil {
		return Def{}, err
	}
	var m map[string]any
	switch scheme {
	case "ss":
		m, err = linkShadowsocks(line)
	case "vmess":
		m, err = linkVMess(line)
	case "vless":
		m, err = linkVless(line)
	case "trojan":
		m, err = linkTrojan(line)
	case "hysteria2", "hy2", "hysteria2+realm", "hy2+realm", "hysteria2+realm+http", "hy2+realm+http":
		m, err = linkHysteria2(line)
	case "tuic":
		m, err = linkTUIC(line)
	case "anytls":
		m, err = linkAnyTLS(line)
	case "socks", "socks5", "socks5h", "http", "https":
		m, err = linkProxy(line, scheme)
	case "hysteria":
		m, err = linkHysteria(line)
	case "ssr":
		m, err = linkSSR(line)
	default:
		return Def{}, bad("scheme", "not supported")
	}
	if err != nil {
		return Def{}, err
	}
	return fromFields(m)
}

func parseLinkURL(line string) (*url.URL, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, bad("link", "malformed")
	}
	return u, nil
}

// hostPort reads the host and port of a URL; both are required.
func hostPort(u *url.URL) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, bad("server", "missing")
	}
	p := u.Port()
	if p == "" {
		return "", 0, bad("port", "missing")
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, bad("port", "not a number")
	}
	return host, n, nil
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func parseBool(s string) bool {
	b, _ := strconv.ParseBool(s)
	return b
}

// skipVerify says the link itself asks for the server certificate not to be checked, in any of the spellings links
// use. A link that says nothing is verified: skipping is never a default.
func skipVerify(q url.Values) bool {
	for _, k := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		if parseBool(q.Get(k)) {
			return true
		}
	}
	return false
}

// --- Node types V2 does not serve, read far enough to name them in the import ---

func linkHysteria(line string) (map[string]any, error) {
	u, err := parseLinkURL(line)
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, err
	}
	return map[string]any{"type": "hysteria", "name": u.Fragment, "server": host, "port": port}, nil
}

// linkSSR reads ssr://base64(host:port:protocol:method:obfs:base64(password)/?remarks=base64&…).
func linkSSR(line string) (map[string]any, error) {
	_, body, _ := strings.Cut(line, "://")
	raw, ok := decodeBase64(body)
	if !ok {
		return nil, bad("link", "malformed")
	}
	main, query, ok := strings.Cut(string(raw), "/?")
	parts := strings.Split(main, ":")
	if !ok || len(parts) != 6 {
		return nil, bad("link", "malformed")
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, bad("port", "not a number")
	}
	name := ""
	if vals, err := url.ParseQuery(strings.NewReplacer("+", "-", "/", "_").Replace(query)); err == nil {
		if r, ok := decodeBase64(vals.Get("remarks")); ok {
			name = string(r)
		}
	}
	return map[string]any{"type": "ssr", "name": name, "server": parts[0], "port": port}, nil
}
