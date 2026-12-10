package node

import (
	"net/url"
	"strconv"
	"strings"
)

// Hysteria 2 and TUIC links, the two QUIC node types.

// --- Hysteria 2 ---
//
// The URI scheme document (v2.hysteria.network, "Hysteria 2 URI Scheme"):
//
//	hysteria2://[auth@]hostname[:port]/?[key=value]…[#name]       (scheme hysteria2 or hy2)
//
// auth is the whole userinfo (`user:pass` for the userpass authentication), the port defaults to 443 and may be the
// multi-port form of port hopping (`:123,5000-6000`), which net/url cannot read, so the authority is split here. The
// realm form hysteria2+realm://<token>@<rendezvous-host>[:port]/<realm-name>?auth=… (and +http) has the Hysteria
// password in `auth` and the rendezvous server's token in the userinfo.

func linkHysteria2(line string) (map[string]any, error) {
	scheme, rest, _ := strings.Cut(line, "://")
	scheme = lower(scheme)
	realm := strings.Contains(scheme, "+realm")

	rest, fragment, _ := strings.Cut(rest, "#")
	rest, rawQuery, _ := strings.Cut(rest, "?")
	authority, path, _ := strings.Cut(rest, "/")
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, bad("query", "malformed")
	}

	userinfo, hostPart := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostPart = authority[:at], authority[at+1:]
	}
	host, spec, err := splitHostPortSpec(hostPart)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, bad("server", "missing")
	}
	port, multi, err := readPortSpec(spec)
	if err != nil {
		return nil, err
	}
	auth, err := url.PathUnescape(userinfo)
	if err != nil {
		return nil, bad("userinfo", "malformed")
	}
	name := fragment
	if n, err := url.PathUnescape(fragment); err == nil {
		name = n
	}
	if name == "" {
		name = q.Get("remarks")
	}

	// Shadowrocket's spellings: hpkp is the certificate pin, peer the SNI, upmbps / downmbps the bandwidth in Mbps. Both
	// spellings may be present only if they agree.
	for _, pair := range [][2]string{{"hpkp", "pinSHA256"}, {"peer", "sni"}, {"upmbps", "up"}, {"downmbps", "down"}} {
		alias := q.Get(pair[0])
		if alias == "" {
			continue
		}
		if cur := q.Get(pair[1]); cur != "" && cur != alias {
			return nil, bad(pair[1], reasonConflict)
		}
		q.Set(pair[1], alias)
	}

	m := map[string]any{
		"type": TypeHysteria2, "name": name, "server": host, "port": port, "password": auth,
		"skip-cert-verify": skipVerify(q),
	}
	if multi {
		m["ports"] = spec
	}
	for param, key := range map[string]string{
		"sni": "sni", "obfs": "obfs", "obfs-password": "obfs-password", "pinSHA256": "fingerprint", "up": "up", "down": "down",
	} {
		if v := q.Get(param); v != "" {
			m[key] = v
		}
	}
	if alpn := q.Get("alpn"); alpn != "" {
		m["alpn"] = splitList(alpn)
	}
	if ech := q.Get("ech"); ech != "" {
		m["ech-opts"] = map[string]any{"enable": true, "config": ech}
	}
	if realm {
		m["password"] = q.Get("auth")
		opts := map[string]any{"enable": true, "token": auth, "name": strings.TrimPrefix(path, "/")}
		if strings.HasSuffix(scheme, "+http") {
			opts["http"] = true
		}
		if stun := q["stun"]; len(stun) > 0 {
			opts["stun"] = stun
		}
		if lport := q.Get("lport"); lport != "" {
			opts["lport"] = lport
		}
		m["realm-opts"] = opts
	}
	return m, nil
}

// splitHostPortSpec separates the host from what follows its colon: a port, or a hop-port list. A bracketed IPv6
// host keeps its colons.
func splitHostPortSpec(s string) (host, spec string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", "", bad("server", "malformed")
		}
		host, tail := s[1:end], s[end+1:]
		if tail == "" {
			return host, "", nil
		}
		if tail[0] != ':' {
			return "", "", bad("server", "malformed")
		}
		return host, tail[1:], nil
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[:i], s[i+1:], nil
	}
	return s, "", nil
}

// readPortSpec reads "443", "20000-20003,30000" and the like. The node's port is the first number; multi says the text
// is a list or a range, which the node keeps whole as its hop ports. No text is the default port.
func readPortSpec(spec string) (first int, multi bool, err error) {
	if spec == "" {
		return 443, false, nil
	}
	for i, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, ok := portNumber(lo)
		if !ok {
			return 0, false, bad("port", "invalid")
		}
		if isRange {
			if b, ok := portNumber(hi); !ok || b < a {
				return 0, false, bad("port", "invalid")
			}
		}
		if i == 0 {
			first = a
		}
	}
	return first, strings.ContainsAny(spec, ",-"), nil
}

func portNumber(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= 65535
}

// --- TUIC ---
//
// tuic://UUID:PASSWORD@host:port?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=…&allow_insecure=1
// &disable_sni=1&reduce_rtt=1#name, the form TUIC v5 clients exchange. A userinfo without a password is the token of
// TUIC v4. Parameter names match with `-` and `_` alike.

func linkTUIC(line string) (map[string]any, error) {
	u, err := parseLinkURL(line)
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, err
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, bad("userinfo", "missing")
	}
	q := map[string]string{}
	for k, v := range u.Query() {
		if len(v) > 0 {
			q[strings.ReplaceAll(lower(k), "_", "-")] = v[0]
		}
	}
	flag := func(names ...string) bool {
		for _, n := range names {
			if parseBool(q[n]) {
				return true
			}
		}
		return false
	}

	name := u.Fragment
	if name == "" {
		name = q["remarks"]
	}
	m := map[string]any{"type": TypeTUIC, "name": name, "server": host, "port": port}
	if password, has := u.User.Password(); has {
		m["uuid"], m["password"] = u.User.Username(), password
	} else {
		m["token"] = u.User.Username()
	}
	m["skip-cert-verify"] = flag("insecure", "allow-insecure", "allowinsecure", "skip-cert-verify")
	if flag("disable-sni") {
		m["disable-sni"] = true
	}
	if flag("reduce-rtt", "zero-rtt-handshake") {
		m["reduce-rtt"] = true
	}
	if flag("fast-open") {
		m["fast-open"] = true
	}
	if flag("udp-over-stream") {
		m["udp-over-stream"] = true
	}
	if cc := q["congestion-control"]; cc != "" {
		m["congestion-controller"] = lower(cc)
	} else if cc := q["congestion-controller"]; cc != "" {
		m["congestion-controller"] = lower(cc)
	}
	if mode := q["udp-relay-mode"]; mode != "" {
		m["udp-relay-mode"] = lower(mode)
	}
	if sni := q["sni"]; sni != "" {
		m["sni"] = sni
	}
	if alpn := q["alpn"]; alpn != "" {
		m["alpn"] = splitList(alpn)
	}
	return m, nil
}
