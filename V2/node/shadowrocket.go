package node

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Shadowrocket exports a VLESS node as
//
//	vless://<base64(none:uuid@host:port)>?remarks=…&tls=1&peer=<sni>&xtls=2&pbk=…&sid=…&fingerprint=chrome&udp=1
//
// while the Xray standard keys are security, sni, fp, flow, type, ... Left alone such a line would be read as a node
// without TLS or Reality that can never connect. normalizeVless rewrites it into the standard form before the link is
// read, and rejects every VLESS line whose security or transport it cannot express exactly, so a node is never built
// differently from what the line asks. Moved from core/engine/sharelink_shadowrocket.go (AppRoute's own code, D1b); the
// reasons are the fixed English words of the Reason* constants.

const (
	reasonMalformed         = "malformed"
	reasonConflict          = "conflicting parameters"
	reasonLegacyXTLS        = "legacy XTLS"
	reasonTransport         = "transport not supported"
	reasonSecurity          = "security not supported"
	reasonEncryption        = "encryption not supported"
	reasonInsecureCertCheck = "certificate check cannot be skipped"
	reasonFlow              = "flow does not match the security"
	reasonRealityTransport  = "Reality does not go with this transport"
)

// shadowrocketOnlyKeys are removed from the normalized link once mapped, so nothing downstream can read them.
var shadowrocketOnlyKeys = []string{"tls", "peer", "xtls", "fingerprint", "obfs", "obfsParam", "remarks", "allowInsecure"}

// supportedVlessTypes are the `type=` values a VLESS link may carry. Any other (kcp, quic, httpupgrade, ...) cannot be
// expressed and the line is refused; grpc, h2 and http are read and come back as an unsupported network.
var supportedVlessTypes = map[string]bool{"": true, "tcp": true, "http": true, "h2": true, "ws": true, "grpc": true, "xhttp": true}

// normalizeVless returns the link to read, or an error naming why it is refused. Non-VLESS links and standard Xray
// VLESS links are returned unchanged (after the security and transport check).
func normalizeVless(line string) (string, error) {
	scheme, _, found := strings.Cut(line, "://")
	if !found || !strings.EqualFold(scheme, "vless") {
		return line, nil
	}
	u, err := url.Parse(line)
	if err != nil {
		return line, nil // the reader refuses it without quoting it
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return line, bad("query", reasonMalformed)
	}

	// Base64 "method:uuid@host:port" in the host position. A standard link has userinfo and a port instead.
	var uuid, method, hostPort string
	encoded := false
	if u.User == nil && u.Port() == "" {
		raw, ok := decodeBase64(u.Host)
		if !ok {
			return line, nil // the reader refuses it
		}
		decoded := string(raw)
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return line, bad("link", reasonMalformed)
		}
		userinfo, hp := decoded[:at], decoded[at+1:]
		method, uuid = "", userinfo
		if i := strings.Index(userinfo, ":"); i >= 0 {
			method, uuid = userinfo[:i], userinfo[i+1:]
		}
		host, port, err := net.SplitHostPort(hp)
		if err != nil || host == "" || uuid == "" {
			return line, bad("link", reasonMalformed)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return line, bad("port", reasonMalformed)
		}
		hostPort = hp
		encoded = true
	}

	srKeys := false
	for _, k := range []string{"tls", "peer", "xtls", "fingerprint", "obfs"} {
		if query.Has(k) {
			srKeys = true
		}
	}

	// Checks for every VLESS link, Shadowrocket or standard.
	if err := vlessTransportReason(query); err != nil {
		return line, err
	}
	if !encoded && !srKeys {
		return line, nil // a standard Xray link: unchanged
	}

	if encoded && method != "none" {
		return line, bad("encryption", reasonEncryption)
	}
	if v := query.Get("allowInsecure"); v == "1" || strings.EqualFold(v, "true") {
		return line, bad("allowInsecure", reasonInsecureCertCheck)
	}

	// Security: tls=1 + pbk -> reality, tls=1 -> tls, tls=0 -> none. A standard `security` must agree.
	security := strings.ToLower(query.Get("security"))
	if query.Has("tls") {
		on, ok := parseBoolFlag(query.Get("tls"))
		if !ok {
			return line, bad("tls", reasonMalformed)
		}
		want := "none"
		if on {
			want = "tls"
			if query.Get("pbk") != "" {
				want = "reality"
			}
		}
		if security != "" && security != want {
			return line, bad("security", reasonConflict)
		}
		security = want
	}
	if security == "none" {
		security = ""
	}

	// peer -> sni, fingerprint -> fp: both spellings may be present only if they agree.
	for _, pair := range [][2]string{{"peer", "sni"}, {"fingerprint", "fp"}} {
		if !query.Has(pair[0]) {
			continue
		}
		if cur := query.Get(pair[1]); cur != "" && cur != query.Get(pair[0]) {
			return line, bad(pair[1], reasonConflict)
		}
		if v := query.Get(pair[0]); v != "" {
			query.Set(pair[1], v)
		}
	}

	// xtls=2 -> flow vision; xtls=1 is legacy XTLS and cannot be expressed.
	if query.Has("xtls") {
		switch query.Get("xtls") {
		case "", "0":
		case "2":
			if f := strings.ToLower(query.Get("flow")); f != "" && f != "xtls-rprx-vision" {
				return line, bad("flow", reasonConflict)
			}
			query.Set("flow", "xtls-rprx-vision")
		case "1":
			return line, bad("xtls", reasonLegacyXTLS)
		default:
			return line, bad("xtls", reasonMalformed)
		}
	}
	if query.Get("flow") != "" && security != "tls" && security != "reality" {
		return line, bad("flow", reasonFlow)
	}

	// obfs: only websocket maps cleanly (type=ws, path, host=obfsParam); everything else is rejected.
	switch strings.ToLower(query.Get("obfs")) {
	case "", "none":
	case "websocket":
		if t := strings.ToLower(query.Get("type")); t != "" && t != "ws" {
			return line, bad("type", reasonConflict)
		}
		param := query.Get("obfsParam")
		if strings.HasPrefix(strings.TrimSpace(param), "{") {
			return line, bad("obfsParam", reasonTransport) // a JSON header set, not a plain host
		}
		query.Set("type", "ws")
		if param != "" {
			if h := query.Get("host"); h != "" && h != param {
				return line, bad("host", reasonConflict)
			}
			query.Set("host", param)
		}
	default:
		return line, bad("obfs", reasonTransport)
	}

	if security == "" {
		query.Del("security")
	} else {
		query.Set("security", security)
	}
	if err := vlessTransportReason(query); err != nil { // again on the mapped keys (obfs=websocket -> type=ws)
		return line, err
	}
	name := u.Fragment
	if name == "" {
		name = query.Get("remarks")
	}
	for _, k := range shadowrocketOnlyKeys {
		query.Del(k)
	}

	out := url.URL{Scheme: "vless", RawQuery: query.Encode(), Fragment: name}
	if encoded {
		out.User = url.User(uuid)
		out.Host = hostPort
	} else {
		out.User = u.User
		out.Host = u.Host
	}
	if _, set := out.User.Password(); set {
		return line, bad("userinfo", reasonMalformed)
	}
	return out.String(), nil
}

func parseBoolFlag(s string) (bool, bool) {
	switch strings.ToLower(s) {
	case "1", "true":
		return true, true
	case "", "0", "false":
		return false, true
	}
	return false, false
}

// vlessTransportReason rejects security and transport combinations that cannot be built as the link asks.
func vlessTransportReason(q url.Values) error {
	security := strings.ToLower(q.Get("security"))
	switch security {
	case "", "none", "tls", "reality":
	default:
		return bad("security", reasonSecurity) // e.g. "xtls": any "*tls" would be read as TLS
	}
	network := strings.ToLower(q.Get("type"))
	if !supportedVlessTypes[network] {
		return bad("type", reasonTransport)
	}
	if network == "ws" {
		if ed := q.Get("ed"); ed != "" {
			if _, err := strconv.Atoi(ed); err != nil {
				return bad("ed", reasonMalformed)
			}
		}
		// A WebSocket carries its own plain TLS and has no Reality.
		if security == "reality" {
			return bad("type", reasonRealityTransport)
		}
	}
	return nil
}
