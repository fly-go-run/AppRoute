package node

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// VLESS and VMess links, in the two spellings that exist:
//
//   - the Xray share-link standard (XTLS/Xray-core discussion #716): scheme://uuid@host:port?type=…&security=…#name, for
//     VLESS and for VMess (`encryption` is VMess's cipher there);
//   - the v2rayN VMess form: vmess://base64(JSON {ps, add, port, id, aid, scy, net, type, host, path, tls, sni, alpn,
//     fp, insecure, vcn, pcs}) (v2rayN wiki, "Description of VMess share link").
//
// Both are read into one streamLink, which says how the connection to the server is made, and written out once into
// the node mapping by streamLink.apply. The two readers differ only in where a value is spelled.

// streamLink is what a link says about the connection to the server: the transport on top of TCP and the security
// between them.
type streamLink struct {
	network   string // the transport as the link names it, lower case; "" and "raw" are plain TCP
	header    string // headerType of a TCP link ("http" is the HTTP header camouflage)
	host      string // Host header of ws, xhttp
	path      string
	mode      string // xhttp
	extra     string // xhttp: raw JSON
	earlyData string // ws: the `ed` parameter, a byte count
	earlyHdr  string // ws: the `eh` parameter, the header that carries it

	security string // "", "none", "tls", "reality"
	sni, fp  string
	alpn     []string
	insecure bool // the link itself asks for the certificate not to be checked
	pin      string
	certName string // vcn: verify the certificate by this name
	ech      string

	realityKey, realityID, realityMLDSA string
}

// readXrayQuery reads the parameters of the Xray share-link standard.
func readXrayQuery(q url.Values) streamLink {
	return streamLink{
		network: lower(q.Get("type")), header: lower(q.Get("headerType")), host: q.Get("host"), path: q.Get("path"),
		mode: q.Get("mode"), extra: q.Get("extra"), earlyData: q.Get("ed"), earlyHdr: q.Get("eh"),
		security: lower(q.Get("security")), sni: q.Get("sni"), fp: q.Get("fp"), alpn: splitList(q.Get("alpn")),
		insecure: skipVerify(q), pin: q.Get("pcs"), certName: q.Get("vcn"), ech: q.Get("ech"),
		realityKey: q.Get("pbk"), realityID: q.Get("sid"), realityMLDSA: q.Get("pqv"),
	}
}

// securityKind says which of the values of `security` the link has: none, TLS, or Reality (which is TLS underneath).
func (s streamLink) securityKind() (tls, reality bool, err error) {
	switch s.security {
	case "", "none":
		return false, false, nil
	case "tls":
		return true, false, nil
	case "reality":
		return true, true, nil
	}
	return false, false, bad("security", "not supported")
}

// apply writes the connection options into the node mapping (Clash vocabulary, see the package comment). defaultFP is
// the client fingerprint of a secure connection whose link names none ("" for the library's own hello).
func (s streamLink) apply(m map[string]any, defaultFP string) error {
	if err := s.applyTransport(m); err != nil {
		return err
	}
	tls, reality, err := s.securityKind()
	if err != nil {
		return err
	}
	if !tls {
		return nil
	}
	m["tls"] = true
	if s.sni != "" {
		m["servername"] = s.sni
	}
	if len(s.alpn) > 0 {
		m["alpn"] = s.alpn
	}
	fp := s.fp
	if fp == "" {
		fp = defaultFP
	}
	if fp != "" {
		m["client-fingerprint"] = fp
	}
	m["skip-cert-verify"] = s.insecure
	if s.pin != "" {
		m["fingerprint"] = s.pin
	}
	if s.certName != "" {
		m["name-cert-verify"] = s.certName
	}
	if s.ech != "" {
		m["ech-opts"] = map[string]any{"enable": true, "config": s.ech}
	}
	if reality {
		if s.realityKey == "" {
			return bad("pbk", "missing")
		}
		opts := map[string]any{"public-key": s.realityKey, "short-id": s.realityID}
		if s.realityMLDSA != "" {
			opts["mldsa65-verify"] = s.realityMLDSA // V2 cannot check it; the node is listed as unsupported
		}
		m["reality-opts"] = opts
	}
	return nil
}

func (s streamLink) applyTransport(m map[string]any) error {
	switch s.network {
	case "", "tcp", "raw":
		m["network"] = "tcp"
		if s.header == "http" {
			m["network"] = "http" // HTTP camouflage on TCP: another client's transport, listed as unsupported
		}
	case "ws":
		m["network"] = "ws"
		opts := map[string]any{"path": orSlash(s.path)}
		if s.host != "" {
			opts["headers"] = map[string]any{"Host": s.host}
		}
		if s.earlyData != "" {
			n, err := strconv.Atoi(s.earlyData)
			if err != nil || n < 0 {
				return bad("ed", "not a number")
			}
			if n > 0 {
				opts["max-early-data"] = n
				opts["early-data-header-name"] = orDefault(s.earlyHdr, "Sec-WebSocket-Protocol")
			}
		}
		m["ws-opts"] = opts
	case "xhttp":
		m["network"] = "xhttp"
		opts, err := xhttpOptions(s.host, s.path, s.mode, s.extra)
		if err != nil {
			return err
		}
		m["xhttp-opts"] = opts
	case "http":
		m["network"] = "h2" // the standard's `http` is HTTP/2
	default:
		m["network"] = s.network // grpc, kcp, quic, httpupgrade, ...: named so the import can list it
	}
	return nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func orSlash(path string) string {
	if path == "" {
		return "/"
	}
	return path
}

// --- XHTTP ---

// xhttpServerOnly are the `extra` fields the Xray documentation marks as read by the server only; a client has
// nothing to do with them.
var xhttpServerOnly = map[string]bool{"noSSEHeader": true, "scMaxBufferedPosts": true, "scStreamUpServerSecs": true}

// xhttpOptions builds xhttp-opts from the three parameters of the link and its `extra` JSON (Xray's
// xhttpSettings.extra, see XTLS/Xray-core discussion #4113). The mapping's names are the extra's own names in
// kebab-case; so a field this build does not know keeps a name that can be listed. Zero values are left out.
func xhttpOptions(host, path, mode, extra string) (map[string]any, error) {
	opts := map[string]any{"path": orSlash(path)}
	if host != "" {
		opts["host"] = host
	}
	if mode != "" {
		opts["mode"] = lower(mode)
	}
	if extra == "" {
		return opts, nil
	}
	dec := json.NewDecoder(strings.NewReader(extra))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, bad("extra", "malformed")
	}
	for name, v := range obj {
		switch {
		case xhttpServerOnly[name]:
		case name == "downloadSettings":
			opts["download-settings"] = v // present at all: the download side is another connection
		case name == "xmux":
			if jsonNonZero(v) {
				opts["reuse-settings"] = v
			}
		case name == "headers":
			if h, ok := v.(map[string]any); ok && len(h) > 0 {
				for k, e := range h {
					if n, isNum := e.(json.Number); isNum {
						h[k] = n.String()
					}
				}
				opts["headers"] = h
			}
		default:
			if val, keep := extraValue(v); keep {
				opts[xhttpKey(name)] = val
			}
		}
	}
	return opts, nil
}

// extraValue turns a JSON value of extra into what the node mapping reads: a count as an integer, a {from, to} range
// as "from-to" text. keep is false for a zero value.
func extraValue(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		return x, x != ""
	case bool:
		return x, x
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n, n != 0
		}
		return x.String(), true
	case map[string]any:
		from, to := numberText(x["from"]), numberText(x["to"])
		if from != "" || to != "" {
			if from == "" || from == to {
				from = to
			} else if to != "" {
				from += "-" + to
			}
			return from, from != "0"
		}
		return x, jsonNonZero(x)
	case []any:
		return x, jsonNonZero(x)
	}
	return nil, false
}

// jsonNonZero says a decoded JSON value holds something other than zero, false, empty text or empty containers.
func jsonNonZero(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != "" && x != "0"
	case json.Number:
		n, err := x.Float64()
		return err != nil || n != 0
	case []any:
		for _, e := range x {
			if jsonNonZero(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if jsonNonZero(e) {
				return true
			}
		}
	}
	return false
}

func numberText(v any) string {
	if n, ok := v.(json.Number); ok {
		return n.String()
	}
	return ""
}

// xhttpRenamed are the extra fields whose name in the node mapping is not their kebab-case: the session id is called
// "session" there.
var xhttpRenamed = map[string]string{
	"sessionIDPlacement": "session-placement", "sessionIDKey": "session-key",
	"sessionIDTable": "session-table", "sessionIDLength": "session-length",
}

func xhttpKey(name string) string {
	if k, ok := xhttpRenamed[name]; ok {
		return k
	}
	return kebab(name)
}

// kebab turns Xray's camelCase names into the mapping's kebab-case: "xPaddingBytes" → "x-padding-bytes",
// "uplinkHTTPMethod" → "uplink-http-method", "noGRPCHeader" → "no-grpc-header".
func kebab(name string) string {
	rs := []rune(name)
	var b strings.Builder
	for i, r := range rs {
		if unicode.IsUpper(r) && i > 0 {
			prev := rs[i-1]
			endsAcronym := unicode.IsUpper(prev) && i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || endsAcronym {
				b.WriteByte('-')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// --- VLESS ---

func linkVless(line string) (map[string]any, error) {
	u, err := parseLinkURL(line)
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, err
	}
	id, err := linkUUID(u)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	m := map[string]any{"type": TypeVLess, "name": u.Fragment, "server": host, "port": port, "uuid": id, "udp": true}
	if enc := q.Get("encryption"); enc != "" {
		m["encryption"] = enc
	}
	if flow := q.Get("flow"); flow != "" {
		m["flow"] = lower(flow)
	}
	if err := readXrayQuery(q).apply(m, "chrome"); err != nil {
		return nil, err
	}
	return m, nil
}

// linkUUID reads the user of a VLESS or VMess URL; the standard has no password there.
func linkUUID(u *url.URL) (string, error) {
	if u.User == nil || u.User.Username() == "" {
		return "", bad("uuid", "missing")
	}
	if _, has := u.User.Password(); has {
		return "", bad("userinfo", "malformed")
	}
	return u.User.Username(), nil
}

// --- VMess ---

// linkVMess reads vmess://uuid@host:port?… (Xray standard), vmess://base64(JSON) (v2rayN), and
// vmess://base64(cipher:uuid@host:port)?remarks=… (Shadowrocket); the latter two have no "@" before "?"/"#".
func linkVMess(line string) (map[string]any, error) {
	_, body, _ := strings.Cut(line, "://")
	beforeHash, fragment, _ := strings.Cut(body, "#")
	authority, rawQuery, _ := strings.Cut(beforeHash, "?")
	if !strings.Contains(authority, "@") {
		if raw, ok := decodeBase64(strings.TrimSpace(authority)); ok {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				return linkVMessJSON(body)
			}
			if strings.Contains(string(trimmed), "@") {
				return linkVMessShadowrocket(string(trimmed), rawQuery, fragment)
			}
		}
		return linkVMessJSON(body)
	}
	u, err := parseLinkURL(line)
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u)
	if err != nil {
		return nil, err
	}
	id, err := linkUUID(u)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = q.Get("remarks")
	}
	m := vmessNode(name, host, port, id, q.Get("encryption"))
	switch lower(q.Get("packetEncoding")) {
	case "", "xudp":
	case "none":
		delete(m, "xudp") // UDP on without XUDP: a TCP-only node
	case "packet", "packetaddr":
		delete(m, "xudp")
		m["packet-encoding"] = "packetaddr" // the other framing: listed as unsupported
	default:
		return nil, bad("packetEncoding", "not supported")
	}
	if aid := q.Get("aid"); aid != "" {
		n, err := strconv.Atoi(aid)
		if err != nil {
			return nil, bad("aid", "not a number")
		}
		m["alterid"] = n
	}
	if err := readXrayQuery(q).apply(m, "chrome"); err != nil {
		return nil, err
	}
	return m, nil
}

// vmessNode is the part of a VMess node every link form gives. UDP rides XUDP, the one framing V2 speaks and the one
// current servers accept.
func vmessNode(name, host string, port int, id, cipher string) map[string]any {
	if cipher == "" {
		cipher = "auto"
	}
	return map[string]any{
		"type": TypeVMess, "name": name, "server": host, "port": port, "uuid": id, "cipher": lower(cipher),
		"udp": true, "xudp": true,
	}
}

// jsonText reads the members of the v2rayN JSON as text: the file's writers use a number or a string for the same
// member (port, aid). The first member of another kind is the error.
type jsonText struct {
	m   map[string]any
	err *ParseError
}

func (j *jsonText) get(key string) string {
	switch x := j.m[key].(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	if j.err == nil {
		j.err = bad(key, "not text")
	}
	return ""
}

func linkVMessJSON(body string) (map[string]any, error) {
	body, _, _ = strings.Cut(body, "#") // a name appended after the base64 text
	raw, ok := decodeBase64(strings.TrimSpace(body))
	if !ok {
		return nil, bad("link", "malformed")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, bad("link", "malformed")
	}
	j := &jsonText{m: obj}
	server, id := j.get("add"), j.get("id")
	portText, aidText := j.get("port"), j.get("aid")
	s := streamLink{
		network: lower(j.get("net")), header: lower(j.get("type")), host: j.get("host"), path: j.get("path"),
		security: lower(j.get("tls")), sni: j.get("sni"), alpn: splitList(j.get("alpn")), fp: j.get("fp"),
		pin: j.get("pcs"), certName: j.get("vcn"), earlyData: j.get("ed"), earlyHdr: j.get("eh"),
	}
	insecure := url.Values{}
	for _, k := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		insecure.Set(k, j.get(k))
	}
	s.insecure = skipVerify(insecure)
	cipher, name := j.get("scy"), strings.TrimSpace(j.get("ps"))
	if j.err != nil {
		return nil, j.err
	}
	if server == "" {
		return nil, bad("server", "missing")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, bad("port", "not a number")
	}
	if id == "" {
		return nil, bad("uuid", "missing")
	}
	// The v2rayN file has no Reality; its `tls` is "tls" or empty.
	if s.security != "" && s.security != "none" && s.security != "tls" {
		return nil, bad("tls", "not supported")
	}
	m := vmessNode(name, server, port, id, cipher)
	if aidText != "" {
		n, err := strconv.Atoi(aidText)
		if err != nil {
			return nil, bad("aid", "not a number")
		}
		m["alterid"] = n
	}
	if err := s.apply(m, ""); err != nil {
		return nil, err
	}
	return m, nil
}
