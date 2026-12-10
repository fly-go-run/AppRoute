package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

// singboxNonProxyTypes are outbound types in a sing-box configuration that are not proxy servers (routing or group
// targets), skipped in subscriptions like direct / reject in Clash.
var singboxNonProxyTypes = map[string]bool{
	"direct":   true,
	"block":    true,
	"dns":      true,
	"selector": true,
	"urltest":  true,
}

// singboxDoc reads a JSON document with a top-level `outbounds` array.
func singboxDoc(data []byte) ([]any, bool) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var doc struct {
		Outbounds []any `json:"outbounds"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil || doc.Outbounds == nil {
		return nil, false
	}
	return doc.Outbounds, true
}

// ParseSingBox reads the entries of a sing-box configuration's `outbounds` array into node definitions. Non-proxy
// outbounds (direct, block, dns, selector, urltest) and invalid entries are counted in Skipped.
func ParseSingBox(data []byte) (Result, error) {
	outbounds, ok := singboxDoc(data)
	if !ok {
		return Result{}, ErrNoNodes
	}
	return parseSingBoxOutbounds(outbounds, false), nil
}

func parseSingBoxOutbounds(outbounds []any, requireTag bool) Result {
	var res Result
	for _, e := range outbounds {
		raw, isMap := e.(map[string]any)
		if !isMap {
			res.Skipped++
			continue
		}
		m, skip, err := singboxOutboundToFields(raw, requireTag)
		if skip || err != nil {
			res.Skipped++
			continue
		}
		d, err := fromFields(m)
		if err != nil {
			res.Skipped++
			continue
		}
		res.Nodes = append(res.Nodes, d)
	}
	return res
}

// singboxOutboundToFields translates one sing-box outbound JSON object into the Clash-schema vocabulary `fromFields`
// reads. Every option V2 does not implement (multiplex, ech, custom certificate, unsupported transports, etc.) is
// preserved under its Clash-schema key so `fromFields` lists it in Def.Unsupported instead of dropping it silently.
func singboxOutboundToFields(raw map[string]any, requireTag bool) (map[string]any, bool, error) {
	typ := lower(sbStr(raw, "type"))
	if typ == "" || singboxNonProxyTypes[typ] {
		return nil, true, nil
	}
	tag := sbStr(raw, "tag")
	if requireTag && strings.TrimSpace(tag) == "" {
		return nil, true, nil
	}

	m := map[string]any{
		"name":   tag,
		"server": sbStr(raw, "server"),
	}
	if port, ok := sbInt(raw, "server_port"); ok {
		m["port"] = port
	}
	if detour := sbStr(raw, "detour"); detour != "" {
		m["dialer-proxy"] = detour
	}
	if sbBool(raw, "tcp_fast_open") {
		m["tfo"] = true
	}
	if sbBool(raw, "tcp_multi_path") {
		m["mptcp"] = true
	}
	if iface := sbStr(raw, "bind_interface"); iface != "" {
		m["interface-name"] = iface
	}
	if mark, ok := sbInt(raw, "routing_mark"); ok && mark != 0 {
		m["routing-mark"] = mark
	}
	if ipVer := sbDomainStrategy(sbStr(raw, "domain_strategy")); ipVer != "" {
		m["ip-version"] = ipVer
	}
	if mux := sbMap(raw, "multiplex"); mux != nil && sbBool(mux, "enabled") {
		m["smux"] = map[string]any{"enabled": true}
	}

	// sing-box `network`: "" or "udp" allows UDP; "tcp" disables UDP.
	udpEnabled := lower(sbStr(raw, "network")) != "tcp"

	switch typ {
	case "shadowsocks":
		m["type"] = TypeShadowsocks
		m["cipher"] = lower(sbStr(raw, "method"))
		m["password"] = sbStr(raw, "password")
		m["udp"] = udpEnabled
		if plugin := sbStr(raw, "plugin"); plugin != "" {
			m["plugin"] = plugin
		}
		if opts := sbStr(raw, "plugin_opts"); opts != "" {
			_, parsed := splitPlugin("p;" + opts)
			if len(parsed) > 0 {
				m["plugin-opts"] = parsed
			} else {
				m["plugin-opts"] = map[string]any{"raw": opts}
			}
		}
		if sbUDPOverTCP(raw["udp_over_tcp"]) {
			m["udp-over-tcp"] = true
		}

	case "vless":
		m["type"] = TypeVLess
		m["uuid"] = sbStr(raw, "uuid")
		m["udp"] = udpEnabled
		if flow := sbStr(raw, "flow"); flow != "" {
			m["flow"] = lower(flow)
		}
		if pe := lower(sbStr(raw, "packet_encoding")); pe != "" && pe != "xudp" {
			m["packet-encoding"] = pe
		}
		sbApplyTLS(m, sbMap(raw, "tls"), "servername")
		sbApplyTransport(m, sbMap(raw, "transport"))

	case "vmess":
		m["type"] = TypeVMess
		m["uuid"] = sbStr(raw, "uuid")
		cipher := lower(sbStr(raw, "security"))
		if cipher == "" {
			cipher = "auto"
		}
		m["cipher"] = cipher
		m["udp"] = udpEnabled
		if aid, ok := sbInt(raw, "alter_id"); ok && aid != 0 {
			m["alterid"] = aid
		}
		if sbBool(raw, "global_padding") {
			m["global-padding"] = true
		}
		if sbBool(raw, "authenticated_length") {
			m["authenticated-length"] = true
		}
		switch pe := lower(sbStr(raw, "packet_encoding")); pe {
		case "xudp":
			m["xudp"] = true
		case "":
		default:
			m["packet-encoding"] = pe
		}
		sbApplyTLS(m, sbMap(raw, "tls"), "servername")
		sbApplyTransport(m, sbMap(raw, "transport"))

	case "trojan":
		m["type"] = TypeTrojan
		m["password"] = sbStr(raw, "password")
		m["udp"] = udpEnabled
		sbApplyTLS(m, sbMap(raw, "tls"), "sni")
		sbApplyTransport(m, sbMap(raw, "transport"))

	case "hysteria2":
		m["type"] = TypeHysteria2
		m["password"] = sbStr(raw, "password")
		if ports := sbHysteria2Ports(raw["server_ports"]); ports != "" {
			m["ports"] = ports
		}
		if hop := sbStr(raw, "hop_interval"); hop != "" {
			if sec, ok := sbDurationSeconds(hop); ok && sec > 0 {
				m["hop-interval"] = fmt.Sprintf("%d", sec)
			} else {
				m["hop-interval"] = hop
			}
		}
		if up, ok := sbInt(raw, "up_mbps"); ok && up > 0 {
			m["up"] = fmt.Sprintf("%d Mbps", up)
		}
		if down, ok := sbInt(raw, "down_mbps"); ok && down > 0 {
			m["down"] = fmt.Sprintf("%d Mbps", down)
		}
		if obfs := sbMap(raw, "obfs"); obfs != nil {
			if ot := sbStr(obfs, "type"); ot != "" {
				m["obfs"] = lower(ot)
			}
			if op := sbStr(obfs, "password"); op != "" {
				m["obfs-password"] = op
			}
		}
		sbApplyTLS(m, sbMap(raw, "tls"), "sni")

	case "tuic":
		m["type"] = TypeTUIC
		m["uuid"] = sbStr(raw, "uuid")
		m["password"] = sbStr(raw, "password")
		if cc := sbStr(raw, "congestion_control"); cc != "" {
			m["congestion-controller"] = lower(cc)
		}
		if mode := sbStr(raw, "udp_relay_mode"); mode != "" {
			m["udp-relay-mode"] = lower(mode)
		}
		if sbBool(raw, "udp_over_stream") {
			m["udp-over-stream"] = true
		}
		if sbBool(raw, "zero_rtt_handshake") {
			m["reduce-rtt"] = true
		}
		if hb := sbStr(raw, "heartbeat"); hb != "" {
			if d, err := time.ParseDuration(hb); err == nil && d > 0 {
				m["heartbeat-interval"] = int(d / time.Millisecond)
			}
		}
		sbApplyTLS(m, sbMap(raw, "tls"), "sni")

	case "anytls":
		m["type"] = TypeAnyTLS
		m["password"] = sbStr(raw, "password")
		m["udp"] = udpEnabled
		if v := sbStr(raw, "idle_session_check_interval"); v != "" {
			if sec, ok := sbDurationSeconds(v); ok && sec > 0 {
				m["idle-session-check-interval"] = sec
			}
		}
		if v := sbStr(raw, "idle_session_timeout"); v != "" {
			if sec, ok := sbDurationSeconds(v); ok && sec > 0 {
				m["idle-session-timeout"] = sec
			}
		}
		if n, ok := sbInt(raw, "min_idle_session"); ok && n > 0 {
			m["min-idle-session"] = n
		}
		sbApplyTLS(m, sbMap(raw, "tls"), "sni")

	case "socks":
		if ver := sbStr(raw, "version"); ver != "" && ver != "5" {
			return nil, false, bad("version", "not supported")
		}
		m["type"] = TypeSocks5
		m["udp"] = udpEnabled
		if u := sbStr(raw, "username"); u != "" {
			m["username"] = u
		}
		if p := sbStr(raw, "password"); p != "" {
			m["password"] = p
		}
		if sbUDPOverTCP(raw["udp_over_tcp"]) {
			return nil, false, bad("udp_over_tcp", "not supported")
		}

	case "http":
		m["type"] = TypeHTTP
		if u := sbStr(raw, "username"); u != "" {
			m["username"] = u
		}
		if p := sbStr(raw, "password"); p != "" {
			m["password"] = p
		}
		if hdrs := sbHeaders(raw["headers"]); len(hdrs) > 0 {
			m["headers"] = hdrs
		}
		sbApplyTLS(m, sbMap(raw, "tls"), "sni")

	default:
		// Known unsupported proxy types (wireguard, hysteria, ssh, shadowtls, tor) pass through to fromFields so they
		// are reported in Def.Unsupported rather than silently dropped.
		m["type"] = typ
	}

	return m, false, nil
}

func sbApplyTLS(m map[string]any, tls map[string]any, sniKey string) {
	if tls == nil || !sbBool(tls, "enabled") {
		return
	}
	m["tls"] = true
	if sni := sbStr(tls, "server_name"); sni != "" {
		m[sniKey] = sni
	}
	if sbBool(tls, "insecure") {
		m["skip-cert-verify"] = true
	}
	if sbBool(tls, "disable_sni") {
		m["disable-sni"] = true
	}
	if alpn := sbStrList(tls["alpn"]); len(alpn) > 0 {
		m["alpn"] = alpn
	}
	if utls := sbMap(tls, "utls"); utls != nil && sbBool(utls, "enabled") {
		fp := lower(sbStr(utls, "fingerprint"))
		if fp == "" {
			fp = "chrome" // sing-box defaults uTLS fingerprint to chrome when enabled without a name
		}
		m["client-fingerprint"] = fp
	}
	if reality := sbMap(tls, "reality"); reality != nil && sbBool(reality, "enabled") {
		opts := map[string]any{
			"public-key": sbStr(reality, "public_key"),
		}
		if sid := sbStr(reality, "short_id"); sid != "" {
			opts["short-id"] = sid
		}
		m["reality-opts"] = opts
	}
	if ech := sbMap(tls, "ech"); ech != nil && sbBool(ech, "enabled") {
		m["ech-opts"] = map[string]any{"enable": true}
	}
	if cert := sbStr(tls, "certificate"); cert != "" {
		m["certificate"] = cert
	} else if certs := sbStrList(tls["certificate"]); len(certs) > 0 {
		m["certificate"] = strings.Join(certs, "\n")
	} else if path := sbStr(tls, "certificate_path"); path != "" {
		m["certificate"] = path
	} else if pin := sbStr(tls, "certificate_public_key_sha256"); pin != "" {
		// SPKI SHA-256 pinning (sing-box 1.13+) differs from V2's whole-cert SHA-256 pin; mark unsupported so
		// pairing it with `insecure: true` never silently downgrades to unverified TLS.
		m["certificate"] = pin
	} else if pins := sbStrList(tls["certificate_public_key_sha256"]); len(pins) > 0 {
		m["certificate"] = strings.Join(pins, ",")
	}
}

func sbApplyTransport(m map[string]any, tr map[string]any) {
	if tr == nil {
		return
	}
	typ := lower(sbStr(tr, "type"))
	if typ == "" {
		return
	}
	switch typ {
	case "ws":
		m["network"] = "ws"
		opts := map[string]any{"path": orSlash(sbStr(tr, "path"))}
		if hdrs := sbHeaders(tr["headers"]); len(hdrs) > 0 {
			opts["headers"] = hdrs
		}
		if ed, ok := sbInt(tr, "max_early_data"); ok && ed != 0 {
			opts["max-early-data"] = ed
		}
		if eh := sbStr(tr, "early_data_header_name"); eh != "" {
			opts["early-data-header-name"] = eh
		}
		m["ws-opts"] = opts
	default:
		// http, grpc, quic, httpupgrade, ...: keep the transport name so build* marks network unsupported.
		m["network"] = typ
	}
}

// sbHysteria2Ports converts sing-box `server_ports` (e.g. ["20000:30000", "40000"]) into Clash `ports` ("20000-30000,40000").
func sbHysteria2Ports(v any) string {
	list := sbStrList(v)
	if len(list) == 0 {
		if s, ok := v.(string); ok && s != "" {
			list = []string{s}
		}
	}
	if len(list) == 0 {
		return ""
	}
	parts := make([]string, 0, len(list))
	for _, p := range list {
		p = strings.TrimSpace(strings.ReplaceAll(p, ":", "-"))
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ",")
}

func sbDomainStrategy(s string) string {
	switch lower(s) {
	case "ipv4_only":
		return "ipv4"
	case "ipv6_only":
		return "ipv6"
	case "prefer_ipv4":
		return "ipv4-prefer"
	case "prefer_ipv6":
		return "ipv6-prefer"
	}
	return ""
}

func sbDurationSeconds(s string) (int, bool) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, false
	}
	return int(d / time.Second), true
}

func sbUDPOverTCP(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case map[string]any:
		return sbBool(x, "enabled")
	}
	return false
}

func sbStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func sbBool(m map[string]any, key string) bool {
	b, _ := m[key].(bool)
	return b
}

func sbInt(m map[string]any, key string) (int, bool) {
	switch x := m[key].(type) {
	case float64:
		if math.Trunc(x) == x {
			return int(x), true
		}
	case int:
		return x, true
	case int64:
		return int(x), true
	}
	return 0, false
}

func sbMap(m map[string]any, key string) map[string]any {
	sub, _ := m[key].(map[string]any)
	return sub
}

func sbStrList(v any) []string {
	switch x := v.(type) {
	case []string:
		return append([]string(nil), x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// sbHeaders reads sing-box HTTP headers (which may map a header name to a string or a list of strings).
func sbHeaders(v any) map[string]any {
	raw, ok := v.(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make(map[string]any, len(raw))
	for k, val := range raw {
		switch x := val.(type) {
		case string:
			out[k] = x
		case []any:
			if list := sbStrList(x); len(list) > 0 {
				out[k] = strings.Join(list, ", ")
			}
		}
	}
	return out
}
