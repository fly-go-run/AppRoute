package node

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"

	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls"
	"github.com/fly-go-run/AppRoute/V2/outbound/httpproxy"
	"github.com/fly-go-run/AppRoute/V2/outbound/shadowsocks"
	"github.com/fly-go-run/AppRoute/V2/outbound/socks5"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
	"github.com/fly-go-run/AppRoute/V2/outbound/trojan"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless"
	"github.com/fly-go-run/AppRoute/V2/outbound/vmess"
)

// The golden table: share links in, the outbound configuration they must give out. The expectations come from the format
// documents, not from a run of the code:
//
//   - Xray share-link standard (XTLS/Xray-core discussion #716): `security` none / tls / reality, `sni` defaults to the
//     server, `fp` defaults to chrome and is required by Reality, `alpn` is a comma list, `pcs` pins the certificate,
//     `pbk` / `sid` are the Reality key and short id, WebSocket and XHTTP carry `host` / `path`, XHTTP also `mode` and
//     `extra`.
//   - the XHTTP `extra` object (Xray discussion #4113): padding, POST size and interval as a number or a {from, to}
//     range; `xmux` and `downloadSettings` are the client's own connection handling; some fields are the server's.
//   - v2rayN's VMess JSON (ps, add, port, id, aid, scy, net, type, host, path, tls, sni, alpn, fp, insecure, vcn, pcs).
//   - the Hysteria 2 URI scheme (auth is the userinfo, port default 443, hop ports in the authority, obfs, sni,
//     insecure, pinSHA256, ech) and TUIC v5's (uuid:password, congestion_control, udp_relay_mode, alpn, sni,
//     allow_insecure, disable_sni, reduce_rtt).
//   - SIP002 for Shadowsocks (plain and base64 userinfo, the 2022 ciphers as plain userinfo per SIP022, SIP003's plugin
//     value), plus the older base64-of-the-whole-link form; no document defines UDP-over-TCP for the link.
//   - the Trojan-Go URL draft (password is the percent-encoded userinfo, port default 443, `sni` default the host, TLS
//     always on, `type` original / ws with `host` and `path`, `encryption=ss;method:password`) with the Xray standard's
//     transport and security parameters.
//   - the AnyTLS URI document (auth is the userinfo, port default 443, `sni`, `insecure`, percent-encoded fragment).
//   - SOCKS5 / HTTP(S) proxy URIs as RFC 3986 URIs: `user:password@host:port`, percent-encoded, credentials optional,
//     bracketed IPv6 hosts, the port required (a URL without one is a web page).
//
// A certificate is verified unless the link itself says insecure=1 / allowInsecure / skip-cert-verify.

const (
	goldenKey = "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM" // 32 bytes, URL-safe base64
	goldenPin = "b0c1d2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff"
)

func vmessJSONLink(t *testing.T, members map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(raw)
}

// view flattens a node into the facts the table checks; a fact the node does not have reads as "".
func view(d Def) map[string]string {
	v := map[string]string{
		"type": d.Type, "name": d.Name, "server": d.Server, "port": strconv.Itoa(d.Port), "udp": strconv.FormatBool(d.UDP),
	}
	ws := func(w *transport.WebSocket) {
		if w == nil {
			return
		}
		v["ws.path"], v["ws.host"] = w.Path, w.Headers["Host"]
		v["ws.ed"], v["ws.ed.header"] = strconv.Itoa(w.MaxEarlyData), w.EarlyDataHeader
	}
	switch c := d.Config.(type) {
	case vless.Config:
		v["security"] = map[vless.Security]string{vless.SecurityNone: "none", vless.SecurityTLS: "tls", vless.SecurityReality: "reality"}[c.Security]
		v["uuid"], v["flow"], v["sni"], v["alpn"], v["fp"] = c.UUID, c.Flow, c.ServerName, strings.Join(c.ALPN, ","), c.Fingerprint
		v["pbk"], v["sid"], v["pin"], v["skip"] = c.RealityPublicKey, c.RealityShortID, c.PinSHA256, strconv.FormatBool(c.SkipVerify)
		v["keyex"] = fmt.Sprint(c.KeyExchange == vless.KeyExchangeAuto)
		ws(c.WebSocket)
		if x := c.XHTTP; x != nil {
			v["xhttp.path"], v["xhttp.host"], v["xhttp.mode"] = x.Path, x.Host, x.Mode
			v["xhttp.padding"], v["xhttp.nogrpc"] = x.XPaddingBytes, strconv.FormatBool(x.NoGRPCHeader)
			v["xhttp.maxpost"], v["xhttp.interval"] = x.ScMaxEachPostBytes, x.ScMinPostsIntervalMs
			v["xhttp.header.x-a"] = x.Headers["X-A"]
			v["xhttp.session.placement"], v["xhttp.session.key"] = x.SessionPlacement, x.SessionKey
			v["xhttp.session.table"], v["xhttp.session.length"] = x.SessionTable, x.SessionLength
		}
	case vmess.Config:
		v["tls"], v["cipher"] = strconv.FormatBool(c.TLS), c.Security
		v["uuid"], v["sni"], v["alpn"], v["fp"] = c.UUID, c.ServerName, strings.Join(c.ALPN, ","), c.Fingerprint
		v["pin"], v["skip"] = c.PinSHA256, strconv.FormatBool(c.SkipVerify)
		ws(c.WebSocket)
	case trojan.Config:
		v["sni"], v["alpn"], v["fp"], v["skip"] = c.ServerName, strings.Join(c.ALPN, ","), c.Fingerprint, strconv.FormatBool(c.SkipVerify)
		v["pin"], v["password"] = c.PinSHA256, c.Password
		ws(c.WebSocket)
	case shadowsocks.Config:
		v["method"], v["password"] = c.Method, c.Password
	case anytls.Config:
		v["password"], v["sni"], v["skip"], v["pin"] = c.Password, c.ServerName, strconv.FormatBool(c.SkipVerify), c.PinSHA256
	case socks5.Config:
		v["user"], v["password"], v["skip"] = c.Username, c.Password, strconv.FormatBool(c.SkipVerify)
		v["tls"] = strconv.FormatBool(c.TLS)
	case httpproxy.Config:
		v["user"], v["password"], v["skip"] = c.Username, c.Password, strconv.FormatBool(c.SkipVerify)
		v["tls"], v["sni"] = strconv.FormatBool(c.TLS), c.ServerName
	case V2O.Hysteria2Config:
		v["password"], v["sni"], v["obfs"], v["obfs.password"] = c.Password, c.ServerName, c.Obfs, c.ObfsPassword
		v["skip"], v["pin"], v["ports"] = strconv.FormatBool(c.SkipVerify), c.PinSHA256, strconv.Itoa(len(c.Ports))
		v["up"], v["down"] = strconv.FormatUint(c.UpBps, 10), strconv.FormatUint(c.DownBps, 10)
	case tuic.Config:
		v["sni"], v["alpn"], v["skip"] = c.ServerName, strings.Join(c.ALPN, ","), strconv.FormatBool(c.SkipVerify)
		v["cc"], v["udp.mode"] = c.Congestion, c.UDPMode
		v["password"], v["uuid"] = c.Password, fmt.Sprintf("%x", c.UUID)
		v["reduce.rtt"], v["disable.sni"] = strconv.FormatBool(c.ReduceRTT), strconv.FormatBool(c.DisableSNI)
	}
	return v
}

type golden struct {
	name        string
	link        string
	want        map[string]string // facts the node must have (all others unchecked)
	unsupported string            // the node is returned unsupported with exactly these names, space-separated
	errField    string            // the link is refused, naming this field
}

func goldenTable(t *testing.T) []golden {
	id := uuid
	vl := "vless://" + id + "@node.example.com:443?"
	vm := func(extra map[string]any) string {
		m := map[string]any{"v": "2", "ps": "j", "add": "node.example.com", "port": "443", "id": id, "aid": "0", "net": "tcp", "type": "none"}
		for k, e := range extra {
			m[k] = e
		}
		return vmessJSONLink(t, m)
	}
	xextra := func(js string) string {
		return vl + "security=tls&type=xhttp&path=%2Fx&extra=" + strings.NewReplacer("{", "%7B", "}", "%7D", `"`, "%22", ":", "%3A", ",", "%2C").Replace(js)
	}
	ssKey32 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	return []golden{
		// --- VLESS: security
		{name: "vless reality vision", link: vl + "encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.org&fp=firefox&pbk=" + goldenKey + "&sid=6ba85179e30d4fc2&spx=%2F&type=tcp#R",
			want: map[string]string{"security": "reality", "sni": "www.example.org", "fp": "firefox", "pbk": goldenKey, "sid": "6ba85179e30d4fc2", "flow": "xtls-rprx-vision", "keyex": "true", "name": "R", "udp": "true", "uuid": id, "port": "443"}},
		{name: "vless reality default fingerprint is chrome", link: vl + "security=reality&sni=a.example.org&pbk=" + goldenKey,
			want: map[string]string{"security": "reality", "fp": "chrome", "sid": ""}},
		{name: "vless reality without a key", link: vl + "security=reality&sni=a.example.org&fp=chrome", errField: "pbk"},
		{name: "vless reality with a bad key", link: vl + "security=reality&fp=chrome&pbk=short", errField: "reality-opts.public-key"},
		{name: "vless reality with an ML-DSA key is not served", link: vl + "security=reality&fp=chrome&pbk=" + goldenKey + "&pqv=AAAA", unsupported: "mldsa65-verify"},
		{name: "vless tls with sni, alpn, fingerprint", link: vl + "security=tls&sni=s.example.org&alpn=h2%2Chttp%2F1.1&fp=safari",
			want: map[string]string{"security": "tls", "sni": "s.example.org", "alpn": "h2,http/1.1", "fp": "safari", "skip": "false"}},
		{name: "vless tls defaults: no sni, fingerprint chrome", link: vl + "security=tls",
			want: map[string]string{"security": "tls", "sni": "", "alpn": "", "fp": "chrome"}},
		{name: "vless without security is plain", link: vl + "type=tcp", want: map[string]string{"security": "none", "fp": ""}},
		{name: "vless pcs pins the certificate", link: vl + "security=tls&pcs=" + goldenPin, want: map[string]string{"pin": goldenPin, "skip": "false"}},
		{name: "vless insecure=1 opts out of verification", link: vl + "security=tls&insecure=1", want: map[string]string{"skip": "true"}},
		{name: "vless allowInsecure=true opts out of verification", link: vl + "security=tls&allowInsecure=true", want: map[string]string{"skip": "true"}},
		{name: "vless insecure=0 stays verified", link: vl + "security=tls&insecure=0", want: map[string]string{"skip": "false"}},
		{name: "vless ech is not served", link: vl + "security=tls&ech=AAAA", unsupported: "ech-opts"},
		{name: "vless vcn is not served", link: vl + "security=tls&vcn=other.example.org", unsupported: "name-cert-verify"},
		// --- VLESS: transports
		{name: "vless ws over tls", link: vl + "security=tls&type=ws&host=cdn.example.com&path=%2Fws%3Fx%3D1",
			want: map[string]string{"ws.path": "/ws?x=1", "ws.host": "cdn.example.com", "sni": "cdn.example.com", "ws.ed": "0"}},
		{name: "vless ws early data in the Sec-WebSocket-Protocol header", link: vl + "security=tls&type=ws&sni=s.example.org&host=h.example.com&path=%2Fws&ed=2048",
			want: map[string]string{"sni": "s.example.org", "ws.ed": "2048", "ws.ed.header": "Sec-WebSocket-Protocol"}},
		{name: "vless ws path defaults to /", link: vl + "security=tls&type=ws&host=h.example.com", want: map[string]string{"ws.path": "/"}},
		{name: "vless ws with a flow is not served", link: vl + "security=tls&type=ws&flow=xtls-rprx-vision", unsupported: "flow"},
		{name: "vless xhttp", link: vl + "security=tls&type=xhttp&host=front.example.com&path=%2Fxh&mode=packet-up",
			want: map[string]string{"xhttp.path": "/xh", "xhttp.host": "front.example.com", "xhttp.mode": "packet-up"}},
		{name: "vless xhttp extra: padding, sizes, headers", link: xextra(`{"xPaddingBytes":"100-1000","noGRPCHeader":true,"scMaxEachPostBytes":{"from":500000,"to":1000000},"scMinPostsIntervalMs":30,"headers":{"X-A":"1"}}`),
			want: map[string]string{"xhttp.padding": "100-1000", "xhttp.nogrpc": "true", "xhttp.maxpost": "500000-1000000", "xhttp.interval": "30", "xhttp.header.x-a": "1", "xhttp.path": "/x"}},
		{name: "vless xhttp extra: a number is its digits", link: xextra(`{"xPaddingBytes":200,"scMaxEachPostBytes":1000000}`),
			want: map[string]string{"xhttp.padding": "200", "xhttp.maxpost": "1000000"}},
		{name: "vless xhttp extra: the server's own fields are no business of a client", link: xextra(`{"noSSEHeader":true,"scMaxBufferedPosts":30,"scStreamUpServerSecs":"20-80"}`),
			want: map[string]string{"xhttp.path": "/x"}},
		{name: "vless xhttp extra: all-zero xmux is the default", link: xextra(`{"xmux":{"maxConcurrency":0,"maxConnections":0,"cMaxReuseTimes":0}}`),
			want: map[string]string{"xhttp.path": "/x"}},
		{name: "vless xhttp extra: xmux settings are not served", link: xextra(`{"xmux":{"maxConcurrency":"16-32"}}`), unsupported: "reuse-settings"},
		{name: "vless xhttp extra: the session id fields keep V2's names", link: "vless://11111111-1111-4111-8111-111111111111@node.example:443?security=tls&type=xhttp&extra=%7B%22sessionIDPlacement%22%3A%22query%22%2C%22sessionIDKey%22%3A%22sid%22%2C%22sessionIDTable%22%3A%22ab%22%2C%22sessionIDLength%22%3A%228%22%7D#X",
			want: map[string]string{"name": "X", "xhttp.session.placement": "query", "xhttp.session.key": "sid", "xhttp.session.table": "ab", "xhttp.session.length": "8"}},
		{name: "vless ws early data header named by eh", link: vl + "security=tls&type=ws&path=%2Fws&ed=2048&eh=X-Ed", want: map[string]string{"ws.ed": "2048", "ws.ed.header": "X-Ed"}},
		{name: "vmess URL ws early data header named by eh", link: "vmess://" + id + "@node.example.com:443?security=tls&type=ws&path=%2Fws&ed=1024&eh=X-Ed", want: map[string]string{"ws.ed": "1024", "ws.ed.header": "X-Ed"}},
		{name: "vmess JSON ws early data header named by eh", link: vm(map[string]any{"net": "ws", "tls": "tls", "path": "/ws", "ed": "512", "eh": "X-Ed"}), want: map[string]string{"ws.ed": "512", "ws.ed.header": "X-Ed"}},
		{name: "vmess URL packetEncoding xudp", link: "vmess://" + id + "@node.example.com:443?packetEncoding=xudp", want: map[string]string{"udp": "true"}},
		{name: "vmess URL packetEncoding none is TCP only", link: "vmess://" + id + "@node.example.com:443?packetEncoding=none", want: map[string]string{"udp": "false"}},
		{name: "vmess URL packetEncoding packet is not served", link: "vmess://" + id + "@node.example.com:443?packetEncoding=packet", unsupported: "packet-encoding"},
		{name: "tuic allowInsecure=1 opts out of verification", link: "tuic://" + id + ":pw@node.example.com:443?allowInsecure=1", want: map[string]string{"skip": "true"}},
		{name: "tuic allow_insecure=0 stays verified", link: "tuic://" + id + ":pw@node.example.com:443?allow_insecure=0", want: map[string]string{"skip": "false"}},
		{name: "vless xhttp extra: download settings are not served", link: xextra(`{"downloadSettings":{"address":"other.example.com"}}`), unsupported: "download-settings"},
		{name: "vless xhttp extra: an unknown field is named", link: xextra(`{"someNewKnob":5}`), unsupported: "xhttp-opts.some-new-knob"},
		{name: "vless xhttp extra: not JSON", link: xextra(`not json`), errField: "extra"},
		{name: "vless xhttp over h3 is not served", link: vl + "security=tls&type=xhttp&alpn=h3", unsupported: "alpn"},
		{name: "vless grpc is not served", link: vl + "security=tls&type=grpc&serviceName=g", unsupported: "network"},
		{name: "vless tcp http camouflage is not served", link: vl + "security=tls&type=tcp&headerType=http&host=h.example.com", unsupported: "network"},
		{name: "vless mKCP is refused", link: vl + "type=kcp&seed=x", errField: "type"},
		{name: "vless post-quantum encryption is not served", link: vl + "security=tls&encryption=mlkem768x25519plus.native.0rtt.abcd", unsupported: "encryption"},
		{name: "vless -udp443 flow is not served", link: vl + "security=tls&flow=xtls-rprx-vision-udp443", unsupported: "flow"},
		// --- VMess
		{name: "vmess JSON, ws over tls", link: vm(map[string]any{"ps": "w", "net": "ws", "host": "cdn.example.com", "path": "/ws", "tls": "tls", "sni": "s.example.org", "alpn": "http/1.1", "fp": "chrome", "scy": "chacha20-poly1305"}),
			want: map[string]string{"name": "w", "tls": "true", "sni": "s.example.org", "alpn": "http/1.1", "fp": "chrome", "ws.path": "/ws", "ws.host": "cdn.example.com", "cipher": "chacha20-poly1305", "skip": "false", "udp": "true"}},
		{name: "vmess JSON, plain TCP, port and alterId as numbers", link: vmessJSONLink(t, map[string]any{"ps": "p", "add": "node.example.com", "port": 8443, "id": id, "aid": 0, "net": "tcp"}),
			want: map[string]string{"tls": "false", "port": "8443", "cipher": "auto", "fp": ""}},
		{name: "vmess JSON, insecure 1", link: vm(map[string]any{"tls": "tls", "insecure": "1"}), want: map[string]string{"skip": "true"}},
		{name: "vmess JSON, allowInsecure true", link: vm(map[string]any{"tls": "tls", "allowInsecure": true}), want: map[string]string{"skip": "true"}},
		{name: "vmess JSON, insecure 0 stays verified", link: vm(map[string]any{"tls": "tls", "insecure": "0"}), want: map[string]string{"skip": "false"}},
		{name: "vmess JSON, pcs pins the certificate", link: vm(map[string]any{"tls": "tls", "pcs": goldenPin}), want: map[string]string{"pin": goldenPin}},
		{name: "vmess JSON, alterId is not served", link: vm(map[string]any{"aid": "64"}), unsupported: "alterId"},
		{name: "vmess JSON, grpc is not served", link: vm(map[string]any{"net": "grpc", "path": "svc"}), unsupported: "network"},
		{name: "vmess JSON, h2 is not served", link: vm(map[string]any{"net": "h2", "tls": "tls"}), unsupported: "network"},
		{name: "vmess JSON, tcp http camouflage is not served", link: vm(map[string]any{"type": "http", "host": "a.example.com"}), unsupported: "network"},
		{name: "vmess JSON, cipher zero is not served", link: vm(map[string]any{"scy": "zero"}), unsupported: "cipher"},
		{name: "vmess JSON, a port that is no number", link: vm(map[string]any{"port": "abc"}), errField: "port"},
		{name: "vmess JSON, no id", link: vm(map[string]any{"id": ""}), errField: "uuid"},
		{name: "vmess JSON is not JSON", link: "vmess://" + base64.StdEncoding.EncodeToString([]byte("nope")), errField: "link"},
		{name: "vmess URL, ws over tls", link: "vmess://" + id + "@node.example.com:443?encryption=aes-128-gcm&security=tls&sni=s.example.org&type=ws&host=cdn.example.com&path=%2Fv#U",
			want: map[string]string{"name": "U", "cipher": "aes-128-gcm", "tls": "true", "sni": "s.example.org", "ws.path": "/v", "ws.host": "cdn.example.com", "fp": "chrome", "udp": "true"}},
		{name: "vmess URL, defaults", link: "vmess://" + id + "@node.example.com:443", want: map[string]string{"cipher": "auto", "tls": "false"}},
		// --- Trojan
		{name: "trojan ws over tls", link: "trojan://pw@node.example.com:443?sni=s.example.org&type=ws&host=cdn.example.com&path=%2Ft&alpn=http%2F1.1&fp=firefox#T",
			want: map[string]string{"password": "pw", "sni": "s.example.org", "alpn": "http/1.1", "fp": "firefox", "ws.path": "/t", "ws.host": "cdn.example.com", "skip": "false"}},
		{name: "trojan defaults", link: "trojan://pw@node.example.com:443", want: map[string]string{"alpn": "h2,http/1.1", "fp": "chrome", "skip": "false"}},
		{name: "trojan allowInsecure", link: "trojan://pw@node.example.com:443?allowInsecure=1", want: map[string]string{"skip": "true"}},
		// --- Shadowsocks
		{name: "ss SIP002 base64 userinfo", link: "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388#S", want: map[string]string{"method": "aes-256-gcm", "password": "pw", "name": "S", "udp": "true"}},
		{name: "ss 2022 with a plain userinfo", link: "ss://2022-blake3-aes-256-gcm:" + strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(ssKey32) + "@1.2.3.4:8388",
			want: map[string]string{"method": "2022-blake3-aes-256-gcm", "password": ssKey32}},
		{name: "ss legacy fully encoded", link: "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pw@1.2.3.4:8388")) + "#L", want: map[string]string{"method": "chacha20-ietf-poly1305", "server": "1.2.3.4", "port": "8388"}},
		{name: "ss plugin is not served", link: "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket", unsupported: "plugin plugin-opts"},
		// --- Hysteria 2
		{name: "hy2 obfs, sni, pin, insecure", link: "hysteria2://pw@node.example.com:8443/?obfs=salamander&obfs-password=obfs-secret&sni=s.example.org&insecure=1&pinSHA256=" + goldenPin + "#H",
			want: map[string]string{"password": "pw", "obfs": "salamander", "obfs.password": "obfs-secret", "sni": "s.example.org", "skip": "true", "pin": goldenPin, "port": "8443", "name": "H", "udp": "true"}},
		{name: "hy2 is verified unless asked", link: "hy2://pw@node.example.com/", want: map[string]string{"skip": "false", "port": "443", "obfs": ""}},
		{name: "hy2 hop ports", link: "hysteria2://pw@node.example.com:20000-20003,30000/", want: map[string]string{"port": "20000", "ports": "5"}},
		{name: "hy2 userpass auth", link: "hysteria2://user:pa%40ss@node.example.com:443/", want: map[string]string{"password": "user:pa@ss"}},
		{name: "hy2 IPv6 host", link: "hysteria2://pw@[2001:db8::1]:8443/", want: map[string]string{"server": "2001:db8::1", "port": "8443"}},
		{name: "hy2 bandwidth", link: "hysteria2://pw@node.example.com:443/?up=100%20Mbps&down=200", want: map[string]string{"up": "12500000", "down": "25000000"}},
		{name: "hy2 gecko obfs is not served", link: "hysteria2://pw@node.example.com:443/?obfs=gecko&obfs-password=x", unsupported: "obfs"},
		{name: "hy2 alpn other than h3 is not served", link: "hysteria2://pw@node.example.com:443/?alpn=h2", unsupported: "alpn"},
		{name: "hy2 ech is not served", link: "hysteria2://pw@node.example.com:443/?ech=AAAA", unsupported: "ech-opts"},
		{name: "hy2 realm is not served", link: "hysteria2+realm://tok@rv.example.com/room-1?auth=pw&insecure=1", unsupported: "realm-opts"},
		{name: "hy2 bad hop ports", link: "hysteria2://pw@node.example.com:20000-100/", errField: "port"},
		// --- TUIC v5
		{name: "tuic v5", link: "tuic://" + id + ":pw@node.example.com:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&sni=s.example.org&allow_insecure=1&disable_sni=0&reduce_rtt=1#Q",
			want: map[string]string{"cc": "bbr", "udp.mode": "quic", "alpn": "h3", "sni": "s.example.org", "skip": "true", "reduce.rtt": "true", "disable.sni": "false", "name": "Q", "udp": "true"}},
		{name: "tuic defaults", link: "tuic://" + id + ":pw@node.example.com:443", want: map[string]string{"cc": "", "udp.mode": "", "skip": "false", "alpn": ""}},
		{name: "tuic native relay and disabled SNI", link: "tuic://" + id + ":pw@node.example.com:443?udp-relay-mode=native&disable_sni=1", want: map[string]string{"udp.mode": "native", "disable.sni": "true"}},
		{name: "tuic v4 token is not served", link: "tuic://tok@node.example.com:443", unsupported: "token"},
		{name: "tuic other congestion control is not served", link: "tuic://" + id + ":pw@node.example.com:443?congestion_control=new_reno", unsupported: "congestion-controller"},
		{name: "tuic udp over stream is not served", link: "tuic://" + id + ":pw@node.example.com:443?udp_over_stream=1", unsupported: "udp-over-stream"},
		// --- Shadowsocks: SIP002, SIP022, SIP003, and the whole-link form
		{name: "ss SIP002 plain userinfo is percent-decoded", link: "ss://aes-128-gcm:p%40ss%3Aword@node.example.com:8388#my%20node",
			want: map[string]string{"method": "aes-128-gcm", "password": "p@ss:word", "name": "my node", "server": "node.example.com", "port": "8388"}},
		{name: "ss SIP002 base64 userinfo with percent-encoded padding", link: "ss://" + url.PathEscape(base64.URLEncoding.EncodeToString([]byte("aes-256-gcm:pw1"))) + "@node.example.com:8388/#P",
			want: map[string]string{"method": "aes-256-gcm", "password": "pw1", "name": "P"}},
		{name: "ss base64 userinfo, standard alphabet and no padding", link: "ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-256-gcm:pw?>>")) + "@node.example.com:8388",
			want: map[string]string{"password": "pw?>>"}},
		{name: "ss password may hold colons in the base64 form", link: "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:a:b:c")) + "@node.example.com:8388",
			want: map[string]string{"password": "a:b:c"}},
		{name: "ss method is lower-cased", link: "ss://AES-256-GCM:pw@node.example.com:8388", want: map[string]string{"method": "aes-256-gcm"}},
		{name: "ss 2022 chacha with a plain userinfo", link: "ss://2022-blake3-chacha20-poly1305:" + strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(ssKey32) + "@[2001:db8::1]:8388/?unsupported-arguments=ignored#C",
			want: map[string]string{"method": "2022-blake3-chacha20-poly1305", "password": ssKey32, "server": "2001:db8::1", "port": "8388", "name": "C"}},
		{name: "ss legacy form, password with @ and IPv6 host", link: "ss://" + base64.RawStdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p@ss@[2001:db8::2]:443")) + "#L2",
			want: map[string]string{"password": "p@ss", "server": "2001:db8::2", "port": "443", "name": "L2"}},
		{name: "ss legacy form with a trailing slash", link: "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw@1.2.3.4:8388")) + "/#L3",
			want: map[string]string{"method": "aes-128-gcm", "server": "1.2.3.4"}},
		{name: "ss plugin without options is named alone", link: "ss://aes-256-gcm:pw@node.example.com:8388/?plugin=obfs-local", unsupported: "plugin"},
		{name: "ss plugin with an escaped semicolon", link: "ss://aes-256-gcm:pw@node.example.com:8388/?plugin=v2ray-plugin%3Bhost%3Da%5C%3Bb%3Btls", unsupported: "plugin plugin-opts"},
		{name: "ss UDP over TCP is not defined by the link documents", link: "ss://aes-256-gcm:pw@node.example.com:8388?udp-over-tcp=1", unsupported: "udp-over-tcp"},
		{name: "ss UDP over TCP off stays a plain node", link: "ss://aes-256-gcm:pw@node.example.com:8388?uot=0", want: map[string]string{"udp": "true"}},
		{name: "ss userinfo that is neither plain nor base64", link: "ss://s3cr3t-pw@node.example.com:8388", errField: "userinfo"},
		{name: "ss base64 userinfo without a password", link: "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm")) + "@node.example.com:8388", errField: "userinfo"},
		{name: "ss without a port", link: "ss://aes-256-gcm:pw@node.example.com", errField: "port"},
		{name: "ss without a host", link: "ss://aes-256-gcm:pw@:8388", errField: "server"},
		{name: "ss legacy form that is no base64", link: "ss://not*base64*at*all", errField: "link"},
		{name: "ss legacy form without an address", link: "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")), errField: "link"},
		// --- Trojan
		{name: "trojan port defaults to 443, TLS verified, password decoded", link: "trojan://p%40ss%2Fw@node.example.com#n%201",
			want: map[string]string{"port": "443", "password": "p@ss/w", "skip": "false", "name": "n 1", "sni": "", "udp": "true"}},
		{name: "trojan raw password with a percent sign is kept", link: "trojan://pw%zz@node.example.com:443", want: map[string]string{"password": "pw%zz"}},
		{name: "trojan type original is plain TCP", link: "trojan://pw@node.example.com:443?type=original&sni=s.example.org", want: map[string]string{"ws.path": "", "sni": "s.example.org"}},
		{name: "trojan ws path defaults to /", link: "trojan://pw@node.example.com:443?type=ws", want: map[string]string{"ws.path": "/", "ws.host": ""}},
		{name: "trojan security=tls with a pin and ALPN list", link: "trojan://pw@node.example.com:443?security=tls&pcs=" + goldenPin + "&alpn=h2",
			want: map[string]string{"pin": goldenPin, "alpn": "h2", "skip": "false"}},
		{name: "trojan peer names the server name", link: "trojan://pw@node.example.com:443?peer=p.example.org", want: map[string]string{"sni": "p.example.org"}},
		{name: "trojan insecure=0 stays verified", link: "trojan://pw@node.example.com:443?insecure=0", want: map[string]string{"skip": "false"}},
		{name: "trojan IPv6 host", link: "trojan://pw@[2001:db8::3]:8443?sni=s.example.org", want: map[string]string{"server": "2001:db8::3", "port": "8443"}},
		{name: "trojan Shadowsocks layer is not served", link: "trojan://pw@node.example.com:443?encryption=ss%3Baes-128-gcm%3Apw2", unsupported: "ss-opts"},
		{name: "trojan encryption=none is plain", link: "trojan://pw@node.example.com:443?encryption=none", want: map[string]string{"password": "pw"}},
		{name: "trojan h2 transport is not served", link: "trojan://pw@node.example.com:443?type=h2", unsupported: "network"},
		{name: "trojan grpc transport is not served", link: "trojan://pw@node.example.com:443?type=grpc&serviceName=g", unsupported: "network"},
		{name: "trojan Reality is not served", link: "trojan://pw@node.example.com:443?security=reality&pbk=" + goldenKey, unsupported: "reality-opts"},
		{name: "trojan ech is not served", link: "trojan://pw@node.example.com:443?ech=AAAA", unsupported: "ech-opts"},
		{name: "trojan without TLS is refused", link: "trojan://pw@node.example.com:443?security=none", errField: "security"},
		{name: "trojan plugin is refused", link: "trojan://pw@node.example.com:443?plugin=x", errField: "plugin"},
		{name: "trojan without a password", link: "trojan://node.example.com:443", errField: "password"},
		{name: "trojan port out of range", link: "trojan://pw@node.example.com:70000", errField: "port"},
		// --- AnyTLS
		{name: "anytls password only, port 443, verified", link: "anytls://letmein@node.example.com/?sni=real.example.com",
			want: map[string]string{"password": "letmein", "port": "443", "sni": "real.example.com", "skip": "false", "server": "node.example.com", "udp": "true"}},
		{name: "anytls insecure=1 with an IP as sni", link: "anytls://letmein@node.example.com/?sni=127.0.0.1&insecure=1", want: map[string]string{"sni": "127.0.0.1", "skip": "true"}},
		{name: "anytls IPv6 host and port", link: "anytls://00000000-0000-0000-0000-000000000001@[2001:db8::615]:8964/?insecure=1",
			want: map[string]string{"server": "2001:db8::615", "port": "8964", "password": "00000000-0000-0000-0000-000000000001", "skip": "true"}},
		{name: "anytls password is percent-decoded, colon kept; fragment is the name", link: "anytls://us%40er:pa%2Fss@node.example.com:8443#my%20tag%20with%20spaces",
			want: map[string]string{"password": "us@er:pa/ss", "port": "8443", "name": "my tag with spaces", "skip": "false"}},
		{name: "anytls hpkp pins the certificate, also with insecure=1", link: "anytls://pw@node.example.com:443?insecure=1&hpkp=" + goldenPin + "#Pinned",
			want: map[string]string{"pin": goldenPin, "skip": "true", "name": "Pinned"}},
		{name: "anytls a malformed hpkp is refused", link: "anytls://pw@node.example.com:443?hpkp=zz", errField: "options"},
		{name: "anytls without a fragment is named by its address", link: "anytls://pw@node.example.com:443?sni=node.example.com", want: map[string]string{"name": "node.example.com:443"}},
		{name: "trojan without a fragment is named by its address", link: "trojan://pw@node.example.com", want: map[string]string{"name": "node.example.com:443"}},
		{name: "trojan IPv6 without a fragment", link: "trojan://pw@[2001:db8::3]:8443", want: map[string]string{"name": "[2001:db8::3]:8443"}},
		{name: "ss without a fragment is named by its address", link: "ss://aes-256-gcm:pw@node.example.com:8388", want: map[string]string{"name": "node.example.com:8388"}},
		{name: "ss legacy form, unpadded, slash before the fragment", link: "ss://YWVzLTEyOC1nY206cHdAMS4yLjMuNDo0NDM/#test",
			want: map[string]string{"method": "aes-128-gcm", "password": "pw", "server": "1.2.3.4", "port": "443", "name": "test"}},
		{name: "ss legacy form, unpadded, slash before the query", link: "ss://YWVzLTEyOC1nY206cHdAMS4yLjMuNDo0NDM/?plugin=obfs-local", unsupported: "plugin"},
		{name: "anytls insecure=0 stays verified", link: "anytls://pw@node.example.com/?insecure=0", want: map[string]string{"skip": "false"}},
		{name: "anytls without auth", link: "anytls://node.example.com/?sni=a.example.org", errField: "password"},
		{name: "anytls without a host", link: "anytls://pw@:443/", errField: "server"},
		{name: "anytls bad port", link: "anytls://pw@node.example.com:0/", errField: "port"},
		// --- SOCKS5 and HTTP(S) proxies
		{name: "socks5 without credentials", link: "socks5://node.example.com:1080#S5", want: map[string]string{"user": "", "password": "", "port": "1080", "name": "S5", "tls": "false", "skip": "false", "type": "socks5"}},
		{name: "socks5 with credentials, percent-decoded", link: "socks5://us%40er:p%3Ass@node.example.com:1081", want: map[string]string{"user": "us@er", "password": "p:ss", "name": "node.example.com:1081"}},
		{name: "socks5 without a port", link: "socks5://node.example.com", errField: "port"},
		{name: "socks5 does not claim UDP", link: "socks5://node.example.com:1080", want: map[string]string{"udp": "false"}},
		{name: "socks5h and socks are SOCKS5 too", link: "socks5h://u:p@node.example.com:1080", want: map[string]string{"type": "socks5", "user": "u"}},
		{name: "socks scheme", link: "socks://node.example.com:9050", want: map[string]string{"type": "socks5", "port": "9050"}},
		{name: "socks5 IPv6 host", link: "socks5://u:p@[2001:db8::4]:1080#six", want: map[string]string{"server": "2001:db8::4", "user": "u", "name": "six"}},
		{name: "socks5 IPv6 host without a name", link: "socks5://[2001:db8::4]:1080", want: map[string]string{"name": "[2001:db8::4]:1080"}},
		{name: "socks5 base64 userinfo", link: "socks5://" + base64.StdEncoding.EncodeToString([]byte("user:pa:ss")) + "@node.example.com:1080", want: map[string]string{"user": "user", "password": "pa:ss"}},
		{name: "socks5 user name only", link: "socks5://justuser@node.example.com:1080", want: map[string]string{"user": "justuser", "password": ""}},
		{name: "socks5 empty password", link: "socks5://user:@node.example.com:1080", want: map[string]string{"user": "user", "password": ""}},
		{name: "http proxy with credentials", link: "http://user:pass@node.example.com:8080#H", want: map[string]string{"type": "http", "tls": "false", "user": "user", "password": "pass", "port": "8080", "name": "H"}},
		{name: "http URL without a port is a web page, not a proxy", link: "http://node.example.com", errField: "port"},
		{name: "https proxy: TLS on and verified", link: "https://user:pass@node.example.com:443", want: map[string]string{"type": "http", "tls": "true", "skip": "false", "port": "443", "sni": ""}},
		{name: "https proxy with sni and insecure", link: "https://node.example.com:3128?sni=front.example.org&insecure=1", want: map[string]string{"tls": "true", "sni": "front.example.org", "skip": "true", "port": "3128"}},
		{name: "https proxy IPv6 host", link: "https://u:p@[2001:db8::5]:8443", want: map[string]string{"server": "2001:db8::5", "tls": "true", "port": "8443"}},
		{name: "proxy port out of range", link: "http://node.example.com:99999", errField: "port"},
		{name: "proxy without a host", link: "socks5://u:p@:1080", errField: "server"},
	}
}

func TestGoldenShareLinks(t *testing.T) {
	table := goldenTable(t)
	if len(table) < 40 {
		t.Fatalf("the table has %d cases", len(table))
	}
	for _, g := range table {
		t.Run(g.name, func(t *testing.T) {
			d, err := ParseLink(g.link)
			if g.errField != "" {
				var pe *ParseError
				if err == nil {
					t.Fatalf("accepted; want an error naming %q", g.errField)
				}
				if !asParseError(err, &pe) || pe.Field != g.errField {
					t.Fatalf("error %v, want field %q", err, g.errField)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g.unsupported != "" {
				if got := strings.Join(d.Unsupported, " "); got != g.unsupported || d.Config != nil {
					t.Fatalf("unsupported %q (config %v), want %q", got, d.Config, g.unsupported)
				}
				return
			}
			if len(d.Unsupported) != 0 || d.Config == nil {
				t.Fatalf("not served: %v", d.Unsupported)
			}
			got := view(d)
			for k, want := range g.want {
				if got[k] != want {
					t.Errorf("%s = %q, want %q", k, got[k], want)
				}
			}
		})
	}
}

func asParseError(err error, target **ParseError) bool {
	pe, ok := err.(*ParseError)
	if ok {
		*target = pe
	}
	return ok
}

// A Clash entry that has UDP on without asking for XUDP is a TCP-only VMess node, not an unsupported one.
func TestVMessUDPWithoutXUDPIsTCPOnly(t *testing.T) {
	doc := `
proxies:
  - {name: a, type: vmess, server: a.example.com, port: 443, uuid: ` + uuid + `, cipher: auto, udp: true}
  - {name: b, type: vmess, server: b.example.com, port: 443, uuid: ` + uuid + `, cipher: auto, udp: true, xudp: true}
  - {name: c, type: vmess, server: c.example.com, port: 443, uuid: ` + uuid + `, cipher: auto, udp: true, packet-addr: true}
`
	res, err := ParseClash([]byte(doc))
	if err != nil || len(res.Nodes) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	a, b, c := res.Nodes[0], res.Nodes[1], res.Nodes[2]
	if !a.Supported() || a.UDP || a.Config.(vmess.Config).UDP {
		t.Errorf("a: supported %v, UDP %v", a.Supported(), a.UDP)
	}
	if !b.Supported() || !b.UDP || !b.Config.(vmess.Config).UDP {
		t.Errorf("b: supported %v, UDP %v", b.Supported(), b.UDP)
	}
	if c.Supported() || strings.Join(c.Unsupported, " ") != "packet-encoding" {
		t.Errorf("c: %v", c.Unsupported)
	}
}

func TestKebab(t *testing.T) {
	for in, want := range map[string]string{
		"xPaddingBytes": "x-padding-bytes", "uplinkHTTPMethod": "uplink-http-method", "noGRPCHeader": "no-grpc-header",
		"scMinPostsIntervalMs": "sc-min-posts-interval-ms", "downloadSettings": "download-settings", "mode": "mode",
	} {
		if got := kebab(in); got != want {
			t.Errorf("kebab(%q) = %q, want %q", in, got, want)
		}
	}
}

// A subscription drops nodes without a name, so a link without a fragment must be named by its address.
func TestLinksWithoutFragmentSurviveASubscription(t *testing.T) {
	body := strings.Join([]string{
		"anytls://pw@a.example.com:443?sni=a.example.com",
		"trojan://pw@b.example.com:443",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@c.example.com:8388",
		"ss://YWVzLTEyOC1nY206cHdAMS4yLjMuNDo0NDM/#legacy",
	}, "\n")
	res, err := ParseSubscription([]byte(body))
	if err != nil || len(res.Nodes) != 4 || res.Skipped != 0 {
		t.Fatalf("%d nodes, %d skipped, err %v", len(res.Nodes), res.Skipped, err)
	}
	for i, want := range []string{"a.example.com:443", "b.example.com:443", "c.example.com:8388", "legacy"} {
		if res.Nodes[i].Name != want {
			t.Errorf("node %d is named %q, want %q", i, res.Nodes[i].Name, want)
		}
	}
}
