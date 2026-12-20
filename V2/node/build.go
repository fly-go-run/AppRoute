package node

import (
	"encoding/base64"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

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

// names collects the options of a node that no V2 outbound implements, in the order the checks are written.
type names []string

func (n *names) add(cond bool, name string) {
	if cond {
		*n = append(*n, name)
	}
}

func (n names) list() []string {
	var out []string
	for _, x := range n {
		if len(out) == 0 || out[len(out)-1] != x {
			out = append(out, x)
		}
	}
	return out
}

// knownFingerprints are the client fingerprints every TLS-based outbound knows under the same name.
var knownFingerprints = map[string]bool{"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true, "edge": true, "360": true, "qq": true, "random": true}

// fingerprint says the client fingerprint is one V2 does not know (an empty one and "none" mean the library's hello).
func badFingerprint(fp string) bool {
	fp = lower(fp)
	return fp != "" && fp != "none" && !knownFingerprints[fp]
}

// otherTypes are the node types other clients know and V2 does not serve; a source that lists one gets it back as
// unsupported, any other word is not a node type at all.
var otherTypes = map[string]bool{
	"hysteria": true, "ssr": true, "snell": true, "wireguard": true, "shadowquic": true, "gost-relay": true, "ssh": true,
	"mieru": true, "sudoku": true, "masque": true, "trusttunnel": true, "openvpn": true, "tailscale": true,
	"zerotier": true, "easytier": true, "shadowtls": true, "tor": true,
}

// fromFields turns one Clash-schema entry into a Def.
func fromFields(raw map[string]any) (Def, error) {
	f := newFields(raw)
	typ, _ := raw["type"].(string) // the key `type` exactly: a file that spells it otherwise has no type
	d := Def{Fields: raw, Type: typ, Name: f.str("name"), Server: f.str("server"), Port: f.integer("port")}
	d.Dial = DialOptions{
		TFO: f.boolean("tfo"), MPTCP: f.boolean("mptcp"), Interface: f.str("interface-name"),
		RoutingMark: f.integer("routing-mark"), IPVersion: ipVersion(f.str("ip-version")),
	}
	d.DialerProxy = f.str("dialer-proxy")
	if err := f.firstErr(); err != nil {
		return Def{}, err
	}
	var err error
	switch typ {
	case TypeVLess:
		err = buildVless(f, &d)
	case TypeVMess:
		err = buildVMess(f, &d)
	case TypeTrojan:
		err = buildTrojan(f, &d)
	case TypeShadowsocks:
		err = buildShadowsocks(f, &d)
	case TypeHysteria2:
		err = buildHysteria2(f, &d)
	case TypeTUIC:
		err = buildTUIC(f, &d)
	case TypeAnyTLS:
		err = buildAnyTLS(f, &d)
	case TypeSocks5:
		err = buildSocks5(f, &d)
	case TypeHTTP:
		err = buildHTTP(f, &d)
	default:
		if !otherTypes[typ] {
			return Def{}, bad("type", "not a node type")
		}
		d.Unsupported = []string{"type"}
		return d, nil
	}
	if err == nil {
		err = f.firstErr()
	}
	if err != nil {
		return Def{}, err
	}
	if err := d.finish(); err != nil {
		return Def{}, err
	}
	return d, nil
}

func ipVersion(s string) string {
	switch s = lower(s); s {
	case "", "dual":
		return s
	case "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer":
		return s
	}
	return "dual" // an unknown word is the default, as the file's other readers take it
}

// port checks the node's port; hysteria2 may give hop ports instead.
func (d *Def) checkPort(allowZero bool) error {
	if d.Port >= 1 && d.Port <= 65535 || allowZero && d.Port == 0 {
		return nil
	}
	return bad("port", "out of range")
}

func (d *Def) checkServer() error {
	if d.Server == "" {
		return bad("server", "missing")
	}
	return nil
}

// --- WebSocket and XHTTP ---

type wsOptions struct {
	Path                string
	Headers             map[string]string
	MaxEarlyData        int
	EarlyDataHeader     string
	HTTPUpgrade         bool
	HTTPUpgradeFastOpen bool
}

// xhttpKnownKeys are the xhttp-opts keys V2 reads, plus the ones that are no business of a client (the server's own
// settings) and the two that are listed as unsupported by name. Any other key that holds a value changes what the
// server expects and is listed too.
var xhttpKnownKeys = map[string]bool{
	"host": true, "path": true, "mode": true, "headers": true, "no-grpc-header": true,
	"x-padding-bytes": true, "x-padding-obfs-mode": true, "x-padding-key": true, "x-padding-header": true,
	"x-padding-placement": true, "x-padding-method": true, "uplink-http-method": true,
	"session-placement": true, "session-key": true, "session-table": true, "session-length": true,
	"seq-placement": true, "seq-key": true, "uplink-data-placement": true, "uplink-data-key": true, "uplink-chunk-size": true,
	"sc-max-each-post-bytes": true, "sc-min-posts-interval-ms": true,
	"reuse-settings": true, "download-settings": true,
	"no-sse-header": true, "sc-max-buffered-posts": true, "sc-stream-up-server-secs": true,
}

// xhttpOptionName is how an unknown xhttp-opts key is named in the unsupported list: its own name when that is a plain
// kebab-case word, else the section.
func xhttpOptionName(key string) string {
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') || len(key) > 40 {
			return "xhttp-opts"
		}
	}
	return "xhttp-opts." + key
}

func readWS(f *fields) wsOptions {
	o := f.sub("ws-opts")
	return wsOptions{
		Path: o.str("path"), Headers: o.strMap("headers"), MaxEarlyData: o.integer("max-early-data"),
		EarlyDataHeader: o.str("early-data-header-name"), HTTPUpgrade: o.boolean("v2ray-http-upgrade"),
		HTTPUpgradeFastOpen: o.boolean("v2ray-http-upgrade-fast-open"),
	}
}

// unsupported lists the ws-opts options V2's WebSocket does not carry: the HTTP upgrade (no WebSocket frames at all)
// and early data without a header to carry it (the old form that appends it to the path).
func (o wsOptions) unsupported(n *names) {
	n.add(o.HTTPUpgrade || o.HTTPUpgradeFastOpen, "v2ray-http-upgrade")
	n.add(o.MaxEarlyData < 0, "max-early-data")
	n.add(o.MaxEarlyData > 0 && o.EarlyDataHeader == "" && !pathHasEarlyData(o.Path), "early-data-header-name")
}

// pathHasEarlyData says the path carries "?ed=N", the way Xray and V2Ray clients name the early data size.
func pathHasEarlyData(path string) bool {
	u, err := url.Parse(path)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(u.Query().Get("ed"))
	return err == nil && n > 0
}

func (o wsOptions) transport() *transport.WebSocket {
	return &transport.WebSocket{Path: o.Path, Headers: o.Headers, MaxEarlyData: o.MaxEarlyData, EarlyDataHeader: o.EarlyDataHeader}
}

// wsServerName is the TLS server name of a WebSocket node that names none: the Host header it sends.
func wsServerName(serverName string, headers map[string]string) string {
	if serverName != "" {
		return serverName
	}
	for k, v := range headers {
		if strings.EqualFold(k, "host") {
			return v
		}
	}
	return ""
}

// --- VLESS ---

func buildVless(f *fields, d *Def) error {
	network, flow, tlsOn := f.str("network"), f.str("flow"), f.boolean("tls")
	alpn := f.strs("alpn")
	d.UDP = f.boolean("udp")
	packetAddr, packetEncoding := f.boolean("packet-addr"), f.str("packet-encoding")
	encryption := f.str("encryption")
	reality := f.sub("reality-opts")
	pub, sid, mlkem := reality.str("public-key"), reality.str("short-id"), reality.optBool("support-x25519mlkem768")
	fp := f.str("client-fingerprint")
	ws := readWS(f)
	x := f.sub("xhttp-opts")

	var n names
	n.add(network != "" && network != "tcp" && network != "ws" && network != "xhttp", "network")
	switch network {
	case "ws":
		ws.unsupported(&n)
		n.add(flow != "", "flow") // Vision needs the TLS connection itself
	case "xhttp":
		n.add(flow != "", "flow")
		n.add(x.has("reuse-settings"), "reuse-settings")
		n.add(x.has("download-settings"), "download-settings")
		n.add(slices.Contains(alpn, "h3"), "alpn") // HTTP/3
		for _, k := range x.unknown(xhttpKnownKeys) {
			n.add(true, xhttpOptionName(k))
		}
	}
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.set("shadow-tls-opts"), "shadow-tls-opts")
	n.add(f.set("restls-opts"), "restls-opts")
	n.add(f.set("jls-opts"), "jls-opts")
	n.add(encryption != "" && encryption != "none", "encryption")
	n.add(flow != "" && (flow != vless.FlowVision || !tlsOn), "flow")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate")
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.boolean("disable-sni"), "disable-sni")
	n.add(smuxOn(f), "smux")
	// UDP framed as a packet-address stream is another client's own format; V2 speaks XUDP, which is what a node asks
	// for unless it names the other.
	n.add(packetAddr, "packet-addr")
	n.add(packetEncoding == "packetaddr" || packetEncoding == "packet", "packet-encoding")
	n.add(pub != "" && !tlsOn, "reality-opts")
	n.add(reality.str("mldsa65-verify") != "", "mldsa65-verify") // the server's post-quantum signature check
	n.add(network == "ws" && pub != "", "reality-opts")
	n.add(badFingerprint(fp), "client-fingerprint")
	// Reality is built on uTLS and cannot do without a fingerprint.
	n.add(pub != "" && (fp == "" || lower(fp) == "none"), "client-fingerprint")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	// A Reality key that is no key is refused even on a node V2 does not serve: no client could use it.
	if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(pub, "=")); pub != "" && (err != nil || len(raw) != 32) {
		return bad("reality-opts.public-key", "invalid")
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}

	cfg := vless.Config{
		Server: d.Server, Port: uint16(d.Port), UUID: f.str("uuid"), Flow: flow, ServerName: f.str("servername"),
		Fingerprint: fp, SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"),
	}
	switch {
	case pub != "":
		cfg.Security = vless.SecurityReality
		cfg.RealityPublicKey, cfg.RealityShortID = pub, sid
		switch {
		case mlkem == nil:
			cfg.KeyExchange = vless.KeyExchangeAuto
		case *mlkem:
			cfg.KeyExchange = vless.KeyExchangeKeep
		default:
			cfg.KeyExchange = vless.KeyExchangeRemove
		}
	case tlsOn:
		cfg.Security = vless.SecurityTLS
		cfg.ALPN = alpn
	}
	switch network {
	case "ws":
		cfg.WebSocket = ws.transport()
		cfg.ServerName = wsServerName(cfg.ServerName, ws.Headers)
	case "xhttp":
		cfg.XHTTP = &transport.XHTTP{
			Host: x.str("host"), Path: x.str("path"), Mode: x.str("mode"), Headers: x.strMap("headers"), NoGRPCHeader: x.boolean("no-grpc-header"),
			XPaddingBytes: x.str("x-padding-bytes"), XPaddingObfsMode: x.boolean("x-padding-obfs-mode"), XPaddingKey: x.str("x-padding-key"),
			XPaddingHeader: x.str("x-padding-header"), XPaddingPlacement: x.str("x-padding-placement"), XPaddingMethod: x.str("x-padding-method"),
			UplinkHTTPMethod: x.str("uplink-http-method"), SessionPlacement: x.str("session-placement"), SessionKey: x.str("session-key"),
			SessionTable: x.str("session-table"), SessionLength: x.str("session-length"), SeqPlacement: x.str("seq-placement"), SeqKey: x.str("seq-key"),
			UplinkDataPlacement: x.str("uplink-data-placement"), UplinkDataKey: x.str("uplink-data-key"), UplinkChunkSize: x.str("uplink-chunk-size"),
			ScMaxEachPostBytes: x.str("sc-max-each-post-bytes"), ScMinPostsIntervalMs: x.str("sc-min-posts-interval-ms"),
		}
	}
	d.Config = cfg
	return nil
}

// --- VMess ---

func buildVMess(f *fields, d *Def) error {
	network, cipher, tlsOn := f.str("network"), f.str("cipher"), f.boolean("tls")
	d.UDP = f.boolean("udp")
	alterID := f.integer("alterid")
	fp := f.str("client-fingerprint")
	packetAddr, packetEncoding, xudp := f.boolean("packet-addr"), f.str("packet-encoding"), f.boolean("xudp")
	ws := readWS(f)

	var n names
	n.add(alterID != 0, "alterId")
	switch lower(cipher) {
	case "", "auto", "aes-128-gcm", "chacha20-poly1305":
	default:
		n.add(true, "cipher")
	}
	n.add(network != "" && network != "tcp" && network != "ws", "network")
	if network == "ws" {
		ws.unsupported(&n)
	}
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.set("shadow-tls-opts"), "shadow-tls-opts")
	n.add(f.set("restls-opts"), "restls-opts")
	n.add(f.set("jls-opts"), "jls-opts")
	n.add(f.sub("reality-opts").str("public-key") != "", "reality-opts")
	n.add(f.set("tlsmirror-opts"), "tlsmirror-opts")
	n.add(f.set("mekya-opts"), "mekya-opts")
	n.add(f.set("mkcp-opts"), "mkcp-opts")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate")
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.boolean("disable-sni"), "disable-sni")
	n.add(smuxOn(f), "smux")
	n.add(badFingerprint(fp), "client-fingerprint")
	// V2 carries VMess UDP as XUDP only. A node with UDP on that does not ask for XUDP (common in Clash files) is a
	// TCP-only node: its server may not speak XUDP, so no UDP is sent to it; its info shows UDP off. Another packet
	// framing is a different protocol and stays unsupported.
	xudp = xudp || packetEncoding == "xudp"
	other := packetAddr || packetEncoding == "packetaddr" || packetEncoding == "packet"
	n.add(other, "packet-encoding")
	if d.UDP && !xudp && !other {
		d.UDP = false
	}
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}

	cfg := vmess.Config{
		Server: d.Server, Port: uint16(d.Port), UUID: f.str("uuid"), Security: cipher,
		GlobalPadding: f.boolean("global-padding"), AuthenticatedLength: f.boolean("authenticated-length"), UDP: d.UDP,
		TLS: tlsOn, ServerName: f.str("servername"), Fingerprint: fp, SkipVerify: f.boolean("skip-cert-verify"),
		PinSHA256: f.str("fingerprint"), ALPN: f.strs("alpn"),
	}
	if network == "ws" {
		cfg.WebSocket = ws.transport()
		cfg.ServerName = wsServerName(cfg.ServerName, ws.Headers)
	}
	d.Config = cfg
	return nil
}

func smuxOn(f *fields) bool {
	if !f.has("smux") {
		return false
	}
	return f.sub("smux").boolean("enabled")
}

// --- Trojan ---

func buildTrojan(f *fields, d *Def) error {
	network, fp := f.str("network"), f.str("client-fingerprint")
	d.UDP = f.boolean("udp")
	ws := readWS(f)

	var n names
	n.add(network != "" && network != "tcp" && network != "ws", "network")
	if network == "ws" {
		ws.unsupported(&n)
	}
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.set("shadow-tls-opts"), "shadow-tls-opts")
	n.add(f.set("restls-opts"), "restls-opts")
	n.add(f.set("jls-opts"), "jls-opts")
	n.add(f.sub("reality-opts").str("public-key") != "", "reality-opts")
	n.add(f.sub("ss-opts").boolean("enabled"), "ss-opts")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate") // a client certificate here, not a trust anchor
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.boolean("disable-sni"), "disable-sni")
	n.add(smuxOn(f), "smux")
	n.add(badFingerprint(fp), "client-fingerprint")
	alpn := f.strs("alpn")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}

	if alpn == nil { // the protocol's default when the node names none
		alpn = []string{"h2", "http/1.1"}
	}
	cfg := trojan.Config{
		Server: d.Server, Port: uint16(d.Port), Password: f.str("password"), UDP: d.UDP,
		ServerName: f.str("sni"), Fingerprint: fp, SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"), ALPN: alpn,
	}
	if network == "ws" {
		cfg.WebSocket = ws.transport()
	}
	d.Config = cfg
	return nil
}

// --- Shadowsocks ---

func buildShadowsocks(f *fields, d *Def) error {
	cipher := f.str("cipher")
	d.UDP = f.boolean("udp")
	var n names
	n.add(f.str("plugin") != "", "plugin")
	n.add(f.size("plugin-opts") > 0, "plugin-opts")
	n.add(f.boolean("udp-over-tcp"), "udp-over-tcp")
	n.add(smuxOn(f), "smux")
	switch lower(cipher) {
	case shadowsocks.AES128GCM, shadowsocks.AES256GCM, shadowsocks.ChaCha20Poly1305, shadowsocks.XChaCha20Poly1305,
		shadowsocks.Blake3AES128GCM, shadowsocks.Blake3AES256GCM, shadowsocks.Blake3ChaCha20Poly1305:
	default:
		n.add(true, "cipher")
	}
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}
	d.Config = shadowsocks.Config{Server: d.Server, Port: uint16(d.Port), Method: cipher, Password: f.str("password"), UDP: d.UDP}
	return nil
}

// --- Hysteria 2 ---

func buildHysteria2(f *fields, d *Def) error {
	d.UDP = true
	obfs, alpn := f.str("obfs"), f.strs("alpn")
	var n names
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.sub("realm-opts").boolean("enable"), "realm-opts")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate")
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.boolean("disable-sni"), "disable-sni")
	n.add(f.integer("cwnd") != 0, "cwnd")
	n.add(f.str("bbr-profile") != "", "bbr-profile")
	n.add(f.integer("udp-mtu") != 0, "udp-mtu")
	// V2's session is shared and set up without the dial's cancellation: an entry that takes the connection and never
	// answers would turn that into a handshake nothing can abort.
	n.add(d.DialerProxy != "", "dialer-proxy")
	n.add(obfs != "" && obfs != "salamander", "obfs") // gecko is another client's
	// The upstream client always speaks h3; any other list would change what the server sees.
	n.add(alpn != nil && !(len(alpn) == 1 && alpn[0] == "h3"), "alpn")
	ports, hop := f.str("ports"), f.str("hop-interval")
	up, down := f.str("up"), f.str("down")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if d.Port < 0 || d.Port > 65535 {
		return bad("port", "out of range")
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}

	d.Dial.TFO, d.Dial.MPTCP = false, false // a QUIC node has neither
	cfg := V2O.Hysteria2Config{
		Server: d.Server, Port: uint16(d.Port), Password: f.str("password"), ServerName: f.str("sni"),
		SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"), Obfs: obfs, ObfsPassword: f.str("obfs-password"),
		InitialStreamWindow: uint64(f.integer("initial-stream-receive-window")), MaxStreamWindow: uint64(f.integer("max-stream-receive-window")),
		InitialConnWindow: uint64(f.integer("initial-connection-receive-window")), MaxConnWindow: uint64(f.integer("max-connection-receive-window")),
		HandshakeTimeout: time.Duration(f.integer("handshake-timeout")) * time.Second,
	}
	var err error
	if cfg.Ports, err = V2O.ParsePortList(ports); err != nil {
		return bad("ports", "invalid")
	}
	if cfg.HopMin, cfg.HopMax, err = V2O.ParseHopInterval(hop); err != nil {
		return bad("hop-interval", "invalid")
	}
	if cfg.UpBps, err = V2O.ParseBandwidth(up); err != nil {
		return bad("up", "invalid")
	}
	if cfg.DownBps, err = V2O.ParseBandwidth(down); err != nil {
		return bad("down", "invalid")
	}
	d.Config = cfg
	return nil
}

// --- TUIC ---

func buildTUIC(f *fields, d *Def) error {
	d.UDP = true
	congestion, profile := f.str("congestion-controller"), f.str("bbr-profile")
	var n names
	n.add(f.str("token") != "", "token") // TUIC v4
	n.add(f.boolean("udp-over-stream"), "udp-over-stream")
	n.add(f.integer("udp-over-stream-version") != 0, "udp-over-stream-version")
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate")
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.integer("cwnd") != 0, "cwnd")
	// V2 has cubic (the QUIC library's) and BBR with its three profiles; other controllers stay unsupported. An
	// unknown profile does too.
	n.add(congestion != "" && congestion != "cubic" && congestion != "bbr", "congestion-controller")
	n.add(profile != "" && profile != "conservative" && profile != "standard" && profile != "aggressive", "bbr-profile")
	// The session is shared and set up without the dial's cancellation, and the UDP socket cannot ride a chain entry.
	n.add(d.DialerProxy != "", "dialer-proxy")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}

	// The connection to a TUIC server takes its fast open from `fast-open`, not `tfo`, and has no MPTCP.
	d.Dial.TFO, d.Dial.MPTCP = f.boolean("fast-open"), false
	cfg := tuic.Config{
		Server: d.Server, Port: uint16(d.Port), IP: f.str("ip"), Password: f.str("password"), ServerName: f.str("sni"),
		DisableSNI: f.boolean("disable-sni"), SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"),
		ALPN: f.strs("alpn"), ReduceRTT: f.boolean("reduce-rtt"), UDPMode: f.str("udp-relay-mode"), Congestion: congestion, BBRProfile: profile,
		Heartbeat: time.Duration(f.integer("heartbeat-interval")) * time.Millisecond, MaxOpenStreams: f.integer("max-open-streams"),
		MaxUDPPacket: f.integer("max-udp-relay-packet-size"), MaxDatagramFrame: f.integer("max-datagram-frame-size"),
		RecvWindowConn: f.integer("recv-window-conn"), RecvWindow: f.integer("recv-window"), DisableMTUDiscovery: f.boolean("disable-mtu-discovery"),
	}
	if cfg.MaxOpenStreams == 100 {
		cfg.MaxOpenStreams = 90 // the server's limit is usually 100: leave room
	}
	var ok bool
	if cfg.UUID, ok = parseUUID(f.str("uuid")); !ok {
		return bad("uuid", "invalid")
	}
	switch cfg.UDPMode {
	case "", "native", "quic":
	default:
		cfg.UDPMode = "" // any other word is the default mode: the node is not ours to refuse
	}
	d.Config = cfg
	return nil
}

// parseUUID reads the canonical 8-4-4-4-12 form.
func parseUUID(s string) ([16]byte, bool) {
	var u [16]byte
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return u, false
	}
	s = strings.ReplaceAll(s, "-", "")
	for i := 0; i < 16; i++ {
		hi, ok1 := unhex(s[2*i])
		lo, ok2 := unhex(s[2*i+1])
		if !ok1 || !ok2 {
			return u, false
		}
		u[i] = hi<<4 | lo
	}
	return u, true
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// --- AnyTLS ---

func buildAnyTLS(f *fields, d *Def) error {
	d.UDP = f.boolean("udp")
	fp := f.str("client-fingerprint")
	var n names
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.set("shadow-tls-opts"), "shadow-tls-opts")
	n.add(f.set("restls-opts"), "restls-opts")
	n.add(f.set("jls-opts"), "jls-opts")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate") // a client certificate here, not a trust anchor
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.boolean("disable-sni"), "disable-sni")
	n.add(badFingerprint(fp), "client-fingerprint")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}
	d.Config = anytls.Config{
		Server: d.Server, Port: uint16(d.Port), Password: f.str("password"), ServerName: f.str("sni"), Fingerprint: fp,
		SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"), ALPN: f.strs("alpn"), UDP: d.UDP,
		ClientName:        f.str("client-metadata"),
		IdleCheckInterval: time.Duration(f.integer("idle-session-check-interval")) * time.Second,
		IdleTimeout:       time.Duration(f.integer("idle-session-timeout")) * time.Second,
		MinIdleSessions:   f.integer("min-idle-session"), DisableReuse: f.boolean("disable-reuse"),
	}
	return nil
}

// --- SOCKS5 and HTTP ---

func buildSocks5(f *fields, d *Def) error {
	d.UDP = f.boolean("udp")
	var n names
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate") // a client certificate here, not a trust anchor
	n.add(f.str("private-key") != "", "private-key")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}
	d.Config = socks5.Config{
		Server: d.Server, Port: uint16(d.Port), Username: f.str("username"), Password: f.str("password"), TLS: f.boolean("tls"),
		SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"), UDP: d.UDP,
	}
	return nil
}

func buildHTTP(f *fields, d *Def) error {
	var n names
	// The CONNECT client uses standard TLS with no application protocol negotiation.
	n.add(f.set("ech-opts"), "ech-opts")
	n.add(f.set("client-fingerprint") && lower(f.str("client-fingerprint")) != "none", "client-fingerprint")
	n.add(f.set("alpn"), "alpn")
	n.add(f.set("reality-opts"), "reality-opts")
	n.add(f.str("name-cert-verify") != "", "name-cert-verify")
	n.add(f.str("certificate") != "", "certificate") // a client certificate here, not a trust anchor
	n.add(f.str("private-key") != "", "private-key")
	n.add(f.boolean("disable-sni"), "disable-sni")
	if err := f.firstErr(); err != nil {
		return err
	}
	if err := d.checkServer(); err != nil {
		return err
	}
	if err := d.checkPort(false); err != nil {
		return err
	}
	if d.Unsupported = n.list(); len(d.Unsupported) > 0 {
		return nil
	}
	d.Config = httpproxy.Config{
		Server: d.Server, Port: uint16(d.Port), Username: f.str("username"), Password: f.str("password"), Headers: f.strMap("headers"),
		TLS: f.boolean("tls"), ServerName: f.str("sni"), SkipVerify: f.boolean("skip-cert-verify"), PinSHA256: f.str("fingerprint"),
	}
	return nil
}
