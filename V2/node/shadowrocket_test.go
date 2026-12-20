package node

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/socks5"
	"github.com/fly-go-run/AppRoute/V2/outbound/vmess"
)

// Fake credentials only: documentation IPs, made-up UUID and key.
const (
	srUUID = "33333333-3333-3333-3333-333333333333"
	srKey  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
)

func srLink(query string) string {
	userinfo := base64.StdEncoding.EncodeToString([]byte("none:" + srUUID + "@192.0.2.10:443"))
	return "vless://" + userinfo + "?" + query
}

// reasonOf is the reason normalizeVless refused a line for, "" when it accepted it.
func reasonOf(t *testing.T, line string) string {
	t.Helper()
	_, err := normalizeVless(line)
	if err == nil {
		return ""
	}
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("not a ParseError: %v", err)
	}
	return pe.Reason
}

func TestStandardXrayLinksAreUnchanged(t *testing.T) {
	line := "vless://" + srUUID + "@192.0.2.10:443?encryption=none&security=reality&type=tcp&sni=www.example.com&pbk=" + srKey + "&sid=ab12&fp=chrome&flow=xtls-rprx-vision#Std"
	if got, err := normalizeVless(line); got != line || err != nil {
		t.Errorf("standard link changed: %q %v", got, err)
	}
	for _, other := range []string{"ss://YWVzLTI1Ni1nY206c2VjcmV0cHc@192.0.2.11:8388#x", "trojan://pw@192.0.2.12:443#x", "not a link"} {
		if got, err := normalizeVless(other); got != other || err != nil {
			t.Errorf("%q changed: %q %v", other, got, err)
		}
	}
}

func TestShadowrocketAndSecurityRejections(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		reason string
	}{
		{"legacy xtls", srLink("tls=1&xtls=1&pbk=" + srKey + "&sid=ab12"), reasonLegacyXTLS},
		{"obfs grpc", srLink("tls=1&obfs=grpc"), reasonTransport},
		{"obfs h2", srLink("tls=1&obfs=h2"), reasonTransport},
		{"obfs unknown", srLink("tls=1&obfs=banana"), reasonTransport},
		{"json obfsParam", srLink("tls=1&obfs=websocket&obfsParam=%7B%22Host%22%3A%22x%22%7D"), reasonTransport},
		{"security none vs tls=1", srLink("security=none&tls=1&peer=www.example.com"), reasonConflict},
		{"security tls vs tls=0", srLink("security=tls&tls=0"), reasonConflict},
		{"peer vs sni", srLink("tls=1&peer=a.example.com&sni=b.example.com"), reasonConflict},
		{"fingerprint vs fp", srLink("tls=1&fingerprint=chrome&fp=firefox"), reasonConflict},
		{"vision without tls", srLink("tls=0&xtls=2"), reasonFlow},
		{"xtls vs other flow", srLink("tls=1&xtls=2&flow=xtls-rprx-direct"), reasonConflict},
		{"ws vs type grpc", srLink("tls=1&obfs=websocket&type=grpc"), reasonConflict},
		{"bad tls value", srLink("tls=maybe"), reasonMalformed},
		{"allowInsecure", srLink("tls=1&allowInsecure=1"), reasonInsecureCertCheck},
		{"standard security xtls", "vless://" + srUUID + "@192.0.2.10:443?security=xtls&flow=xtls-rprx-vision", reasonSecurity},
		{"standard type kcp", "vless://" + srUUID + "@192.0.2.10:443?security=tls&type=kcp", reasonTransport},
	}
	for _, c := range cases {
		if got := reasonOf(t, c.line); got != c.reason {
			t.Errorf("%s: reason %q, want %q", c.name, got, c.reason)
		}
		if _, err := ParseLink(c.line); err == nil {
			t.Errorf("%s: ParseLink built a node", c.name)
		}
	}
	// Other encryption methods are not VLESS.
	other := "vless://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:"+srUUID+"@192.0.2.10:443")) + "?tls=1"
	if got := reasonOf(t, other); got != reasonEncryption {
		t.Errorf("method: reason %q", got)
	}
}

func TestBadEarlyDataIsRejected(t *testing.T) {
	const host = "leak-canary.example.com"
	std := "vless://" + srUUID + "@" + host + ":443?security=tls&type=ws&path=%2Fws&ed=bad#Std-WS"
	userinfo := base64.StdEncoding.EncodeToString([]byte("none:" + srUUID + "@" + host + ":443"))
	sr := "vless://" + userinfo + "?tls=1&peer=www.example.com&obfs=websocket&path=%2Fws&ed=bad&remarks=SR-WS&sid=" + srKey
	for name, line := range map[string]string{"standard": std, "shadowrocket": sr} {
		if got := reasonOf(t, line); got != reasonMalformed {
			t.Errorf("%s: reason %q", name, got)
		}
	}
	// A valid integer is fine.
	if got := reasonOf(t, "vless://"+srUUID+"@192.0.2.10:443?security=tls&type=ws&path=%2Fws&ed=2048#Ed"); got != "" {
		t.Errorf("a valid ed was refused: %q", got)
	}
}

func TestRealityOnlyWithTransportsThatUseIt(t *testing.T) {
	const sec = "&sni=www.example.com&pbk=" + srKey + "&sid=ab12&fp=chrome"
	base := "vless://" + srUUID + "@192.0.2.10:443?security=reality" + sec
	rejected := map[string]string{
		"reality + ws":                base + "&type=ws&path=%2Fws",
		"reality + httpupgrade":       base + "&type=httpupgrade&path=%2Fu",
		"tls + httpupgrade":           "vless://" + srUUID + "@192.0.2.10:443?security=tls&type=httpupgrade",
		"shadowrocket reality + ws":   srLink("tls=1&peer=www.example.com&pbk=" + srKey + "&sid=ab12&obfs=websocket&path=%2Fws"),
		"shadowrocket reality + type": srLink("tls=1&peer=www.example.com&pbk=" + srKey + "&sid=ab12&type=ws"),
	}
	for name, line := range rejected {
		if reasonOf(t, line) == "" {
			t.Errorf("%s: not rejected", name)
		}
	}
	if got := reasonOf(t, base+"&type=ws"); got != reasonRealityTransport {
		t.Errorf("reality + ws reason %q", got)
	}
	// Transports that Reality goes with are accepted.
	for name, line := range map[string]string{
		"tcp":   base + "&type=tcp",
		"grpc":  base + "&type=grpc&serviceName=svc",
		"xhttp": base + "&type=xhttp&path=%2Fx",
		"h2":    base + "&type=http&path=%2Fh",
	} {
		if got := reasonOf(t, line); got != "" {
			t.Errorf("%s: refused with %q", name, got)
		}
	}
}

func TestShadowrocketVMessLinks(t *testing.T) {
	// Standard Shadowrocket VMess with WebSocket + TLS + peer + remarks.
	body := base64.StdEncoding.EncodeToString([]byte("auto:" + srUUID + "@192.0.2.20:443"))
	d := mustLink(t, "vmess://"+body+"?remarks=SR%20VMess&obfs=websocket&path=%2Fws&obfsParam=ws.example.com&tls=1&peer=sni.example.com&fingerprint=chrome&alterId=0")
	cfg, ok := d.Config.(vmess.Config)
	if !ok || d.Name != "SR VMess" || d.Server != "192.0.2.20" || d.Port != 443 || !d.UDP {
		t.Fatalf("got %+v", d)
	}
	if !cfg.TLS || cfg.ServerName != "sni.example.com" || cfg.Fingerprint != "chrome" || cfg.WebSocket == nil || cfg.WebSocket.Path != "/ws" || cfg.WebSocket.Headers["Host"] != "ws.example.com" {
		t.Fatalf("cfg %+v", cfg)
	}

	// JSON Host obfsParam is accepted when only Host is set.
	d2 := mustLink(t, "vmess://"+body+"?remarks=JSONHost&obfs=websocket&path=%2Fchat&obfsParam=%7B%22Host%22%3A%22cdn.example.com%22%7D&tls=1")
	cfg2, ok := d2.Config.(vmess.Config)
	if !ok || cfg2.WebSocket == nil || cfg2.WebSocket.Headers["Host"] != "cdn.example.com" || cfg2.ServerName != "cdn.example.com" {
		t.Fatalf("json host cfg %+v", d2)
	}

	// Fragment takes precedence over remarks; plain TCP without TLS works; IPv6 host works.
	v6 := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:" + srUUID + "@[2001:db8::2]:8443"))
	d3 := mustLink(t, "vmess://"+v6+"?remarks=Ignored&udp=0#FragName")
	cfg3, ok := d3.Config.(vmess.Config)
	if !ok || d3.Name != "FragName" || d3.Server != "2001:db8::2" || d3.Port != 8443 || cfg3.TLS || d3.UDP || cfg3.Security != "aes-128-gcm" {
		t.Fatalf("v6 cfg %+v", d3)
	}

	// Non-zero alterId and unsupported obfs are reported in Unsupported instead of silently dropped.
	dAid := mustLink(t, "vmess://"+body+"?remarks=Old&alterId=64")
	if dAid.Supported() || strings.Join(dAid.Unsupported, " ") != "alterId" {
		t.Errorf("alterId: %+v", dAid)
	}
	dHTTP := mustLink(t, "vmess://"+body+"?remarks=HTTP&obfs=http")
	if dHTTP.Supported() || strings.Join(dHTTP.Unsupported, " ") != "network" {
		t.Errorf("obfs=http: %+v", dHTTP)
	}

	// Conflicting or invalid params are rejected without leaking credentials.
	for _, badLine := range []string{
		"vmess://" + body + "?tls=maybe",
		"vmess://" + body + "?tls=1&security=none",
		"vmess://" + body + "?tls=1&peer=a.example&sni=b.example",
		"vmess://" + body + "?obfs=websocket&obfsParam=%7B%22Host%22%3A%22a%22%2C%22X-Custom%22%3A%22b%22%7D",
	} {
		_, err := ParseLink(badLine)
		if err == nil {
			t.Errorf("accepted bad Shadowrocket VMess: %s", badLine)
		} else if strings.Contains(err.Error(), srUUID) || strings.Contains(err.Error(), "192.0.2.20") {
			t.Errorf("error leaked secret: %v", err)
		}
	}
}

func TestShadowrocketRemarksAndFullBase64Socks(t *testing.T) {
	// Shadowrocket ?remarks= fallback across protocols.
	ss := mustLink(t, "ss://"+base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw"))+"@192.0.2.11:8388?remarks=SR%20SS")
	if ss.Name != "SR SS" {
		t.Errorf("ss remarks: %q", ss.Name)
	}
	tr := mustLink(t, "trojan://pw@192.0.2.12:443?peer=s.example.com&remarks=SR%20Trojan")
	if tr.Name != "SR Trojan" {
		t.Errorf("trojan remarks: %q", tr.Name)
	}
	hy := mustLink(t, "hysteria2://pw@192.0.2.13:443?peer=s.example.com&remarks=SR%20Hy2")
	if hy.Name != "SR Hy2" || hy.Config.(V2O.Hysteria2Config).ServerName != "s.example.com" {
		t.Errorf("hy2 remarks: %+v", hy)
	}
	tu := mustLink(t, "tuic://"+srUUID+":pw@192.0.2.14:443?remarks=SR%20TUIC")
	if tu.Name != "SR TUIC" {
		t.Errorf("tuic remarks: %q", tu.Name)
	}
	an := mustLink(t, "anytls://pw@192.0.2.15:8443?remarks=SR%20AnyTLS")
	if an.Name != "SR AnyTLS" {
		t.Errorf("anytls remarks: %q", an.Name)
	}

	// Shadowrocket full-base64 socks://base64(user:pass@host:port)?remarks=...
	full := base64.StdEncoding.EncodeToString([]byte("alice:secretpw@192.0.2.30:1080"))
	sk := mustLink(t, "socks://"+full+"?remarks=SR%20Socks&tls=1")
	cfg, ok := sk.Config.(socks5.Config)
	if !ok || sk.Name != "SR Socks" || sk.Server != "192.0.2.30" || sk.Port != 1080 || cfg.Username != "alice" || cfg.Password != "secretpw" || !cfg.TLS {
		t.Fatalf("full-base64 socks: %+v", sk)
	}

	// Shadowrocket full-base64 socks without auth: socks://base64(host:port)#Name
	noAuth := base64.RawURLEncoding.EncodeToString([]byte("[2001:db8::5]:1080"))
	sk2 := mustLink(t, "socks://"+noAuth+"#NoAuth")
	cfg2, ok := sk2.Config.(socks5.Config)
	if !ok || sk2.Name != "NoAuth" || sk2.Server != "2001:db8::5" || sk2.Port != 1080 || cfg2.Username != "" || cfg2.Password != "" {
		t.Fatalf("no-auth base64 socks: %+v", sk2)
	}
}

func TestSOCKSBase64Slash(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte("usr:a?@example.org:1080"))
	if !strings.Contains(payload, "/") {
		t.Fatal("fixture must contain a slash")
	}
	for _, addr := range []string{payload, strings.TrimRight(payload, "="), strings.ReplaceAll(payload, "/", "_"), "usr:a%3F@example.org:1080/path"} {
		d, err := ParseLink("socks://" + addr + "?remarks=demo&tls=1")
		if err != nil {
			t.Fatal(err)
		}
		cfg, ok := d.Config.(socks5.Config)
		if !ok || d.Name != "demo" || cfg.Server != "example.org" || cfg.Port != 1080 || cfg.Username != "usr" || cfg.Password != "a?" || !cfg.TLS {
			t.Error("SOCKS endpoint or credentials changed")
		}
	}
}
