package node

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls"
	"github.com/fly-go-run/AppRoute/V2/outbound/httpproxy"
	"github.com/fly-go-run/AppRoute/V2/outbound/socks5"
	"github.com/fly-go-run/AppRoute/V2/outbound/trojan"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless"
	"github.com/fly-go-run/AppRoute/V2/outbound/vmess"
)

const uuid = "6f8c1e6a-1f6b-4c43-9a55-1d0a7c9e0a11"

func realityKey(t testing.TB) string {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}

func mustLink(t *testing.T, line string) Def {
	t.Helper()
	d, err := ParseLink(line)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return d
}

func TestRealityLink(t *testing.T) {
	pbk := realityKey(t)
	d := mustLink(t, "vless://"+uuid+"@example.com:443?security=reality&sni=www.example.org&fp=firefox&pbk="+pbk+"&sid=ab12&spx=%2F&flow=xtls-rprx-vision&type=tcp#节点 1")
	cfg, ok := d.Config.(vless.Config)
	if !ok || d.Name != "节点 1" || d.Type != TypeVLess || !d.UDP {
		t.Fatalf("got %+v", d)
	}
	if cfg.Security != vless.SecurityReality || cfg.RealityPublicKey != pbk || cfg.RealityShortID != "ab12" || cfg.ServerName != "www.example.org" ||
		cfg.Fingerprint != "firefox" || cfg.Flow != vless.FlowVision || cfg.KeyExchange != vless.KeyExchangeAuto {
		t.Fatalf("config %+v", cfg)
	}
	ob, err := d.Open(V2O.Dialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = ob.Close()
}

func TestUnsupportedOptionsAreListed(t *testing.T) {
	pbk := realityKey(t)
	for _, tc := range []struct {
		line string
		want string
	}{
		{"vless://" + uuid + "@example.com:443?security=tls&type=grpc&serviceName=g", "network"},
		{"vless://" + uuid + "@example.com:443?security=tls&encryption=mlkem768x25519plus.native.0rtt.abcd", "encryption"},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp", "plugin plugin-opts"},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("rc4-md5:pw")) + "@1.2.3.4:8388", "cipher"},
		{"tuic://tok@example.com:443", "token"},
		{"hysteria2://pw@example.com:443/?obfs=gecko", "obfs"},
		{"hysteria2://pw@example.com:443/?alpn=h2", "alpn"},
		{"hysteria2+realm://tok@example.com:443/room?auth=pw", "realm-opts"},
		{"vless://" + uuid + "@example.com:443?security=tls&type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%7D%7D", "download-settings"},
		{"vless://" + uuid + "@example.com:443?security=reality&pbk=" + pbk + "&type=grpc", "network"},
		{"hysteria://example.com:443?auth=x", "type"},
	} {
		d := mustLink(t, tc.line)
		if got := strings.Join(d.Unsupported, " "); got != tc.want || d.Config != nil || d.Supported() {
			t.Errorf("%s: unsupported %q config %v, want %q", tc.line[:12], got, d.Config, tc.want)
		}
		if _, err := d.Open(V2O.Dialer{}, nil); err == nil {
			t.Errorf("%s: an unsupported node opened", tc.line[:12])
		}
	}
}

// Errors name the field and never a value of the link.
func TestErrorsNeverQuoteTheLink(t *testing.T) {
	secrets := []string{"s3cr3t-pw", "leak.example.com", "LEAKKEY", "secret-uuid"}
	for _, line := range []string{
		"vless://secret-uuid@leak.example.com:443?security=reality&pbk=LEAKKEY&fp=chrome#s3cr3t-pw",
		"vless://secret-uuid@leak.example.com:99999?security=tls#s3cr3t-pw",
		"vless://secret-uuid@leak.example.com:443?security=tls&type=ws&ed=s3cr3t-pw",
		"trojan://s3cr3t-pw@leak.example.com:abc",
		"trojan://s3cr3t-pw@:443",
		"hysteria2://s3cr3t-pw@leak.example.com:443/?up=s3cr3t-pw",
		"tuic://secret-uuid:s3cr3t-pw@leak.example.com:443",
		"ss://s3cr3t-pw@leak.example.com:8388",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"ps":"s3cr3t-pw","add":"leak.example.com","port":"s3cr3t-pw","id":"secret-uuid"}`)),
		"unknown://s3cr3t-pw@leak.example.com:443",
	} {
		_, err := ParseLink(line)
		if err == nil {
			t.Errorf("accepted %.20s", line)
			continue
		}
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Reason == "" {
			t.Errorf("%.20s: error %v is not a ParseError", line, err)
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%.20s: error quotes %q: %v", line, s, err)
			}
		}
	}
	// Clash entries too.
	_, err := fromFields(map[string]any{"type": "trojan", "name": "n", "server": "leak.example.com", "port": "s3cr3t-pw", "password": "p"})
	if err == nil || strings.Contains(err.Error(), "s3cr3t-pw") || strings.Contains(err.Error(), "leak.example.com") {
		t.Errorf("clash error: %v", err)
	}
}

func TestParseSubscriptionForms(t *testing.T) {
	links := strings.Join([]string{
		"trojan://pw@a.example.com:443#A",
		"# a comment",
		"",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388#B",
		"vless://" + uuid + "@c.example.com#NoPort",
		"vless://" + uuid + "@d.example.com:443", // no fragment: no name (trojan, anytls and ss are named by address)
	}, "\r\n")
	for name, body := range map[string]string{
		"plain":  links,
		"base64": base64.StdEncoding.EncodeToString([]byte(links)),
		"raw":    base64.RawStdEncoding.EncodeToString([]byte(links)),
		"url":    base64.URLEncoding.EncodeToString([]byte(links)),
	} {
		res, err := ParseSubscription([]byte(body))
		if err != nil || len(res.Nodes) != 2 || res.Nodes[0].Name != "A" || res.Nodes[1].Name != "B" {
			t.Errorf("%s: %+v %v", name, res, err)
			continue
		}
		if res.Skipped != 2 { // the link without a port, and the one without a name
			t.Errorf("%s: skipped %d", name, res.Skipped)
		}
	}
	res := ParseLinks(links)
	if len(res.Nodes) != 3 || res.Skipped != 1 || len(res.InvalidLines) != 1 || res.InvalidLines[0] != 5 {
		t.Errorf("ParseLinks: %+v", res)
	}
}

func TestParseClashEntries(t *testing.T) {
	doc := `
proxies:
  - {name: a, type: trojan, server: a.example.com, port: "443", password: 12345678, udp: true}
  - {name: " b ", type: ssr, server: b.example.com, port: 1, cipher: aes-256-cfb, password: x}
  - {name: c, type: direct}
  - {name: d, type: trojan, server: d.example.com, port: 443, password: p, dialer-proxy: a}
  - nonsense
  - {name: e, type: trojan, server: e.example.com, port: 70000, password: p}
`
	res, err := ParseSubscription([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 2 || res.Skipped != 4 {
		t.Fatalf("%+v", res)
	}
	if a := res.Nodes[0]; a.Name != "a" || a.Port != 443 || !a.Supported() {
		t.Errorf("a: %+v", a)
	}
	if b := res.Nodes[1]; b.Name != "b" || strings.Join(b.Unsupported, " ") != "type" {
		t.Errorf("b: %+v", b)
	}
	// ParseClash keeps a chained entry (the chain is the profile's to set).
	all, err := ParseClash([]byte(doc))
	if err != nil || len(all.Nodes) != 3 {
		t.Fatalf("ParseClash: %+v %v", all, err)
	}
	for _, body := range []string{"", "  \n", "proxy-providers:\n  p: {type: http, url: 'https://x.example.com/s'}\n", "nothing useful"} {
		if _, err := ParseSubscription([]byte(body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
	if _, err := ParseSubscription([]byte("proxy-providers:\n  p: {type: http}\n")); !errors.Is(err, ErrProvidersOnly) {
		t.Errorf("providers: %v", err)
	}
}

func TestHysteria2Ports(t *testing.T) {
	d := mustLink(t, "hysteria2://pw@example.com:20000-20003,30000/?sni=s.org&up=100%20Mbps&down=200#h")
	cfg, ok := d.Config.(V2O.Hysteria2Config)
	if !ok || d.Port != 20000 || len(cfg.Ports) != 5 || cfg.UpBps != 12_500_000 || cfg.DownBps != 25_000_000 {
		t.Fatalf("%+v", d)
	}
	if d := mustLink(t, "hy2://pw@example.com#h"); d.Port != 443 {
		t.Errorf("default port %d", d.Port)
	}
}

func TestHysteria2ShadowrocketAliases(t *testing.T) {
	const pin = "DA6CBF9F2787A7844CF2E49533188DFE758985384C143D3AC9082E56AA7D86B0"
	d := mustLink(t, "hysteria2://pw@203.0.113.9:25891,20000-30000?peer=s.org&obfs=salamander&obfs-password=obfs1&upmbps=100&downmbps=200&hpkp="+pin+"#h")
	cfg := d.Config.(V2O.Hysteria2Config)
	if cfg.PinSHA256 != pin || cfg.ServerName != "s.org" || cfg.UpBps != 12_500_000 || cfg.DownBps != 25_000_000 || cfg.SkipVerify {
		t.Fatalf("%+v", cfg)
	}
	if d := mustLink(t, "hy2://pw@example.com:443?hpkp="+pin+"&pinSHA256="+pin+"&peer=s.org&sni=s.org"); d.Config.(V2O.Hysteria2Config).PinSHA256 != pin {
		t.Errorf("agreeing spellings: %+v", d.Config)
	}
	for _, conflict := range []string{"hpkp=" + pin + "&pinSHA256=" + strings.Repeat("0", 64), "peer=a.org&sni=b.org", "upmbps=10&up=20"} {
		if _, err := ParseLink("hy2://pw@example.com:443?" + conflict); err == nil {
			t.Errorf("accepted %s", conflict)
		}
	}
}

func TestShadowrocketVlessIsNormalized(t *testing.T) {
	host := base64.StdEncoding.EncodeToString([]byte("none:" + uuid + "@example.com:443"))
	d := mustLink(t, "vless://"+host+"?remarks=SR&tls=1&peer=s.org&xtls=2")
	cfg := d.Config.(vless.Config)
	if d.Name != "SR" || cfg.Security != vless.SecurityTLS || cfg.ServerName != "s.org" || cfg.Flow != vless.FlowVision {
		t.Errorf("%+v", d)
	}
	for _, bad := range []string{"xtls=1&tls=1", "tls=1&allowInsecure=1", "tls=1&obfs=http", "tls=2"} {
		if _, err := ParseLink("vless://" + host + "?" + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseLink("vless://" + uuid + "@example.com:443?type=kcp"); err == nil {
		t.Error("kcp accepted")
	}
}

func TestFieldReading(t *testing.T) {
	f := newFields(map[string]any{"Skip_Cert_Verify": true, "port": "0x1bb", "name": 12, "alpn": "h2", "udp": "true", "a": 1.5})
	if !f.boolean("skip-cert-verify") || f.integer("port") != 443 || f.str("name") != "12" || f.firstErr() != nil {
		t.Fatalf("reads: %v", f.firstErr())
	}
	f.strs("alpn")
	if f.firstErr() == nil {
		t.Error("a string is not a list")
	}
	for _, key := range []string{"udp", "a"} {
		g := newFields(map[string]any{"udp": "true", "a": 1.5})
		if key == "udp" {
			g.boolean(key)
		} else {
			g.str(key)
		}
		if g.firstErr() == nil {
			t.Errorf("%s accepted", key)
		}
	}
}

// A share link never turns certificate verification off by itself: only an explicit parameter does.
func TestCertificateVerificationIsOnUnlessTheLinkOptsOut(t *testing.T) {
	skip := func(d Def) bool {
		switch c := d.Config.(type) {
		case httpproxy.Config:
			return c.SkipVerify
		case socks5.Config:
			return c.SkipVerify
		case trojan.Config:
			return c.SkipVerify
		case V2O.Hysteria2Config:
			return c.SkipVerify
		case anytls.Config:
			return c.SkipVerify
		case tuic.Config:
			return c.SkipVerify
		case vless.Config:
			return c.SkipVerify
		case vmess.Config:
			return c.SkipVerify
		}
		t.Fatalf("no config for %s", d.Type)
		return false
	}
	d := mustLink(t, "https://user:pass@example.com:443")
	c, ok := d.Config.(httpproxy.Config)
	if !ok || !c.TLS || c.SkipVerify || c.Username != "user" || c.Password != "pass" || d.Name != "example.com:443" {
		t.Fatalf("plain https link: %+v", d)
	}
	for _, q := range []string{"insecure=1", "allowInsecure=true", "skip-cert-verify=true"} {
		if !skip(mustLink(t, "https://user:pass@example.com:443?"+q)) {
			t.Errorf("https ?%s did not skip verification", q)
		}
	}
	for _, line := range []string{
		"socks5://example.com:1080", "trojan://pw@example.com:443", "hysteria2://pw@example.com:443/", "anytls://pw@example.com:443",
		"tuic://" + uuid + ":pw@example.com:443", "vless://" + uuid + "@example.com:443?security=tls",
		"vmess://" + uuid + "@example.com:443?security=tls",
	} {
		if skip(mustLink(t, line)) {
			t.Errorf("%s skips verification without being asked", line)
		}
		sep := "?"
		if strings.Contains(line, "?") {
			sep = "&"
		}
		if !skip(mustLink(t, line+sep+"insecure=1")) {
			t.Errorf("%s ignores insecure=1", line)
		}
	}
	if d := mustLink(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(`{"ps":"a","add":"example.com","port":443,"id":"`+uuid+`","net":"tcp","tls":"tls"}`))); skip(d) {
		t.Error("vmess JSON skips verification without being asked")
	}
	if d := mustLink(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(`{"ps":"a","add":"example.com","port":443,"id":"`+uuid+`","net":"tcp","tls":"tls","allowInsecure":"1"}`))); !skip(d) {
		t.Error("vmess JSON ignores allowInsecure")
	}
	// A bad verification setting (a malformed pin) is refused by field, without the link's credentials or host.
	for _, line := range []string{
		"trojan://s3cr3t-pw@leak.example.com:443?pcs=zz",
		"hysteria2://s3cr3t-pw@leak.example.com:443/?pinSHA256=zz",
		"vless://" + uuid + "@leak.example.com:443?security=tls&pcs=zz&sni=s3cr3t-pw",
	} {
		_, err := ParseLink(line)
		if err == nil {
			t.Errorf("accepted a bad pin: %.24s", line)
			continue
		}
		for _, s := range []string{"s3cr3t-pw", "leak.example.com", "zz"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%.24s: error quotes %q: %v", line, s, err)
			}
		}
	}
}
