package engine

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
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

const srReality = "remarks=SR-Reality&tls=1&peer=www.example.com&xtls=2&pbk=" + srKey + "&sid=ab12&fingerprint=chrome&udp=1"

func importOne(t *testing.T, line string) map[string]any {
	t.Helper()
	proxies, info := importShareLinks(line)
	if len(proxies) != 1 || info.Skipped != 0 {
		t.Fatalf("want one node, got %d (info %+v)", len(proxies), info)
	}
	return proxies[0].Fields
}

func TestShadowrocketRealityVisionBecomesRealityNode(t *testing.T) {
	p := importOne(t, srLink(srReality))
	want := map[string]string{
		"type": "vless", "server": "192.0.2.10", "port": "443", "uuid": srUUID, "servername": "www.example.com",
		"flow": "xtls-rprx-vision", "client-fingerprint": "chrome", "network": "tcp", "name": "SR-Reality",
	}
	for k, v := range want {
		if got := fmt.Sprint(p[k]); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if p["tls"] != true {
		t.Errorf("tls = %v, want true", p["tls"])
	}
	ro, _ := p["reality-opts"].(map[string]any)
	if ro["public-key"] != srKey || ro["short-id"] != "ab12" {
		t.Errorf("reality-opts = %v", ro)
	}
}

func TestShadowrocketTLSWithoutPbkIsPlainTLS(t *testing.T) {
	p := importOne(t, srLink("remarks=SR-TLS&tls=1&peer=www.example.com&fingerprint=firefox"))
	if p["tls"] != true || p["servername"] != "www.example.com" || p["client-fingerprint"] != "firefox" {
		t.Errorf("unexpected node %v", p)
	}
	if _, ok := p["reality-opts"]; ok {
		t.Error("tls without pbk must not become reality")
	}
	if _, ok := p["flow"]; ok {
		t.Error("no xtls key, so no flow")
	}
}

func TestShadowrocketKeysOnStandardHostForm(t *testing.T) {
	p := importOne(t, "vless://"+srUUID+"@192.0.2.10:443?tls=1&peer=www.example.com&xtls=2&pbk="+srKey+"&sid=ab12#Std-Host")
	if p["tls"] != true || p["flow"] != "xtls-rprx-vision" || p["name"] != "Std-Host" {
		t.Errorf("unexpected node %v", p)
	}
}

func TestStandardXrayLinksAreUnchanged(t *testing.T) {
	line := "vless://" + srUUID + "@192.0.2.10:443?encryption=none&security=reality&type=tcp&sni=www.example.com&pbk=" + srKey + "&sid=ab12&fp=chrome&flow=xtls-rprx-vision#Std"
	p := importOne(t, line)
	if p["tls"] != true || p["flow"] != "xtls-rprx-vision" {
		t.Errorf("unexpected node %v", p)
	}
}

func TestShadowrocketWebsocketMapsToWSNode(t *testing.T) {
	p := importOne(t, srLink("remarks=SR-WS&tls=1&peer=www.example.com&obfs=websocket&path=%2Fws&obfsParam=cdn.example.com"))
	if p["network"] != "ws" || p["tls"] != true {
		t.Fatalf("unexpected node %v", p)
	}
	ws, _ := p["ws-opts"].(map[string]any)
	headers, _ := ws["headers"].(map[string]any)
	if ws["path"] != "/ws" || headers["Host"] != "cdn.example.com" {
		t.Errorf("ws-opts = %v", ws)
	}
}

func TestShadowrocketAndSecurityRejections(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"legacy xtls", srLink("tls=1&xtls=1&pbk=" + srKey + "&sid=ab12")},
		{"obfs grpc", srLink("tls=1&obfs=grpc")},
		{"obfs h2", srLink("tls=1&obfs=h2")},
		{"obfs unknown", srLink("tls=1&obfs=banana")},
		{"json obfsParam", srLink("tls=1&obfs=websocket&obfsParam=%7B%22Host%22%3A%22x%22%7D")},
		{"security none vs tls=1", srLink("security=none&tls=1&peer=www.example.com")},
		{"security tls vs tls=0", srLink("security=tls&tls=0")},
		{"peer vs sni", srLink("tls=1&peer=a.example.com&sni=b.example.com")},
		{"fingerprint vs fp", srLink("tls=1&fingerprint=chrome&fp=firefox")},
		{"vision without tls", srLink("tls=0&xtls=2")},
		{"xtls vs other flow", srLink("tls=1&xtls=2&flow=xtls-rprx-direct")},
		{"ws vs type grpc", srLink("tls=1&obfs=websocket&type=grpc")},
		{"bad tls value", srLink("tls=maybe")},
		{"allowInsecure", srLink("tls=1&allowInsecure=1")},
		{"standard security xtls", "vless://" + srUUID + "@192.0.2.10:443?security=xtls&flow=xtls-rprx-vision"},
		{"standard type kcp", "vless://" + srUUID + "@192.0.2.10:443?security=tls&type=kcp"},
	}
	for _, c := range cases {
		if proxies, info := importShareLinks(c.line); len(proxies) != 0 || info.Skipped != 1 {
			t.Errorf("%s: must not build a node (nodes %d, info %+v)", c.name, len(proxies), info)
		}
	}
	// Other encryption methods are not VLESS.
	other := "vless://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:"+srUUID+"@192.0.2.10:443")) + "?tls=1"
	if proxies, info := importShareLinks(other); len(proxies) != 0 || info.Skipped != 1 {
		t.Errorf("another encryption method built a node (%d, %+v)", len(proxies), info)
	}
}

func TestShadowrocketImportMixedLinesReportsOnlyLineNumbers(t *testing.T) {
	text := strings.Join([]string{
		srLink(srReality), // 1: valid
		srLink("tls=1&xtls=1&pbk=" + srKey + "&sid=ab12"), // 2: legacy xtls
		"# a comment",
		srLink("tls=1&peer=www.example.com&fingerprint=chrome"), // 4: valid
		srLink("security=none&tls=1&peer=www.example.com"),      // 5: conflict
	}, "\n")
	proxies, info := importShareLinks(text)
	if len(proxies) != 2 || info.Nodes != 2 || info.Skipped != 2 {
		t.Fatalf("nodes=%d info=%+v", len(proxies), info)
	}
	if len(info.InvalidLines) != 2 || info.InvalidLines[0] != 2 || info.InvalidLines[1] != 5 {
		t.Errorf("invalid lines = %v, want [2 5]", info.InvalidLines)
	}

	// All lines rejected: the error holds counts and line numbers only, and the running nodes are untouched
	// by a failed import (importNodes returns no node set).
	bad := strings.Join([]string{srLink("tls=1&xtls=1&pbk=" + srKey), srLink("tls=1&obfs=grpc")}, "\n")
	_, err := importNodes(bad, nil, "", nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, secret := range []string{srUUID, srKey, "192.0.2.10", "vless://", base64.StdEncoding.EncodeToString([]byte("none:" + srUUID + "@192.0.2.10:443"))} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "line 1") || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error should name the lines: %v", err)
	}
}

func TestBadEarlyDataIsRejectedWithoutLoggingTheLink(t *testing.T) {
	const host = "leak-canary.example.com"
	std := "vless://" + srUUID + "@" + host + ":443?security=tls&type=ws&path=%2Fws&ed=bad#Std-WS"
	userinfo := base64.StdEncoding.EncodeToString([]byte("none:" + srUUID + "@" + host + ":443"))
	sr := "vless://" + userinfo + "?tls=1&peer=www.example.com&obfs=websocket&path=%2Fws&ed=bad&remarks=SR-WS&sid=" + srKey

	for name, line := range map[string]string{"standard": std, "shadowrocket": sr} {
		var proxies []V2N.Def
		var info BuildInfo
		logged := captureLog(t, func() { proxies, info = importShareLinks(line) })
		if len(proxies) != 0 || info.Skipped != 1 {
			t.Errorf("%s: must be rejected (nodes %d, info %+v)", name, len(proxies), info)
		}
		for _, secret := range []string{srUUID, srKey, host, userinfo} {
			if strings.Contains(logged, secret) {
				t.Errorf("%s: log leaks %q: %s", name, secret, logged)
			}
		}
	}
	// A valid integer is fine.
	importOne(t, "vless://"+srUUID+"@192.0.2.10:443?security=tls&type=ws&path=%2Fws&ed=2048#Ed")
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
		if proxies, info := importShareLinks(line); len(proxies) != 0 || info.Skipped != 1 {
			t.Errorf("%s: built a node (%d, %+v)", name, len(proxies), info)
		}
	}
	// Transports that really use Reality still convert and keep it.
	for name, line := range map[string]string{
		"tcp":   base + "&type=tcp",
		"grpc":  base + "&type=grpc&serviceName=svc",
		"xhttp": base + "&type=xhttp&path=%2Fx",
		"h2":    base + "&type=http&path=%2Fh",
	} {
		p := importOne(t, line)
		ro, _ := p["reality-opts"].(map[string]any)
		if p["tls"] != true || ro["public-key"] != srKey {
			t.Errorf("%s: lost reality: %v", name, p)
		}
	}
}
