package node

import (
	"strings"
	"testing"

	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/anytls"
	"github.com/fly-go-run/AppRoute/V2/outbound/httpproxy"
	"github.com/fly-go-run/AppRoute/V2/outbound/shadowsocks"
	"github.com/fly-go-run/AppRoute/V2/outbound/socks5"
	"github.com/fly-go-run/AppRoute/V2/outbound/trojan"
	"github.com/fly-go-run/AppRoute/V2/outbound/tuic"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless"
	"github.com/fly-go-run/AppRoute/V2/outbound/vmess"
)

func TestParseSubscriptionSingBoxJSON(t *testing.T) {
	pbk := realityKey(t)
	doc := `{
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["VLESS Reality", "SS"]},
    {"type": "direct", "tag": "direct"},
    {"type": "block", "tag": "block"},
    {"type": "dns", "tag": "dns-out"},
    {
      "type": "vless",
      "tag": "VLESS Reality",
      "server": "192.0.2.1",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "www.example.com",
        "utls": {"enabled": true, "fingerprint": "chrome"},
        "reality": {"enabled": true, "public_key": "` + pbk + `", "short_id": "ab12"}
      }
    },
    {
      "type": "vmess",
      "tag": "VMess WS",
      "server": "192.0.2.2",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "security": "aes-128-gcm",
      "packet_encoding": "xudp",
      "tls": {"enabled": true, "server_name": "vm.example.com"},
      "transport": {
        "type": "ws",
        "path": "/ws",
        "headers": {"Host": "vm.example.com"},
        "max_early_data": 2048,
        "early_data_header_name": "Sec-WebSocket-Protocol"
      }
    },
    {
      "type": "shadowsocks",
      "tag": "SS",
      "server": "192.0.2.3",
      "server_port": 8388,
      "method": "aes-256-gcm",
      "password": "pw"
    },
    {
      "type": "trojan",
      "tag": "Trojan",
      "server": "192.0.2.4",
      "server_port": 443,
      "password": "pw",
      "tls": {"enabled": true, "server_name": "tj.example.com", "alpn": ["h2", "http/1.1"]}
    },
    {
      "type": "hysteria2",
      "tag": "Hy2",
      "server": "192.0.2.5",
      "server_ports": ["20000:20002", "30000"],
      "hop_interval": "30s",
      "up_mbps": 100,
      "down_mbps": 200,
      "password": "pw",
      "obfs": {"type": "salamander", "password": "obfs-pw"},
      "tls": {"enabled": true, "server_name": "hy.example.com"}
    },
    {
      "type": "tuic",
      "tag": "TUIC",
      "server": "192.0.2.6",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "password": "pw",
      "congestion_control": "bbr",
      "udp_relay_mode": "native",
      "zero_rtt_handshake": true,
      "heartbeat": "10s",
      "tls": {"enabled": true, "server_name": "tu.example.com", "alpn": ["h3"]}
    },
    {
      "type": "anytls",
      "tag": "AnyTLS",
      "server": "192.0.2.7",
      "server_port": 8443,
      "password": "pw",
      "idle_session_check_interval": "30s",
      "idle_session_timeout": "60s",
      "min_idle_session": 2,
      "tls": {"enabled": true, "server_name": "an.example.com"}
    },
    {
      "type": "socks",
      "tag": "Socks5",
      "server": "192.0.2.8",
      "server_port": 1080,
      "username": "u",
      "password": "p",
      "network": "tcp"
    },
    {
      "type": "http",
      "tag": "HTTP",
      "server": "192.0.2.9",
      "server_port": 8080,
      "username": "u",
      "password": "p",
      "tls": {"enabled": true, "server_name": "hp.example.com"}
    },
    {
      "type": "trojan",
      "tag": "Chained",
      "server": "192.0.2.10",
      "server_port": 443,
      "password": "pw",
      "detour": "SS",
      "tls": {"enabled": true}
    },
    {
      "type": "wireguard",
      "tag": "WG",
      "server": "192.0.2.11",
      "server_port": 51820
    },
    {
      "type": "trojan",
      "tag": "Muxed",
      "server": "192.0.2.12",
      "server_port": 443,
      "password": "pw",
      "multiplex": {"enabled": true},
      "tls": {"enabled": true}
    }
  ]
}`
	res, err := ParseSubscription([]byte(doc))
	if err != nil {
		t.Fatalf("ParseSubscription: %v", err)
	}
	// 4 non-proxy (selector, direct, block, dns) + 1 chained (detour) = 5 skipped; 11 nodes (9 supported + 2 unsupported).
	if res.Skipped != 5 || len(res.Nodes) != 11 {
		t.Fatalf("got %d nodes, %d skipped", len(res.Nodes), res.Skipped)
	}

	byName := map[string]Def{}
	for _, n := range res.Nodes {
		byName[n.Name] = n
	}

	vlessCfg, ok := byName["VLESS Reality"].Config.(vless.Config)
	if !ok || vlessCfg.Security != vless.SecurityReality || vlessCfg.RealityPublicKey != pbk || vlessCfg.Flow != vless.FlowVision {
		t.Errorf("vless: %+v", byName["VLESS Reality"])
	}
	vmessCfg, ok := byName["VMess WS"].Config.(vmess.Config)
	if !ok || !vmessCfg.TLS || vmessCfg.WebSocket == nil || vmessCfg.WebSocket.MaxEarlyData != 2048 || !byName["VMess WS"].UDP {
		t.Errorf("vmess: %+v", byName["VMess WS"])
	}
	if _, ok := byName["SS"].Config.(shadowsocks.Config); !ok || !byName["SS"].UDP {
		t.Errorf("ss: %+v", byName["SS"])
	}
	if _, ok := byName["Trojan"].Config.(trojan.Config); !ok {
		t.Errorf("trojan: %+v", byName["Trojan"])
	}
	hyCfg, ok := byName["Hy2"].Config.(V2O.Hysteria2Config)
	if !ok || len(hyCfg.Ports) != 4 || hyCfg.UpBps != 12_500_000 || hyCfg.DownBps != 25_000_000 || hyCfg.Obfs != "salamander" {
		t.Errorf("hy2: %+v", byName["Hy2"])
	}
	tuCfg, ok := byName["TUIC"].Config.(tuic.Config)
	if !ok || tuCfg.Congestion != "bbr" || !tuCfg.ReduceRTT || tuCfg.Heartbeat.Seconds() != 10 {
		t.Errorf("tuic: %+v", byName["TUIC"])
	}
	anCfg, ok := byName["AnyTLS"].Config.(anytls.Config)
	if !ok || anCfg.MinIdleSessions != 2 || anCfg.IdleCheckInterval.Seconds() != 30 {
		t.Errorf("anytls: %+v", byName["AnyTLS"])
	}
	skCfg, ok := byName["Socks5"].Config.(socks5.Config)
	if !ok || skCfg.Username != "u" || byName["Socks5"].UDP {
		t.Errorf("socks5: %+v", byName["Socks5"])
	}
	hpCfg, ok := byName["HTTP"].Config.(httpproxy.Config)
	if !ok || !hpCfg.TLS || hpCfg.ServerName != "hp.example.com" {
		t.Errorf("http: %+v", byName["HTTP"])
	}

	// Unsupported options / types are reported rather than silently dropped.
	if wg := byName["WG"]; wg.Supported() || strings.Join(wg.Unsupported, " ") != "type" {
		t.Errorf("wg: %+v", wg)
	}
	if mux := byName["Muxed"]; mux.Supported() || strings.Join(mux.Unsupported, " ") != "smux" {
		t.Errorf("mux: %+v", mux)
	}
}

func TestParseSingBoxUnsupportedOptionsNeverSilent(t *testing.T) {
	pbk := realityKey(t)
	doc := `{
  "outbounds": [
    {
      "type": "vless",
      "tag": "ECH",
      "server": "192.0.2.1",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "tls": {"enabled": true, "server_name": "a.example", "ech": {"enabled": true}}
    },
    {
      "type": "vless",
      "tag": "GRPC",
      "server": "192.0.2.2",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "tls": {"enabled": true, "server_name": "b.example"},
      "transport": {"type": "grpc", "service_name": "svc"}
    },
    {
      "type": "shadowsocks",
      "tag": "UOT",
      "server": "192.0.2.3",
      "server_port": 8388,
      "method": "aes-256-gcm",
      "password": "pw",
      "udp_over_tcp": {"enabled": true}
    },
    {
      "type": "vless",
      "tag": "VLESSMux",
      "server": "192.0.2.4",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "multiplex": {"enabled": true},
      "tls": {"enabled": true, "server_name": "c.example"}
    },
    {
      "type": "trojan",
      "tag": "DisableSNI",
      "server": "192.0.2.5",
      "server_port": 443,
      "password": "pw",
      "tls": {"enabled": true, "disable_sni": true}
    },
    {
      "type": "vless",
      "tag": "SPKIPin",
      "server": "192.0.2.6",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "tls": {"enabled": true, "server_name": "d.example", "insecure": true, "certificate_public_key_sha256": ["abc123"]}
    },
    {
      "type": "vless",
      "tag": "RealityDefaultFP",
      "server": "192.0.2.7",
      "server_port": 443,
      "uuid": "` + uuid + `",
      "tls": {
        "enabled": true,
        "server_name": "e.example",
        "utls": {"enabled": true},
        "reality": {"enabled": true, "public_key": "` + pbk + `", "short_id": "ab12"}
      }
    }
  ]
}`
	res, err := ParseSingBox([]byte(doc))
	if err != nil {
		t.Fatalf("ParseSingBox: %v", err)
	}
	if len(res.Nodes) != 7 {
		t.Fatalf("got %d nodes", len(res.Nodes))
	}
	for _, want := range []struct {
		idx  int
		opts string
	}{
		{0, "ech-opts"},
		{1, "network"},
		{2, "udp-over-tcp"},
		{3, "smux"},
		{4, "disable-sni"},
		{5, "certificate"},
	} {
		n := res.Nodes[want.idx]
		if n.Supported() || strings.Join(n.Unsupported, " ") != want.opts {
			t.Errorf("%s: unsupported=%v supported=%v, want %q", n.Name, n.Unsupported, n.Supported(), want.opts)
		}
	}
	if cfg, ok := res.Nodes[6].Config.(vless.Config); !ok || cfg.Fingerprint != "chrome" {
		t.Errorf("RealityDefaultFP: %+v", res.Nodes[6])
	}
}

func TestSingBoxHTTPUnsupportedTLSOptions(t *testing.T) {
	for option, want := range map[string]string{
		`"ech":{"enabled":true}`:                         "ech-opts",
		`"utls":{"enabled":true,"fingerprint":"chrome"}`: "client-fingerprint",
		`"alpn":["h2"]`:                                  "alpn",
		`"reality":{"enabled":true,"public_key":"test"}`: "reality-opts",
	} {
		doc := `{"outbounds":[{"type":"http","tag":"HTTP","server":"example.org","server_port":443,"tls":{"enabled":true,` + option + `}}]}`
		r, err := ParseSubscription([]byte(doc))
		if err != nil || len(r.Nodes) != 1 {
			t.Fatalf("%s: nodes=%d err=%v", want, len(r.Nodes), err)
		}
		if d := r.Nodes[0]; d.Supported() || strings.Join(d.Unsupported, ",") != want {
			t.Errorf("%s: unsupported=%v", want, d.Unsupported)
		}
	}
}
