package engine

import (
	"encoding/json"
	"strings"
	"testing"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// NI1: the status lists how a node connects (transport, security, server name, flow) and nothing that is a credential.
func TestNodeFacts(t *testing.T) {
	cases := []struct {
		name                           string
		typ                            string
		fields                         map[string]any
		transport, security, sni, flow string
	}{
		{"vless reality vision", "vless", map[string]any{"network": "tcp", "tls": true, "flow": "xtls-rprx-vision", "servername": "www.example.com",
			"reality-opts": map[string]any{"public-key": "PUBKEY", "short-id": "abcd"}}, "tcp", "reality", "www.example.com", "xtls-rprx-vision"},
		{"vless ws tls", "vless", map[string]any{"network": "ws", "tls": true, "servername": "cdn.example.com", "ws-opts": map[string]any{"path": "/secret"}},
			"ws", "tls", "cdn.example.com", ""},
		{"vless plain defaults to tcp", "vless", map[string]any{}, "tcp", "none", "", ""},
		{"vmess grpc, keys in other case", "vmess", map[string]any{"Network": "gRPC", "TLS": true, "server_name": "x", "servername": "g.example.com"},
			"grpc", "tls", "g.example.com", ""},
		{"trojan is always tls", "trojan", map[string]any{"sni": "t.example.com", "password": "pw"}, "tcp", "tls", "t.example.com", ""},
		{"hysteria 2", "hysteria2", map[string]any{"sni": "h.example.com", "password": "pw", "obfs-password": "o"}, "quic", "tls", "h.example.com", ""},
		{"shadowsocks", "ss", map[string]any{"cipher": "aes-256-gcm", "password": "pw", "sni": "ignored"}, "", "none", "", ""},
		{"anytls", "anytls", map[string]any{"sni": "a.example.com"}, "", "tls", "a.example.com", ""},
		{"socks5 with tls", "socks5", map[string]any{"tls": true}, "", "tls", "", ""},
	}
	for _, c := range cases {
		transport, security, sni, flow := nodeFacts(c.typ, c.fields)
		if transport != c.transport || security != c.security || sni != c.sni || flow != c.flow {
			t.Errorf("%s: got (%q, %q, %q, %q), want (%q, %q, %q, %q)", c.name, transport, security, sni, flow, c.transport, c.security, c.sni, c.flow)
		}
	}
}

// A real subscription body: the listed JSON carries the facts and none of the secrets in the definitions.
func TestSubscriptionNodeListFactsHoldNoSecret(t *testing.T) {
	body := clashBody(
		`- {name: "R", type: vless, server: r.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: tcp, tls: true, flow: xtls-rprx-vision, servername: www.example.com, client-fingerprint: chrome, reality-opts: {public-key: PUBKEYSECRETAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: deadbeef}}`,
		`- {name: "H", type: hysteria2, server: h.example.com, port: 443, password: HYPASSWORD, sni: h.example.com, obfs: salamander, obfs-password: OBFSSECRET}`,
	)
	res, err := V2N.ParseSubscription(body)
	if err != nil {
		t.Fatal(err)
	}
	var list []SubscriptionNode
	for _, n := range res.Nodes {
		list = append(list, listedNode(n.Name, n))
	}
	if len(list) != 2 {
		t.Fatalf("nodes = %d, skipped %d", len(list), res.Skipped)
	}
	r, h := list[0], list[1]
	if r.Transport != "tcp" || r.Security != "reality" || r.SNI != "www.example.com" || r.Flow != "xtls-rprx-vision" {
		t.Errorf("reality node = %+v", r)
	}
	if h.Transport != "quic" || h.Security != "tls" || h.SNI != "h.example.com" || h.Flow != "" {
		t.Errorf("hysteria 2 node = %+v", h)
	}
	data, _ := json.Marshal(list)
	for _, leak := range []string{"PUBKEYSECRET", "deadbeef", "HYPASSWORD", "OBFSSECRET", "11111111", "chrome"} {
		if strings.Contains(string(data), leak) {
			t.Errorf("the listed nodes hold %q: %s", leak, data)
		}
	}
	if strings.Contains(string(mustMarshal(SubscriptionNode{Name: "n", Type: "ss"})), "transport") {
		t.Error("an empty fact must be omitted")
	}
}

func mustMarshal(v any) []byte { b, _ := json.Marshal(v); return b }
