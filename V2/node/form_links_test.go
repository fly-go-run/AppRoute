package node

import "testing"

// AN2, AN3: the links the app's node form writes (App/Logic/NodeLinkForm.swift), as `NodeLinkFormTests.written*` has them, copied
// verbatim. They must parse into the fields the form was given, with no unsupported name: the form never offers a node the core
// cannot serve. If a writer or a reader changes here, the Swift test's strings change with it.
func TestFormLinksParseIntoTheirFields(t *testing.T) {
	const zero = "00000000-0000-0000-0000-000000000000"
	cases := []struct {
		name string
		link string
		want map[string]string
	}{
		{
			"vless reality vision",
			"vless://00000000-0000-0000-0000-000000000000@hk.example.com:443?encryption=none&type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM&sid=0a1b#%E9%A6%99%E6%B8%AF%20Reality",
			map[string]string{"type": "vless", "name": "香港 Reality", "server": "hk.example.com", "port": "443", "uuid": zero,
				"security": "reality", "flow": "xtls-rprx-vision", "sni": "www.example.com", "fp": "chrome",
				"pbk": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM", "sid": "0a1b", "skip": "false"},
		},
		{
			// A padded paste is written without its `=`: the core's check on the key uses RawURLEncoding.
			"vless reality, key pasted with padding",
			"vless://00000000-0000-0000-0000-000000000000@hk.example.com:443?encryption=none&type=tcp&security=reality&sni=www.example.com&fp=chrome&pbk=fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM#Padded",
			map[string]string{"type": "vless", "security": "reality", "pbk": "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM"},
		},
		{
			"vless websocket tls",
			"vless://00000000-0000-0000-0000-000000000000@ws.example.com:8443?encryption=none&type=ws&security=tls&sni=ws.example.com&fp=firefox&allowInsecure=1&path=%2Fray%3Fed%3D2048&host=cdn.example.com#WS%20TLS",
			map[string]string{"type": "vless", "name": "WS TLS", "server": "ws.example.com", "port": "8443", "security": "tls", "sni": "ws.example.com",
				"fp": "firefox", "skip": "true", "ws.path": "/ray?ed=2048", "ws.host": "cdn.example.com"},
		},
		{
			"vless xhttp tls",
			"vless://00000000-0000-0000-0000-000000000000@xh.example.com:443?encryption=none&type=xhttp&security=tls&sni=xh.example.com&fp=chrome&path=%2Fx&host=xh.example.com&mode=stream-one#XHTTP",
			map[string]string{"type": "vless", "name": "XHTTP", "server": "xh.example.com", "security": "tls", "sni": "xh.example.com",
				"xhttp.path": "/x", "xhttp.host": "xh.example.com", "xhttp.mode": "stream-one"},
		},
		{
			"vmess websocket tls",
			"vmess://00000000-0000-0000-0000-000000000000@vm.example.com:443?encryption=aes-128-gcm&type=ws&security=tls&sni=vm.example.com&fp=chrome&path=%2Fws%3Fed%3D2048&host=cdn.example.com#VMess%20WS",
			map[string]string{"type": "vmess", "name": "VMess WS", "server": "vm.example.com", "port": "443", "uuid": zero, "cipher": "aes-128-gcm",
				"tls": "true", "sni": "vm.example.com", "fp": "chrome", "skip": "false", "ws.path": "/ws?ed=2048", "ws.host": "cdn.example.com"},
		},
		{
			"vmess tcp tls, chacha, skip verify",
			"vmess://00000000-0000-0000-0000-000000000000@vt.example.com:8443?encryption=chacha20-poly1305&type=tcp&security=tls&sni=vt.example.com&fp=firefox&allowInsecure=1#VMess%20TLS",
			map[string]string{"type": "vmess", "name": "VMess TLS", "server": "vt.example.com", "port": "8443", "uuid": zero, "cipher": "chacha20-poly1305",
				"tls": "true", "sni": "vt.example.com", "fp": "firefox", "skip": "true"},
		},
		{
			"vmess tcp without security",
			"vmess://00000000-0000-0000-0000-000000000000@vp.example.com:10086?encryption=auto&type=tcp#VMess%20TCP",
			map[string]string{"type": "vmess", "name": "VMess TCP", "server": "vp.example.com", "port": "10086", "uuid": zero, "cipher": "auto", "tls": "false"},
		},
		{
			// What the form writes after cutting a v2rayN JSON link into the URL form (Swift: testEveryMemberTheCoreReadsFromAV2rayNLinkIsMapped).
			"vmess cut from a v2rayN link",
			"vmess://00000000-0000-0000-0000-000000000000@[2001:db8::1]:8443?encryption=chacha20-poly1305&type=ws&host=h.example.com&path=%2Fp%3Fed%3D1&security=tls&sni=s.example.com&alpn=h2%2Chttp%2F1.1&fp=safari&pcs=b0c1d2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff&ed=2048&eh=X-Early&insecure=0&allowInsecure=true#Full",
			map[string]string{"type": "vmess", "name": "Full", "server": "2001:db8::1", "port": "8443", "cipher": "chacha20-poly1305", "tls": "true",
				"sni": "s.example.com", "alpn": "h2,http/1.1", "fp": "safari", "pin": "b0c1d2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff", "skip": "true", "ws.path": "/p?ed=1",
				"ws.host": "h.example.com", "ws.ed": "2048", "ws.ed.header": "X-Early"},
		},
		{
			"hysteria 2 with hop ports, obfs and bandwidth",
			"hysteria2://p%40ss%2Fw%3Ard%2B1@hy.example.com:443,20000-30000/?sni=hy.example.com&obfs=salamander&obfs-password=obfs%20pass&insecure=1&up=100&down=300#Hysteria%202",
			map[string]string{"type": "hysteria2", "name": "Hysteria 2", "server": "hy.example.com", "port": "443", "password": "p@ss/w:rd+1",
				"sni": "hy.example.com", "obfs": "salamander", "obfs.password": "obfs pass", "skip": "true", "ports": "10002",
				"up": "12500000", "down": "37500000"},
		},
		{
			"tuic with every option the form writes",
			"tuic://00000000-0000-0000-0000-000000000000:p%40ss%2Fw%3Ard%2B1@tu.example.com:443?congestion_control=bbr&udp_relay_mode=quic&reduce_rtt=1&sni=tu.example.com&allow_insecure=1#TUIC%20Full",
			map[string]string{"type": "tuic", "name": "TUIC Full", "server": "tu.example.com", "port": "443", "uuid": "00000000000000000000000000000000",
				"password": "p@ss/w:rd+1", "cc": "bbr", "udp.mode": "quic", "reduce.rtt": "true", "sni": "tu.example.com", "skip": "true"},
		},
		{
			"tuic bbr only",
			"tuic://00000000-0000-0000-0000-000000000000:sample-password@tb.example.com:443?congestion_control=bbr#TUIC%20BBR",
			map[string]string{"type": "tuic", "name": "TUIC BBR", "server": "tb.example.com", "password": "sample-password", "cc": "bbr", "udp.mode": "",
				"reduce.rtt": "false", "skip": "false"},
		},
		{
			"tuic cubic, no parameter",
			"tuic://00000000-0000-0000-0000-000000000000:sample-password@tc.example.com:4443#TUIC%20CUBIC",
			map[string]string{"type": "tuic", "name": "TUIC CUBIC", "server": "tc.example.com", "port": "4443", "password": "sample-password", "cc": "",
				"udp.mode": "", "reduce.rtt": "false", "skip": "false"},
		},
		{
			"anytls with sni and skip verify",
			"anytls://p%40ss%2Fw%3Ard%2B1@at.example.com:8443/?sni=at.example.com&insecure=1#AnyTLS",
			map[string]string{"type": "anytls", "name": "AnyTLS", "server": "at.example.com", "port": "8443", "password": "p@ss/w:rd+1",
				"sni": "at.example.com", "skip": "true", "pin": ""},
		},
		{
			"anytls bare",
			"anytls://sample-password@ap.example.com:443/#AnyTLS%20Plain",
			map[string]string{"type": "anytls", "name": "AnyTLS Plain", "server": "ap.example.com", "port": "443", "password": "sample-password",
				"sni": "", "skip": "false"},
		},
		{
			"trojan websocket",
			"trojan://p%40ss%20word@tj.example.com:443?type=ws&path=%2Ftrojan&host=cdn.example.com&sni=tj.example.com&fp=safari#Trojan",
			map[string]string{"type": "trojan", "name": "Trojan", "server": "tj.example.com", "port": "443", "password": "p@ss word",
				"sni": "tj.example.com", "fp": "safari", "skip": "false", "ws.path": "/trojan", "ws.host": "cdn.example.com"},
		},
		{
			"trojan tcp",
			"trojan://sample-password@[2001:db8::1]:443?type=tcp&fp=chrome#v6",
			map[string]string{"type": "trojan", "name": "v6", "server": "2001:db8::1", "port": "443", "password": "sample-password", "fp": "chrome"},
		},
		{
			"shadowsocks plain userinfo",
			"ss://aes-256-gcm:p%40ss%3Aw%2Bord%3D@ss.example.com:8388#SS",
			map[string]string{"type": "ss", "name": "SS", "server": "ss.example.com", "port": "8388", "method": "aes-256-gcm", "password": "p@ss:w+ord="},
		},
		{
			"shadowsocks 2022 key",
			"ss://2022-blake3-aes-128-gcm:XdA%2B1%2FYxcDRBjhsd0TQHmw%3D%3D@ss2.example.com:8388#SS%202022",
			map[string]string{"type": "ss", "name": "SS 2022", "server": "ss2.example.com", "port": "8388", "method": "2022-blake3-aes-128-gcm",
				"password": "XdA+1/YxcDRBjhsd0TQHmw=="},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := ParseLink(c.link)
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Unsupported) != 0 || d.Config == nil {
				t.Fatalf("not served: %v", d.Unsupported)
			}
			got := view(d)
			for k, want := range c.want {
				if got[k] != want {
					t.Errorf("%s = %q, want %q", k, got[k], want)
				}
			}
		})
	}
}
