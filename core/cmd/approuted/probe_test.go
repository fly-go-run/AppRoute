package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	D "github.com/miekg/dns"
)

func TestProbeDNS(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode int
		ip    string
		want  bool
	}{
		{"servfail", D.RcodeServerFailure, "", false},
		{"empty", D.RcodeSuccess, "", false},
		{"sinkhole", D.RcodeSuccess, "0.0.0.0", false},
		{"fake", D.RcodeSuccess, "198.18.0.3", true},
		{"answer", D.RcodeSuccess, "192.0.2.1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := &D.Server{PacketConn: pc, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
				r := new(D.Msg).SetRcode(q, tc.rcode)
				if tc.ip != "" {
					r.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET}, A: net.ParseIP(tc.ip)}}
				}
				_ = w.WriteMsg(r)
			})}
			go server.ActivateAndServe()
			defer server.Shutdown()
			if err := probeDNS(pc.LocalAddr().(*net.UDPAddr).Port); (err == nil) != tc.want {
				t.Fatalf("probe err=%v", err)
			}
		})
	}
}

func TestDNSModeYAMLVariants(t *testing.T) {
	for _, raw := range []string{"dns: # DNS\n  mode: fake-ip", "dns: {mode: fake-ip}", "dns:\n  mode: 'fake-ip' # VPN"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte("nodes: ['socks5://127.0.0.1:1080']\n"+raw), 0600); err != nil {
			t.Fatal(err)
		}
		conf, err := loadConfig(path)
		if err != nil || !conf.dnsOpts.FakeIP || conf.cfg.DNS.Mode != "fake-ip" {
			t.Fatalf("input=%q err=%v", raw, err)
		}
	}
}
