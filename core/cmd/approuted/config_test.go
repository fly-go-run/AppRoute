package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fly-go-run/AppRoute/core/engine"
	"github.com/fly-go-run/AppRoute/core/router"
)

func TestLoadConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlText := `
home_dir: ` + filepath.Join(dir, "state") + `
inbound:
  tproxy_port: 7893
  socks_listen: "127.0.0.1:7890"
dns:
  listen: "127.0.0.1:5353"
controller:
  listen: "0.0.0.0:9091"
devices:
  - cidr: "192.168.100.50/32"
    name: "AppleTV"
    policy: "节点选择"
    strict: true
nodes:
  - "socks5://127.0.0.1:1080#test-node"
`
	if err := os.WriteFile(cfgPath, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if loaded.cfg.Inbound.FWMark != defaultFWMark {
		t.Fatalf("expected default fwmark 0x%x, got 0x%x", defaultFWMark, loaded.cfg.Inbound.FWMark)
	}
	if loaded.cfg.Inbound.FWMark&0x00ff0000 != 0 {
		t.Fatalf("fwmark 0x%x overlaps Tailscale 0x00ff0000 mask", loaded.cfg.Inbound.FWMark)
	}
	if !loaded.engineOpts.DisableSystemDNS {
		t.Fatal("expected DisableSystemDNS=true to prevent OpenWrt dnsmasq loop")
	}
	if !loaded.engineOpts.DeferController {
		t.Fatal("expected DeferController=true so controller opens after data-plane inbounds")
	}
	if !loaded.dnsOpts.BlockHTTPSSVCB {
		t.Fatal("expected BlockHTTPSSVCB=true by default")
	}
	if !loaded.dnsOpts.FilterAAAA {
		t.Fatal("expected FilterAAAA=true when ipv6=false")
	}
	if _, err := engine.ParseProfile(loaded.engineOpts.Profile); err != nil {
		t.Fatalf("generated profile invalid: %v", err)
	}
	if !strings.Contains(loaded.engineOpts.Rules, "SRC-IP-CIDR,192.168.100.50/32,节点选择") {
		t.Fatalf("device rule missing from rules:\n%s", loaded.engineOpts.Rules)
	}
	if !strings.Contains(loaded.engineOpts.Rules, "RULE-SET,geosite-cn,DIRECT") {
		t.Fatalf("default rules missing:\n%s", loaded.engineOpts.Rules)
	}
}

func TestMergeReloadConfigPreservesStartupSettings(t *testing.T) {
	tTrue := true
	tFalse := false
	cn := "geoip-cn"
	empty := ""

	baseCfg := Config{
		Nodes: []string{"socks5://127.0.0.1:1080#NodeA"},
		Inbound: InboundConfig{
			RedirPort:   7894,
			TProxyPort:  7893,
			SocksListen: "127.0.0.1:7890",
			FWMark:      0x50005733,
			IPv6:        false,
		},
		DNS: DNSConfig{
			Listen:         ":1053",
			Mode:           "real-ip",
			BlockHTTPSSVCB: &tTrue,
			FilterAAAA:     &tTrue,
			CNIPFallback:   &cn,
			DirectServers:  []string{"192.168.1.1:53"},
			RemoteDoH:      []string{"https://1.1.1.1/dns-query"},
		},
		Controller: ControllerConfig{
			Listen: "0.0.0.0:9091",
			Secret: "old-secret",
		},
	}
	applyDefaults(&baseCfg)
	running, err := buildLoadedConfig(baseCfg)
	if err != nil {
		t.Fatalf("buildLoadedConfig(running): %v", err)
	}

	nextCfg := baseCfg
	nextCfg.Inbound.RedirPort = 9999
	nextCfg.Inbound.FWMark = 0x1234
	nextCfg.DNS.Mode = "fake-ip"
	nextCfg.DNS.DirectServers = []string{"223.5.5.5:53"}
	nextCfg.DNS.RemoteDoH = []string{"https://8.8.8.8/dns-query"}
	nextCfg.DNS.FilterAAAA = &tFalse
	nextCfg.DNS.CNIPFallback = &empty
	nextCfg.StrictDestinations = router.StrictDestinations{Domains: []string{"anthropic.com"}}
	applyDefaults(&nextCfg)
	next, err := buildLoadedConfig(nextCfg)
	if err != nil {
		t.Fatalf("buildLoadedConfig(next): %v", err)
	}

	eff, pending := mergeReloadConfig(running, next)
	// Startup-only settings must keep their running values in the effective config summary.
	if eff.cfg.DNS.Mode != "real-ip" || eff.dnsOpts.FakeIP {
		t.Fatalf("dns mode changed on hot reload: mode=%q fakeIP=%v", eff.cfg.DNS.Mode, eff.dnsOpts.FakeIP)
	}
	if eff.cfg.Inbound.RedirPort != 7894 || eff.cfg.Inbound.FWMark != 0x50005733 {
		t.Fatalf("inbound settings changed on hot reload: %+v", eff.cfg.Inbound)
	}
	if !slices.Equal(eff.cfg.DNS.DirectServers, []string{"192.168.1.1:53"}) {
		t.Fatalf("directServers changed on hot reload: %v", eff.cfg.DNS.DirectServers)
	}
	// Hot-reloadable settings must take effect immediately.
	if eff.dnsOpts.FilterAAAA != false || eff.dnsOpts.CNIPSet != "" {
		t.Fatalf("hot-reloadable DNS options did not update: %+v", eff.dnsOpts)
	}
	if !slices.Equal(eff.cfg.StrictDestinations.Domains, []string{"anthropic.com"}) {
		t.Fatalf("strict destinations did not update: %+v", eff.cfg.StrictDestinations)
	}
	for _, want := range []string{"inbound.redir_port", "inbound.fwmark", "dns.mode", "dns.direct_servers", "dns.remote_doh"} {
		if !slices.Contains(pending, want) {
			t.Fatalf("missing %q in restartRequired: %v", want, pending)
		}
	}
	summary := eff.redactedSummary()
	if summary["dnsMode"] != "real-ip" {
		t.Fatalf("summary dnsMode = %v, want real-ip", summary["dnsMode"])
	}
	if summary["filterAAAA"] != false {
		t.Fatalf("summary filterAAAA = %v, want false", summary["filterAAAA"])
	}
	if rr, ok := summary["restartRequired"].([]string); !ok || len(rr) != len(pending) {
		t.Fatalf("summary restartRequired = %#v, want %v", summary["restartRequired"], pending)
	}
}

func TestDefaultControllerListenIsLoopback(t *testing.T) {
	cfg := Config{Nodes: []string{"socks5://127.0.0.1:1080#NodeA"}}
	applyDefaults(&cfg)
	if cfg.Controller.Listen != "127.0.0.1:9091" {
		t.Fatalf("default controller.listen = %q, want 127.0.0.1:9091", cfg.Controller.Listen)
	}
	if !isLoopbackListen(cfg.Controller.Listen) || !isLoopbackListen("[::1]:9091") || !isLoopbackListen("localhost:9091") {
		t.Fatal("expected loopback controller addresses to be recognized as loopback")
	}
	if isLoopbackListen("0.0.0.0:9091") || isLoopbackListen(":9091") {
		t.Fatal("expected wildcard listen addresses to be recognized as non-loopback")
	}
}

func TestOutboundModeReplacesOnlyTheRuleArea(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlText := `
home_dir: ` + home + `
strict_destinations:
  domains: ["claude.ai"]
rules:
  - "DOMAIN-SUFFIX,example.com,DIRECT"
nodes:
  - "socks5://127.0.0.1:1080#test-node"
`
	if err := os.WriteFile(cfgPath, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		stored, mode, last string
		userRules          bool
	}{
		{"", modeRule, "MATCH," + engine.SelectGroup, true},
		{"bogus", modeRule, "MATCH," + engine.SelectGroup, true},
		{modeGlobal, modeGlobal, "MATCH," + engine.SelectGroup, false},
		{modeDirect, modeDirect, "MATCH,DIRECT", false},
	}
	for _, c := range cases {
		if c.stored != "" {
			if err := writeOutboundMode(home, c.stored); err != nil {
				t.Fatal(err)
			}
		}
		loaded, err := loadConfig(cfgPath)
		if err != nil {
			t.Fatalf("%s: loadConfig: %v", c.stored, err)
		}
		if loaded.cfg.OutboundMode != c.mode || loaded.redactedSummary()["outboundMode"] != c.mode {
			t.Fatalf("%s: mode %q, want %q", c.stored, loaded.cfg.OutboundMode, c.mode)
		}
		lines := strings.Split(loaded.engineOpts.Rules, "\n")
		if lines[len(lines)-1] != c.last {
			t.Fatalf("%s: last rule %q, want %q", c.stored, lines[len(lines)-1], c.last)
		}
		if !strings.Contains(lines[0], "claude.ai") {
			t.Fatalf("%s: strict destination must stay first, got %q", c.stored, lines[0])
		}
		if got := slices.Contains(lines, "DOMAIN-SUFFIX,example.com,DIRECT"); got != c.userRules {
			t.Fatalf("%s: user rules present=%v, want %v", c.stored, got, c.userRules)
		}
	}
}
