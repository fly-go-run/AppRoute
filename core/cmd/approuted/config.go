package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/fly-go-run/AppRoute/core/engine"
	"github.com/fly-go-run/AppRoute/core/router"
)

const (
	defaultFWMark      = 0x50005733 // keeps 0x00ff0000 clear for Tailscale connmark and differs from PassWall2 (0x50005732)
	defaultHomeDir     = "/var/lib/approuted"
	defaultSnapshotDir = "/usr/share/approuted/rulesets"
	defaultFakeIPRange = "198.18.0.1/16"
)

// Outbound modes, as on the Mac (UX8): 规则 keeps the rule area; 全局 / 直连 replace it with MATCH to 节点选择 / DIRECT.
// Device policies and strict destinations come first and apply in every mode. The mode is a Web UI switch, so it lives
// in home_dir rather than in the owner's YAML.
const (
	modeRule             = "rule"
	modeGlobal           = "global"
	modeDirect           = "direct"
	outboundModeFileName = "outbound-mode"
)

type Config struct {
	HomeDir     string `yaml:"home_dir"`
	SnapshotDir string `yaml:"snapshot_dir"`
	LogLevel    string `yaml:"log_level"`

	Inbound    InboundConfig    `yaml:"inbound"`
	DNS        DNSConfig        `yaml:"dns"`
	Controller ControllerConfig `yaml:"controller"`

	Devices            []router.DevicePolicy     `yaml:"devices"`
	StrictDestinations router.StrictDestinations `yaml:"strict_destinations"`
	// DHCPLeases is dnsmasq's lease file, read for device names in the Web UI (default /tmp/dhcp.leases).
	DHCPLeases string `yaml:"dhcp_leases"`

	// Nodes accepts share links (anytls://, vless://, hysteria2://, tuic://, trojan://, ss://, vmess://, socks5://, http://).
	Nodes []string `yaml:"nodes"`

	// Subscriptions are optional remote node sources.
	Subscriptions []SubscriptionConfig `yaml:"subscriptions"`

	// Groups adds custom select / url-test / fallback groups on top of built-in 节点选择 / 自动选择.
	Groups []engine.ProfileGroup `yaml:"groups"`

	// RuleSets overrides the built-in approute-rules set list when non-empty.
	RuleSets []engine.ProfileRuleSet `yaml:"rule_sets"`

	// IntranetDomains are suffixes routed DIRECT (e.g. "lan", "local").
	IntranetDomains []string `yaml:"intranet_domains"`

	// ProfileFile optionally loads an AppRoute profile.json exported from macOS (overrides inline groups/rule_sets).
	ProfileFile string `yaml:"profile_file"`

	// RulesFile optionally loads a rules text file; inline Rules are prepended before default rules.
	RulesFile string   `yaml:"rules_file"`
	Rules     []string `yaml:"rules"`

	// UseDefaultRules appends the built-in China-direct / Foreign-proxy rule chain (default: true).
	UseDefaultRules *bool `yaml:"use_default_rules"`

	// OutboundMode is read from home_dir/outbound-mode (rule / global / direct), never from the YAML.
	OutboundMode string `yaml:"-"`
}

type InboundConfig struct {
	RedirPort   int    `yaml:"redir_port"`
	TProxyPort  int    `yaml:"tproxy_port"`
	SocksListen string `yaml:"socks_listen"`
	FWMark      int    `yaml:"fwmark"`
	IPv6        bool   `yaml:"ipv6"`
}

type DNSConfig struct {
	Listen         string   `yaml:"listen"`
	Mode           string   `yaml:"mode"` // "real-ip" (default) | "fake-ip"
	FakeIPRange    string   `yaml:"fake_ip_range"`
	BlockHTTPSSVCB *bool    `yaml:"block_https_svcb"`
	FilterAAAA     *bool    `yaml:"filter_aaaa"`
	CNIPFallback   *string  `yaml:"cn_ip_fallback"` // ipcidr rule set name (default "geoip-cn"; "" disables)
	DirectServers  []string `yaml:"direct_servers"`
	RemoteDoH      []string `yaml:"remote_doh"`
	ReverseMapTTL  string   `yaml:"reverse_map_ttl"`
}

type ControllerConfig struct {
	Listen string `yaml:"listen"`
	Secret string `yaml:"secret"`
	// BasePath also serves the controller and its Web UI under this prefix, for a reverse proxy (uhttpd -F) that
	// forwards the full path, e.g. "/approute".
	BasePath string `yaml:"base_path"`
}

type SubscriptionConfig struct {
	ID       string `yaml:"id"`
	Name     string `yaml:"name"`
	URL      string `yaml:"url"`
	Interval int    `yaml:"interval"`
}

type loadedConfig struct {
	cfg             Config
	engineOpts      engine.Options
	devices         *router.DeviceTable
	dnsOpts         engine.RouterDNSOptions
	restartRequired []string
}

func loadConfig(path string) (*loadedConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	applyDefaults(&cfg)
	cfg.OutboundMode = readOutboundMode(cfg.HomeDir)
	return buildLoadedConfig(cfg)
}

// readOutboundMode returns the stored mode, or 规则 when there is none or it is not one of the three.
func readOutboundMode(home string) string {
	b, err := os.ReadFile(filepath.Join(home, outboundModeFileName))
	if err != nil {
		return modeRule
	}
	switch m := strings.TrimSpace(string(b)); m {
	case modeGlobal, modeDirect:
		return m
	default:
		return modeRule
	}
}

func writeOutboundMode(home, mode string) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	path := filepath.Join(home, outboundModeFileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(mode+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func applyDefaults(cfg *Config) {
	if cfg.HomeDir == "" {
		cfg.HomeDir = defaultHomeDir
	}
	if cfg.SnapshotDir == "" {
		cfg.SnapshotDir = defaultSnapshotDir
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.Inbound.FWMark == 0 {
		cfg.Inbound.FWMark = defaultFWMark
	}
	if cfg.DNS.Listen == "" {
		cfg.DNS.Listen = ":1053"
	}
	if cfg.DNS.Mode == "" {
		cfg.DNS.Mode = "real-ip"
	}
	if cfg.DNS.FakeIPRange == "" {
		cfg.DNS.FakeIPRange = defaultFakeIPRange
	}
	if len(cfg.DNS.DirectServers) == 0 {
		cfg.DNS.DirectServers = []string{"192.168.1.1:53", "119.29.29.29:53"}
	}
	if len(cfg.DNS.RemoteDoH) == 0 {
		cfg.DNS.RemoteDoH = []string{"https://1.1.1.1/dns-query"}
	}
	if cfg.DNS.BlockHTTPSSVCB == nil {
		t := true
		cfg.DNS.BlockHTTPSSVCB = &t
	}
	if cfg.DNS.FilterAAAA == nil {
		f := !cfg.Inbound.IPv6
		cfg.DNS.FilterAAAA = &f
	}
	if cfg.DNS.CNIPFallback == nil {
		s := "geoip-cn"
		cfg.DNS.CNIPFallback = &s
	}
	if cfg.Controller.Listen == "" {
		cfg.Controller.Listen = "127.0.0.1:9091"
	}
	if cfg.DHCPLeases == "" {
		cfg.DHCPLeases = "/tmp/dhcp.leases"
	}
	if cfg.UseDefaultRules == nil {
		t := true
		cfg.UseDefaultRules = &t
	}
}

func buildLoadedConfig(cfg Config) (*loadedConfig, error) {
	if cfg.DNS.Mode != "real-ip" && cfg.DNS.Mode != "fake-ip" {
		return nil, fmt.Errorf("dns.mode must be 'real-ip' or 'fake-ip', got %q", cfg.DNS.Mode)
	}
	devices, deviceRules, err := router.CompilePolicyTable(cfg.Devices, cfg.StrictDestinations)
	if err != nil {
		return nil, err
	}

	secrets := map[string]string{}
	var profileJSON string
	if cfg.ProfileFile != "" {
		b, err := os.ReadFile(cfg.ProfileFile)
		if err != nil {
			return nil, fmt.Errorf("read profile_file %s: %w", cfg.ProfileFile, err)
		}
		profileJSON = string(b)
	} else {
		prof := buildDefaultProfile(cfg, secrets)
		b, err := json.Marshal(prof)
		if err != nil {
			return nil, err
		}
		profileJSON = string(b)
	}

	var ruleLines []string
	ruleLines = append(ruleLines, deviceRules...)
	switch cfg.OutboundMode {
	case modeGlobal:
		ruleLines = append(ruleLines, "MATCH,"+engine.SelectGroup)
	case modeDirect:
		ruleLines = append(ruleLines, "MATCH,DIRECT")
	default:
		ruleArea, err := userRuleLines(cfg)
		if err != nil {
			return nil, err
		}
		ruleLines = append(ruleLines, ruleArea...)
	}
	if len(ruleLines) == 0 {
		ruleLines = append(ruleLines, "MATCH,"+engine.SelectGroup)
	}

	var reverseTTL time.Duration = 5 * time.Minute
	if cfg.DNS.ReverseMapTTL != "" {
		d, err := time.ParseDuration(cfg.DNS.ReverseMapTTL)
		if err != nil {
			return nil, fmt.Errorf("invalid dns.reverse_map_ttl %q: %w", cfg.DNS.ReverseMapTTL, err)
		}
		reverseTTL = d
	}

	shareLinks := strings.Join(cfg.Nodes, "\n")
	if strings.TrimSpace(shareLinks) == "" && len(cfg.Subscriptions) == 0 && cfg.ProfileFile == "" {
		return nil, errors.New("config must specify at least one entry in nodes, subscriptions, or profile_file")
	}

	_, portStr, err := net.SplitHostPort(cfg.Controller.Listen)
	if err != nil {
		return nil, fmt.Errorf("invalid controller.listen %q: %w", cfg.Controller.Listen, err)
	}
	ctrlPort, err := strconv.Atoi(portStr)
	if err != nil || ctrlPort <= 0 || ctrlPort > 65535 {
		return nil, fmt.Errorf("invalid controller port %q", portStr)
	}

	opts := engine.Options{
		HomeDir:          cfg.HomeDir,
		SnapshotDir:      cfg.SnapshotDir,
		ShareLinks:       shareLinks,
		Rules:            strings.Join(ruleLines, "\n"),
		Profile:          profileJSON,
		SecretURLs:       secrets,
		ControllerPort:   ctrlPort,
		ControllerAddr:   cfg.Controller.Listen,
		ControllerSecret: cfg.Controller.Secret,
		DirectDNS:        cfg.DNS.DirectServers,
		RemoteDoH:        cfg.DNS.RemoteDoH,
		DisableSystemDNS: true, // prevent OpenWrt /etc/resolv.conf -> dnsmasq -> approuted DNS loop
		DeferController:  true, // bind controller only after DNS/REDIRECT/TPROXY listeners are ready
	}

	dnsOpts := engine.RouterDNSOptions{
		FakeIP:         cfg.DNS.Mode == "fake-ip",
		BlockHTTPSSVCB: *cfg.DNS.BlockHTTPSSVCB,
		FilterAAAA:     *cfg.DNS.FilterAAAA,
		CNIPSet:        strings.TrimSpace(*cfg.DNS.CNIPFallback),
		ReverseMapTTL:  reverseTTL,
	}

	return &loadedConfig{
		cfg:        cfg,
		engineOpts: opts,
		devices:    devices,
		dnsOpts:    dnsOpts,
	}, nil
}

// userRuleLines is the rule area of 规则 mode: inline rules, then rules_file, then the built-in chain.
func userRuleLines(cfg Config) ([]string, error) {
	var lines []string
	for _, r := range cfg.Rules {
		if line := strings.TrimSpace(r); line != "" {
			lines = append(lines, line)
		}
	}
	if cfg.RulesFile != "" {
		b, err := os.ReadFile(cfg.RulesFile)
		if err != nil {
			return nil, fmt.Errorf("read rules_file %s: %w", cfg.RulesFile, err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
	}
	if *cfg.UseDefaultRules {
		lines = append(lines, defaultRouterRules()...)
	}
	return lines, nil
}

func buildDefaultProfile(cfg Config, secrets map[string]string) engine.Profile {
	p := engine.Profile{
		Version:         1,
		Groups:          append([]engine.ProfileGroup(nil), cfg.Groups...),
		IntranetDomains: append([]string(nil), cfg.IntranetDomains...),
	}
	for _, sub := range cfg.Subscriptions {
		id := strings.TrimSpace(sub.ID)
		if id == "" {
			id = strings.TrimSpace(sub.Name)
		}
		if id == "" || strings.TrimSpace(sub.URL) == "" {
			continue
		}
		interval := sub.Interval
		if interval <= 0 {
			interval = 86400
		}
		p.Subscriptions = append(p.Subscriptions, engine.ProfileSubscription{
			ID:       id,
			Name:     sub.Name,
			Interval: interval,
		})
		secrets[id] = strings.TrimSpace(sub.URL)
	}
	if len(cfg.RuleSets) > 0 {
		p.RuleSets = append([]engine.ProfileRuleSet(nil), cfg.RuleSets...)
	} else if *cfg.UseDefaultRules {
		p.RuleSets = defaultRouterRuleSets()
	}
	return p
}

// defaultRouterRuleSets matches the exact URLs in TransparentProxy/RuleSets/manifest.txt so offline snapshots load instantly.
func defaultRouterRuleSets() []engine.ProfileRuleSet {
	const base = "https://github.com/fly-go-run/approute-rules/raw/release/"
	domain := func(name, path string) engine.ProfileRuleSet {
		return engine.ProfileRuleSet{Name: name, URL: base + path, Behavior: "domain", Format: "text", Interval: 86400}
	}
	ipcidr := func(name, path string) engine.ProfileRuleSet {
		return engine.ProfileRuleSet{Name: name, URL: base + path, Behavior: "ipcidr", Format: "text", Interval: 86400}
	}
	return []engine.ProfileRuleSet{
		domain("geosite-private", "geosite/private.txt"),
		ipcidr("geoip-private", "geoip/private.txt"),
		domain("geosite-apple", "geosite/apple.txt"),
		domain("geosite-ai", "geosite/category-ai-!cn.txt"),
		domain("geosite-global", "geosite/geolocation-!cn.txt"),
		domain("geosite-cn", "geosite/cn.txt"),
		ipcidr("geoip-cn", "geoip/cn.txt"),
	}
}

func defaultRouterRules() []string {
	return []string{
		"RULE-SET,geosite-private,DIRECT",
		"RULE-SET,geoip-private,DIRECT,no-resolve",
		"RULE-SET,geosite-apple,DIRECT",
		"RULE-SET,geosite-ai," + engine.SelectGroup,
		"RULE-SET,geosite-global," + engine.SelectGroup,
		"DOMAIN-SUFFIX,cn,DIRECT",
		"RULE-SET,geosite-cn,DIRECT",
		"RULE-SET,geoip-cn,DIRECT",
		"MATCH," + engine.SelectGroup,
	}
}

func (l *loadedConfig) redactedSummary() map[string]any {
	out := map[string]any{
		"redirPort":        l.cfg.Inbound.RedirPort,
		"tproxyPort":       l.cfg.Inbound.TProxyPort,
		"socksListen":      l.cfg.Inbound.SocksListen,
		"fwmark":           fmt.Sprintf("0x%x", l.cfg.Inbound.FWMark),
		"ipv6":             l.cfg.Inbound.IPv6,
		"dnsListen":        l.cfg.DNS.Listen,
		"dnsMode":          l.cfg.DNS.Mode,
		"blockHTTPSSVCB":   l.dnsOpts.BlockHTTPSSVCB,
		"filterAAAA":       l.dnsOpts.FilterAAAA,
		"cnIPFallback":     l.dnsOpts.CNIPSet,
		"directServers":    l.cfg.DNS.DirectServers,
		"remoteDoH":        l.cfg.DNS.RemoteDoH,
		"controllerListen": l.cfg.Controller.Listen,
		"nodeCount":        len(l.cfg.Nodes),
		"devices":          l.cfg.Devices,
		"strictDomains":    l.cfg.StrictDestinations.Domains,
		"strictCIDRs":      l.cfg.StrictDestinations.CIDRs,
		"strictTarget":     l.strictTarget(),
		"outboundMode":     l.cfg.OutboundMode,
	}
	if len(l.restartRequired) > 0 {
		out["restartRequired"] = append([]string(nil), l.restartRequired...)
	}
	return out
}

// mergeReloadConfig keeps startup-only settings (listeners, fwmark, ipv6, dns mode/upstreams, controller)
// pinned to their running values so /router/config never reports unapplied settings as live, and returns
// the list of startup-only keys that changed in the reloaded file.
func mergeReloadConfig(running, next *loadedConfig) (*loadedConfig, []string) {
	if running == nil {
		return next, nil
	}
	effective := *next
	effective.cfg = next.cfg
	effective.dnsOpts = next.dnsOpts

	var pending []string
	if next.cfg.Inbound.RedirPort != running.cfg.Inbound.RedirPort {
		pending = append(pending, "inbound.redir_port")
	}
	if next.cfg.Inbound.TProxyPort != running.cfg.Inbound.TProxyPort {
		pending = append(pending, "inbound.tproxy_port")
	}
	if next.cfg.Inbound.SocksListen != running.cfg.Inbound.SocksListen {
		pending = append(pending, "inbound.socks_listen")
	}
	if next.cfg.Inbound.FWMark != running.cfg.Inbound.FWMark {
		pending = append(pending, "inbound.fwmark")
	}
	if next.cfg.Inbound.IPv6 != running.cfg.Inbound.IPv6 {
		pending = append(pending, "inbound.ipv6")
	}
	if next.cfg.DNS.Listen != running.cfg.DNS.Listen {
		pending = append(pending, "dns.listen")
	}
	if next.cfg.DNS.Mode != running.cfg.DNS.Mode {
		pending = append(pending, "dns.mode")
	}
	if next.cfg.DNS.FakeIPRange != running.cfg.DNS.FakeIPRange {
		pending = append(pending, "dns.fake_ip_range")
	}
	if !slices.Equal(next.cfg.DNS.DirectServers, running.cfg.DNS.DirectServers) {
		pending = append(pending, "dns.direct_servers")
	}
	if !slices.Equal(next.cfg.DNS.RemoteDoH, running.cfg.DNS.RemoteDoH) {
		pending = append(pending, "dns.remote_doh")
	}
	if next.cfg.Controller.Listen != running.cfg.Controller.Listen {
		pending = append(pending, "controller.listen")
	}
	if next.cfg.Controller.Secret != running.cfg.Controller.Secret {
		pending = append(pending, "controller.secret")
	}
	if next.cfg.Controller.BasePath != running.cfg.Controller.BasePath {
		pending = append(pending, "controller.base_path")
	}

	// Preserve actual running startup-only values.
	effective.cfg.Inbound = running.cfg.Inbound
	effective.cfg.DNS.Listen = running.cfg.DNS.Listen
	effective.cfg.DNS.Mode = running.cfg.DNS.Mode
	effective.cfg.DNS.FakeIPRange = running.cfg.DNS.FakeIPRange
	effective.cfg.DNS.DirectServers = append([]string(nil), running.cfg.DNS.DirectServers...)
	effective.cfg.DNS.RemoteDoH = append([]string(nil), running.cfg.DNS.RemoteDoH...)
	effective.cfg.Controller = running.cfg.Controller
	effective.dnsOpts.FakeIP = running.dnsOpts.FakeIP
	effective.restartRequired = pending
	return &effective, pending
}

// strictTarget is where strict destinations go; an empty target means the select group, as in router.CompilePolicyTable.
func (l *loadedConfig) strictTarget() string {
	if t := strings.TrimSpace(l.cfg.StrictDestinations.Target); t != "" {
		return t
	}
	return engine.SelectGroup
}
