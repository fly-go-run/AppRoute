package router

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/fly-go-run/AppRoute/core/engine"
)

// DevicePolicy defines per-LAN-device routing behavior (the router equivalent of macOS per-app policy).
type DevicePolicy struct {
	CIDR   string `yaml:"cidr" json:"cidr"`
	Name   string `yaml:"name" json:"name"`
	Policy string `yaml:"policy" json:"policy"` // target group/node, "DIRECT", or "REJECT"
	Strict bool   `yaml:"strict" json:"strict"` // fail-closed: never fall back to DIRECT
	Direct bool   `yaml:"direct" json:"direct"` // bypass all proxy rules
}

// StrictDestinations marks sensitive remote destinations (e.g. AI APIs or specific IPs like 160.79.104.10/32)
// as fail-closed: matching flows receive engine.FlagStrict and never leak to DIRECT even if a node fails.
type StrictDestinations struct {
	Target  string   `yaml:"target" json:"target"`   // optional policy target (default: 节点选择)
	Domains []string `yaml:"domains" json:"domains"` // domain suffixes (e.g. "anthropic.com", "claude.ai")
	CIDRs   []string `yaml:"cidrs" json:"cidrs"`     // IP/CIDR prefixes (e.g. "160.79.104.10/32")
}

type compiledDevice struct {
	prefix netip.Prefix
	name   string
	strict bool
	direct bool
}

// DeviceTable maps LAN client source IPs and sensitive destinations to router-level Identity and Flags.
type DeviceTable struct {
	entries       []compiledDevice
	strictCIDRs   []netip.Prefix
	strictDomains []string
}

// CompileDeviceTable parses and validates DevicePolicy entries (without strict destinations).
func CompileDeviceTable(policies []DevicePolicy) (*DeviceTable, []string, error) {
	return CompilePolicyTable(policies, StrictDestinations{})
}

// CompilePolicyTable compiles per-device policies and fail-closed strict destinations into a fast lookup table
// plus the corresponding SRC-IP-CIDR / DOMAIN-SUFFIX / IP-CIDR rule lines.
func CompilePolicyTable(policies []DevicePolicy, strict StrictDestinations) (*DeviceTable, []string, error) {
	t := &DeviceTable{entries: make([]compiledDevice, 0, len(policies))}
	var rules []string
	for i, p := range policies {
		prefix, err := parseIPOrCIDR(p.CIDR)
		if err != nil {
			return nil, nil, fmt.Errorf("devices[%d]: %w", i, err)
		}
		if p.Strict && p.Direct {
			return nil, nil, fmt.Errorf("devices[%d]: strict and direct cannot both be true", i)
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = prefix.String()
		}
		t.entries = append(t.entries, compiledDevice{
			prefix: prefix,
			name:   name,
			strict: p.Strict,
			direct: p.Direct,
		})
		if pol := strings.TrimSpace(p.Policy); pol != "" {
			rules = append(rules, fmt.Sprintf("SRC-IP-CIDR,%s,%s", prefix.String(), pol))
		}
	}

	target := strings.TrimSpace(strict.Target)
	if target == "" {
		target = engine.SelectGroup
	}
	for i, raw := range strict.CIDRs {
		prefix, err := parseIPOrCIDR(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("strict_destinations.cidrs[%d]: %w", i, err)
		}
		t.strictCIDRs = append(t.strictCIDRs, prefix)
		if prefix.Addr().Is6() {
			rules = append(rules, fmt.Sprintf("IP-CIDR6,%s,%s,no-resolve", prefix.String(), target))
		} else {
			rules = append(rules, fmt.Sprintf("IP-CIDR,%s,%s,no-resolve", prefix.String(), target))
		}
	}
	for _, raw := range strict.Domains {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if d == "" {
			continue
		}
		t.strictDomains = append(t.strictDomains, d)
		rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", d, target))
	}
	return t, rules, nil
}

func parseIPOrCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, fmt.Errorf("empty cidr")
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid cidr %q: %w", raw, err)
		}
		return p, nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid ip %q: %w", raw, err)
	}
	ip = ip.Unmap()
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(ip, bits), nil
}

// Lookup returns the Identity and Flags for a LAN client IP.
func (t *DeviceTable) Lookup(srcIP netip.Addr) (engine.Identity, engine.Flags) {
	return t.LookupFlow(srcIP, "", netip.Addr{})
}

// LookupFlow returns the Identity and Flags for a flow considering both LAN client policy and strict destinations.
// An explicit Direct device overrides strict destinations unless Strict is set on the device.
func (t *DeviceTable) LookupFlow(srcIP netip.Addr, dstHost string, dstIP netip.Addr) (engine.Identity, engine.Flags) {
	ip := srcIP.Unmap()
	id := engine.Identity{}
	if ip.IsValid() {
		id.Process = ip.String()
	}
	if t == nil {
		return id, 0
	}
	var flags engine.Flags
	if ip.IsValid() {
		for _, e := range t.entries {
			if e.prefix.Contains(ip) {
				id.Process = e.name
				if e.strict {
					flags |= engine.FlagStrict
				}
				if e.direct {
					flags |= engine.FlagDirect
				}
				break
			}
		}
	}
	if flags&engine.FlagDirect == 0 && t.IsStrictDestination(dstHost, dstIP) {
		flags |= engine.FlagStrict
	}
	return id, flags
}

// IsStrictDestination reports whether dstHost or dstIP matches the configured fail-closed strict destinations.
func (t *DeviceTable) IsStrictDestination(dstHost string, dstIP netip.Addr) bool {
	if t == nil {
		return false
	}
	if dstIP.IsValid() {
		ip := dstIP.Unmap()
		for _, p := range t.strictCIDRs {
			if p.Contains(ip) {
				return true
			}
		}
	}
	if dstHost != "" {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dstHost), "."))
		for _, d := range t.strictDomains {
			if h == d || strings.HasSuffix(h, "."+d) {
				return true
			}
		}
	}
	return false
}
