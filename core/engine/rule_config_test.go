package engine

import "testing"

func tsProfile(t testing.TB, hostname string) string {
	return profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: true, Hostname: hostname}})
}

func tsOptions(t *testing.T, profile, rules string) Options {
	return Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: rules, Profile: profile, ControllerPort: 9090, ControllerSecret: "s"}
}

// tsConfig is what the native runtime is built from for o: the node definitions, the groups (the policy fallback groups
// included), the rules the matcher compiles and the Tailscale node (absent when off), as generic values so a test can walk them.
func tsConfig(t *testing.T, o Options) map[string]any {
	t.Helper()
	ns, info, err := buildNodeSet(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"rules": []any{}, "proxies": []any{}, "proxy-groups": []any{}}
	for _, r := range info.ruleTexts {
		cfg["rules"] = append(cfg["rules"].([]any), r)
	}
	for _, d := range ns.nodes {
		cfg["proxies"] = append(cfg["proxies"].([]any), map[string]any{"name": d.Name, "type": d.Type})
	}
	if ns.tailscale != nil {
		cfg["tailscale"] = ns.tailscale
	}
	for _, g := range append(append([]groupSpec(nil), ns.groups...), fallbackGroupConfigs(info.fallbackGroups, ns.targets)...) {
		members := map[string]any{"name": g.Name, "proxies": []any{}}
		for _, m := range g.Members {
			members["proxies"] = append(members["proxies"].([]any), m)
		}
		cfg["proxy-groups"] = append(cfg["proxy-groups"].([]any), members)
	}
	return cfg
}
