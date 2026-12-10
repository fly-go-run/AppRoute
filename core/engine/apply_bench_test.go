package engine

import (
	"fmt"
	"io"
	stdlog "log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Start, Stop and Apply on a configuration of the size and shape the product runs (docs/specs/TM1-typed-internal-model.md,
// Benchmark): about 150 nodes, a default-shaped profile (service select groups, regex region url-test groups, a fallback
// group, a chain through a url-test group, an app policy block that creates fallback groups), no rule sets, Tailscale off,
// background checks off, nothing on the network. Only the public Start / Stop / Apply API is used, so the file compiles
// on either side of a change to the engine's internals and the numbers can be compared.
//
//	go test ./engine -run '^$' -bench 'Start|Stop|Apply' -benchmem -count 10

const (
	benchNodeCount = 150
	benchPBK       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
	benchUUID      = "11111111-1111-1111-1111-111111111111"
)

// benchRegions name the nodes (HK-001 ...), and the region groups' filters pick them by that prefix.
var benchRegions = []string{"HK", "JP", "US"}

// benchLinks is n share-link nodes cycling through VLESS/Reality, Hysteria 2, Shadowsocks and Trojan, then one node with
// an option no outbound serves (a VLESS over gRPC). Landing-1 is the chain's landing node. variant moves one node's port, so
// two texts differ in exactly one node.
func benchLinks(n, variant int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		region := benchRegions[i%len(benchRegions)]
		name := fmt.Sprintf("%s-%03d", region, i)
		host := fmt.Sprintf("n%d.bench.example.com", i)
		port := 443
		if i == 5 {
			port += variant
		}
		switch i % 4 {
		case 0:
			fmt.Fprintf(&b, "vless://%s@%s:%d?security=reality&sni=www.microsoft.com&fp=chrome&pbk=%s&sid=ab12&type=tcp&flow=xtls-rprx-vision#%s\n", benchUUID, host, port, benchPBK, name)
		case 1:
			fmt.Fprintf(&b, "hysteria2://secretpw@%s:%d?sni=%s&insecure=1#%s\n", host, 8000+port, host, name)
		case 2:
			fmt.Fprintf(&b, "ss://YWVzLTI1Ni1nY206c2VjcmV0cHc@%s:%d#%s\n", host, 8000+port, name)
		default:
			fmt.Fprintf(&b, "trojan://secretpw@%s:%d?sni=%s#%s\n", host, port, host, name)
		}
	}
	fmt.Fprintf(&b, "vless://%s@landing.bench.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=%s&sid=ab12&type=tcp&flow=xtls-rprx-vision#Landing-1\n", benchUUID, benchPBK)
	fmt.Fprintf(&b, "vless://%s@grpc.bench.example.com:443?type=grpc&serviceName=bench&security=none#Unsupported-grpc\n", benchUUID)
	return b.String()
}

// benchSubscription is a Clash file of n nodes (the same four kinds), one of a type no outbound serves (ssr) among them.
func benchSubscription(n int) string {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for i := 1; i <= n; i++ {
		region := benchRegions[i%len(benchRegions)]
		name := fmt.Sprintf("%s-S%03d", region, i)
		host := fmt.Sprintf("s%d.bench.example.com", i)
		switch i % 4 {
		case 0:
			fmt.Fprintf(&b, "  - {name: %s, type: vless, server: %s, port: 443, uuid: %s, network: tcp, tls: true, udp: true, flow: xtls-rprx-vision, servername: www.microsoft.com, client-fingerprint: chrome, reality-opts: {public-key: %s, short-id: ab12}}\n", name, host, benchUUID, benchPBK)
		case 1:
			fmt.Fprintf(&b, "  - {name: %s, type: hysteria2, server: %s, port: 8443, password: secretpw, sni: %s, skip-cert-verify: true}\n", name, host, host)
		case 2:
			fmt.Fprintf(&b, "  - {name: %s, type: ss, server: %s, port: 8388, cipher: aes-256-gcm, password: secretpw, udp: true}\n", name, host)
		default:
			fmt.Fprintf(&b, "  - {name: %s, type: trojan, server: %s, port: 443, password: secretpw, sni: %s}\n", name, host, host)
		}
	}
	fmt.Fprintf(&b, "  - {name: Legacy-ssr, type: ssr, server: ssr.bench.example.com, port: 443, cipher: aes-256-cfb, password: secretpw, obfs: plain, protocol: origin}\n")
	return b.String()
}

// benchProfile is the default shape without rule sets (their parsing is constant work that would hide what changes):
// two service select groups, three regex region url-test groups, a fallback group and Landing-1 chained through the
// first region group.
func benchProfile(subscription bool) string {
	var groups []string
	for _, g := range []string{"其他国外 AI", "流媒体"} {
		groups = append(groups, fmt.Sprintf(`{"name":%q,"type":"select","members":["节点选择","自动选择","DIRECT"],"initial":"节点选择","filter":"","interval":0,"tolerance":0,"sources":[],"excludeFilter":""}`, g))
	}
	for i, region := range benchRegions {
		name := []string{"香港", "日本", "美国"}[i]
		groups = append(groups, fmt.Sprintf(`{"name":%q,"type":"url-test","members":[],"initial":"","filter":"^%s-","interval":0,"tolerance":0,"sources":[],"excludeFilter":""}`, name, region))
	}
	groups = append(groups, `{"name":"稳定","type":"fallback","members":["香港","日本","自动选择"],"initial":"","filter":"","interval":0,"tolerance":0,"sources":[],"excludeFilter":""}`)
	subs := "[]"
	if subscription {
		subs = `[{"id":"bench","name":"Bench","interval":86400}]`
	}
	return `{"version":1,"groups":[` + strings.Join(groups, ",") + `],"ruleSets":[],"systemDNSDomains":[],"chains":[{"node":"Landing-1","via":"香港"}],"subscriptions":` + subs + `,"localSources":[],"intranetDomains":[]}`
}

// benchRules holds an app policy block (two non-strict 代理 apps, which creates their fallback groups, and a strict one),
// two group rules, the iteration's own rule line and the final MATCH. i changes only that line.
func benchRules(i int) string {
	return strings.Join([]string{
		PolicyHeader,
		"IN-USER,com.bench.browser,日本" + FallbackSuffix,
		"PROCESS-PATH,/Applications/Bench.app/Contents/MacOS/Bench,香港" + FallbackSuffix,
		"IN-USER,com.bench.strict,美国",
		PolicyFooter,
		"DOMAIN-SUFFIX,openai.com,其他国外 AI",
		"DOMAIN-SUFFIX,netflix.com,流媒体",
		fmt.Sprintf("DOMAIN-SUFFIX,bench-%d.example.com,DIRECT", i),
		"MATCH,节点选择",
	}, "\n")
}

// benchOptions is the options of a fresh core with its own home directory. cached writes a subscription's cache file
// (fresh, so no refresh is due) before anything starts.
func benchOptions(b *testing.B, links string, cached bool) Options {
	b.Helper()
	home := b.TempDir()
	o := Options{HomeDir: home, ShareLinks: links, Rules: benchRules(0), Profile: benchProfile(cached), ControllerPort: freePortB(b), ControllerSecret: "bench"}
	if cached {
		dir := filepath.Join(home, subCacheDir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bench.yaml"), []byte(benchSubscription(benchNodeCount*7/8)), 0o600); err != nil {
			b.Fatal(err)
		}
		o.SecretURLs = map[string]string{"bench": "http://127.0.0.1:9/bench-subscription"}
	}
	// The one-line summaries of every start and apply would interleave with the result lines.
	previous := stdlog.Writer()
	stdlog.SetOutput(io.Discard)
	b.Cleanup(func() { stdlog.SetOutput(previous) })
	// The groups' automatic health checks (to the internet) would land in a measurement.
	setBackgroundChecks(false)
	b.Cleanup(func() { setBackgroundChecks(true) })
	return o
}

func freePortB(b *testing.B) int {
	b.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func BenchmarkStart(b *testing.B) {
	o := benchOptions(b, benchLinks(benchNodeCount, 0), false)
	b.Cleanup(Stop)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Start(o); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		Stop()
		b.StartTimer()
	}
}

func BenchmarkStop(b *testing.B) {
	o := benchOptions(b, benchLinks(benchNodeCount, 0), false)
	b.Cleanup(Stop)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		if _, err := Start(o); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		Stop()
	}
}

// BenchmarkApplySameNodes is the warm path: the same nodes and groups, a changed rule line.
func BenchmarkApplySameNodes(b *testing.B) {
	o := benchOptions(b, benchLinks(benchNodeCount, 0), false)
	if _, err := Start(o); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(Stop)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 1; i <= b.N; i++ {
		if _, err := Apply(o.ShareLinks, benchRules(i), o.Profile); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkApplyChangedNode alternates between two node sets that differ in one node: one node is replaced and the
// groups are rebuilt every time.
func BenchmarkApplyChangedNode(b *testing.B) {
	o := benchOptions(b, benchLinks(benchNodeCount, 0), false)
	if _, err := Start(o); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(Stop)
	sets := [2]string{benchLinks(benchNodeCount, 1), benchLinks(benchNodeCount, 0)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Apply(sets[i%2], o.Rules, o.Profile); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkApplyCachedSubscription is the warm Apply with most nodes coming from a subscription whose cache file is
// present (no network), so the subscription path is measured too.
func BenchmarkApplyCachedSubscription(b *testing.B) {
	o := benchOptions(b, benchLinks(benchNodeCount/8, 0), true)
	if _, err := Start(o); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(Stop)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 1; i <= b.N; i++ {
		if _, err := Apply(o.ShareLinks, benchRules(i), o.Profile); err != nil {
			b.Fatal(err)
		}
	}
}
