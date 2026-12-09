package engine

import (
	"errors"
	"fmt"
	V2D "github.com/fly-go-run/AppRoute/V2/dns"
	"gopkg.in/yaml.v3"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The DNS tests describe the resolvers in the mihomo-style `dns:` section they were written in (nameserver strings, a
// nameserver-policy map); newDNSSet reads it into the typed config the product builds from (dnsConfig), through
// parseDNSServers. The product itself has no strings to read (nativeDNSConfig is typed).

func parseDNSServers(list []string) ([]V2D.Server, error) {
	var out []V2D.Server
	for _, raw := range list {
		if raw == "system" {
			out = append(out, V2D.Server{Kind: V2D.System})
			continue
		}
		s := V2D.Server{Kind: V2D.UDP}
		addr := raw
		if strings.Contains(raw, "://") {
			u, e := url.Parse(raw)
			if e != nil {
				return nil, errors.New("invalid DNS server")
			}
			switch u.Scheme {
			case "udp":
				s.Kind = V2D.UDP
			case "tcp":
				s.Kind = V2D.TCP
			case "tls":
				s.Kind = V2D.TLS
			case "https":
				s.Kind = V2D.HTTPS
			default:
				return nil, errors.New("unsupported DNS transport")
			}
			if u.Fragment != "" || u.User != nil {
				return nil, errors.New("unsupported DNS server options")
			}
			if s.Kind == V2D.HTTPS {
				s.Addr = raw
				out = append(out, s)
				continue
			}
			addr = u.Host
		}
		if _, _, e := net.SplitHostPort(addr); e != nil {
			port := "53"
			if s.Kind == V2D.TLS {
				port = "853"
			}
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), port)
		}
		s.Addr = addr
		out = append(out, s)
	}
	return out, nil
}

func newDNSSet(raw []byte) (*dnsSet, error) {
	var in struct {
		DNS struct {
			Servers   []string       `yaml:"nameserver"`
			Direct    []string       `yaml:"direct-nameserver"`
			Bootstrap []string       `yaml:"default-nameserver"`
			Node      []string       `yaml:"proxy-server-nameserver"`
			Policy    map[string]any `yaml:"nameserver-policy"`
		} `yaml:"dns"`
	}
	if e := yaml.Unmarshal(raw, &in); e != nil {
		return nil, errors.New("invalid DNS configuration")
	}
	var c dnsConfig
	var e error
	for _, part := range []struct {
		dst *[]V2D.Server
		src []string
	}{{&c.Main, in.DNS.Servers}, {&c.Direct, in.DNS.Direct}, {&c.Bootstrap, in.DNS.Bootstrap}, {&c.Node, in.DNS.Node}} {
		if *part.dst, e = parseDNSServers(part.src); e != nil {
			return nil, e
		}
	}
	for pattern, v := range in.DNS.Policy {
		var servers []string
		switch v := v.(type) {
		case string:
			servers = []string{v}
		case []any:
			for _, x := range v {
				z, ok := x.(string)
				if !ok {
					return nil, errors.New("invalid DNS policy")
				}
				servers = append(servers, z)
			}
		default:
			return nil, errors.New("invalid DNS policy")
		}
		sv, e := parseDNSServers(servers)
		if e != nil {
			return nil, e
		}
		c.Policy = append(c.Policy, dnsPolicy{Pattern: pattern, Servers: sv})
	}
	return newDNSSetFromConfig(c)
}

func setSystemDNSSource(t *testing.T, conf, port string) {
	t.Helper()
	set := func(c, p string) { systemDNS.mu.Lock(); systemDNS.path, systemDNS.port = c, p; systemDNS.mu.Unlock() }
	set(conf, port)
	t.Cleanup(func() { set(hermetic.resolv, strconv.Itoa(hermetic.stub.port)) })
}
func testNativeDNS(t *testing.T, config map[string]any) *dnsSet {
	t.Helper()
	raw, e := yaml.Marshal(map[string]any{"dns": config})
	if e != nil {
		t.Fatal(e)
	}
	s, e := newDNSSet(raw)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.close)
	return s
}
func TestV2DNSResolversAreIsolated(t *testing.T) {
	srv := newTestDNS(t, "192.0.2.1")
	s := testNativeDNS(t, map[string]any{"nameserver": []string{srv.addr}})
	lookup := func(r *V2D.Resolver) {
		t.Helper()
		ip, e := r.LookupIP(t.Context(), "iso.example.test", V2D.V4)
		if e != nil || len(ip) != 1 || ip[0].String() != "192.0.2.1" {
			t.Fatalf("%v %v", ip, e)
		}
	}
	lookup(s.plain)
	lookup(s.plain)
	lookup(s.direct)
	lookup(s.bootstrap)
	if srv.total() != 3 {
		t.Fatalf("roles share cache: upstream=%d", srv.total())
	}
	s.clear()
	lookup(s.plain)
	lookup(s.direct)
	lookup(s.bootstrap)
	if srv.total() != 6 {
		t.Fatalf("clear did not reach all roles: %d", srv.total())
	}
}
func TestV2DNSSystemRoles(t *testing.T) {
	pub, a, b := newTestDNS(t, "192.0.2.1"), newTestDNS(t, "192.0.2.2"), newTestDNS(t, "192.0.2.3")
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if e := os.WriteFile(conf, []byte("nameserver 127.0.0.1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	setSystemDNSSource(t, conf, strconv.Itoa(a.port))
	s := testNativeDNS(t, map[string]any{"nameserver": []string{pub.addr}, "direct-nameserver": []string{"system"}, "nameserver-policy": map[string]any{"+.sys.test": "system"}})
	check := func(r *V2D.Resolver, h, want string) {
		t.Helper()
		ip, e := r.LookupIP(t.Context(), h, V2D.V4)
		if e != nil || len(ip) != 1 || ip[0].String() != want {
			t.Fatalf("%s: %v %v", h, ip, e)
		}
	}
	check(s.plain, "a.example.test", "192.0.2.1")
	check(s.plain, "a.sys.test", "192.0.2.2")
	check(s.direct, "b.example.test", "192.0.2.2")
	check(s.bootstrap, "node.sys.test", "192.0.2.2")
	setSystemDNSSource(t, conf, strconv.Itoa(b.port))
	s.reset()
	check(s.direct, "b.example.test", "192.0.2.3")
	check(s.plain, "a.sys.test", "192.0.2.3")
}
func TestNativeDNSRejectsUnsupportedWithoutFallback(t *testing.T) {
	for _, server := range []string{"quic://127.0.0.1:853", "udp://127.0.0.1:53#proxy"} {
		if _, e := parseDNSServers([]string{server}); e == nil {
			t.Fatal(server)
		}
	}
	if _, e := newDNSSet([]byte("dns: {nameserver: []}")); !errors.Is(e, V2D.ErrNoServers) {
		t.Fatal(e)
	}
}
func TestNativeDNSLiteralsAndErrors(t *testing.T) {
	if ips, e := lookupNative(t.Context(), "plain", "203.0.113.5", V2D.V4); e != nil || fmt.Sprint(ips) != "[203.0.113.5]" {
		t.Fatalf("%v %v", ips, e)
	}
	if _, e := lookupNative(t.Context(), "plain", "203.0.113.5", V2D.V6); !errors.Is(e, V2D.ErrNoAddress) {
		t.Fatal(e)
	}
}
