package engine

import (
	"bufio"
	V2F "github.com/fly-go-run/AppRoute/V2/fakeip"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

type rememberedName struct {
	host  string
	until time.Time
}
type wildcardHost struct {
	suffix   string
	plusSelf bool
	ips      []netip.Addr
}

type nameTables struct {
	hosts     map[string][]netip.Addr // exact system hosts entries
	wildcards []wildcardHost          // "+." and "*." wildcard hosts entries
	pool      *V2F.Pool
	mu        sync.Mutex
	mapped    map[netip.Addr]rememberedName
}

func parseWildcardHost(pattern string) (suffix string, plusSelf bool, ok bool) {
	if strings.HasPrefix(pattern, "+.") {
		return strings.TrimPrefix(pattern[2:], "*."), true, true
	}
	if strings.HasPrefix(pattern, "*.") {
		return pattern[2:], false, true
	}
	return "", false, false
}

func (n *nameTables) addHost(name string, ip netip.Addr) {
	k := cleanName(name)
	ip = ip.Unmap()
	if suffix, plusSelf, ok := parseWildcardHost(k); ok {
		for i := range n.wildcards {
			if n.wildcards[i].suffix == suffix && n.wildcards[i].plusSelf == plusSelf {
				n.wildcards[i].ips = append(n.wildcards[i].ips, ip)
				return
			}
		}
		n.wildcards = append(n.wildcards, wildcardHost{suffix: suffix, plusSelf: plusSelf, ips: []netip.Addr{ip}})
		return
	}
	n.hosts[k] = append(n.hosts[k], ip)
}

func newNames() *nameTables {
	n := &nameTables{hosts: map[string][]netip.Addr{}, mapped: map[netip.Addr]rememberedName{}}
	// No DNS lookup is involved.
	if f, e := os.Open("/etc/hosts"); e == nil {
		defer f.Close()
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			line, _, _ := strings.Cut(scan.Text(), "#")
			parts := strings.Fields(line)
			if len(parts) < 2 {
				continue
			}
			ip, e := netip.ParseAddr(parts[0])
			if e != nil {
				continue
			}
			for _, name := range parts[1:] {
				n.addHost(name, ip)
			}
		}
	}
	return n
}
func (n *nameTables) Addresses(name string) []netip.Addr {
	name = cleanName(name)
	if ips, ok := n.hosts[name]; ok {
		return ips
	}
	if len(n.wildcards) == 0 {
		return nil
	}
	var best []netip.Addr
	score := -1
	for i := range n.wildcards {
		w := &n.wildcards[i]
		match := (len(name) > len(w.suffix) && name[len(name)-len(w.suffix)-1] == '.' && strings.HasSuffix(name, w.suffix)) ||
			(w.plusSelf && name == w.suffix)
		if match && len(w.suffix) > score {
			best, score = w.ips, len(w.suffix)
		}
	}
	return best
}
func (n *nameTables) Remember(ip netip.Addr, h string) {
	n.RememberFor(ip, h, 10*time.Second)
}

func (n *nameTables) RememberFor(ip netip.Addr, h string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if len(n.mapped) >= 4096 {
		var oldest netip.Addr
		var end time.Time
		for k, v := range n.mapped {
			if !now.Before(v.until) {
				delete(n.mapped, k)
			} else if !oldest.IsValid() || v.until.Before(end) {
				oldest, end = k, v.until
			}
		}
		if len(n.mapped) >= 4096 {
			delete(n.mapped, oldest)
		}
	}
	n.mapped[ip.Unmap()] = rememberedName{cleanName(h), now.Add(ttl)}
}
func (n *nameTables) Mapping() bool { return n != nil }
func (n *nameTables) IsFake(ip netip.Addr) bool {
	return n != nil && n.pool != nil && n.pool.IsFake(ip)
}
func (n *nameTables) HostByIP(ip netip.Addr) (string, bool) {
	if n == nil {
		return "", false
	}
	if n.pool != nil {
		if h, ok := n.pool.Host(ip); ok {
			return h, true
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	r, ok := n.mapped[ip.Unmap()]
	if ok && !time.Now().Before(r.until) {
		delete(n.mapped, ip.Unmap())
		return "", false
	}
	return r.host, ok
}
func (n *nameTables) HostAddr(h string) (netip.Addr, bool) {
	ips := n.Addresses(h)
	if len(ips) == 0 {
		return netip.Addr{}, false
	}
	return ips[0], true
}
func liveNames() *nameTables {
	if s := cur.Load(); s != nil {
		return s.names
	}
	return nil
}
