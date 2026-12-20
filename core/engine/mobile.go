package engine

import (
	"fmt"
	"net/netip"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

// Set by mobile platforms at process startup, before any worker starts.
var mobileMaintenance bool

// MobileRuntimeStats is a lightweight telemetry snapshot for mobile extensions (50 MiB Jetsam monitoring).
type MobileRuntimeStats struct {
	HeapAllocBytes uint64 `json:"heapAllocBytes"`
	HeapInuseBytes uint64 `json:"heapInuseBytes"`
	HeapSysBytes   uint64 `json:"heapSysBytes"`
	SysBytes       uint64 `json:"sysBytes"`
	NumGC          uint32 `json:"numGC"`
	Goroutines     int    `json:"goroutines"`
	ActiveConns    int64  `json:"activeConns"`
	UploadTotal    int64  `json:"uploadTotal"`
	DownloadTotal  int64  `json:"downloadTotal"`
	MemoryLimitMiB int64  `json:"memoryLimitMiB"`
	DefaultIface   string `json:"defaultIface,omitempty"`
}

// SetMobileTuning configures Go GC / memory limits and mobile-friendly socket keepalive intervals.
// Pass <= 0 for any argument to leave it unchanged.
func SetMobileTuning(memLimitMiB int, gogc int, keepAliveIdleSec int) {
	if memLimitMiB > 0 {
		debug.SetMemoryLimit(int64(memLimitMiB) * 1024 * 1024)
	}
	if gogc > 0 {
		debug.SetGCPercent(gogc)
	}
	if keepAliveIdleSec > 0 {
		SetTCPKeepAliveIdle(time.Duration(keepAliveIdleSec) * time.Second)
	}
}

// FreeOSMemory asks the Go runtime to run GC and aggressively return unused heap pages to the OS.
func FreeOSMemory() {
	debug.FreeOSMemory()
}

// RelieveMobileMemoryPressure samples only counters around an already admitted
// collection. Keep formatting after GC and avoid walking any connection tables.
// Go's memory-limit accounting (total - released) differs from iOS footprint.
func RelieveMobileMemoryPressure() string {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/gc/cycles/forced:gc-cycles"},
	}
	metrics.Read(samples)
	heap, released := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	managed := samples[2].Value.Uint64() - released
	FreeOSMemory()
	metrics.Read(samples)
	heapAfter, releasedAfter := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	managedAfter := samples[2].Value.Uint64() - releasedAfter
	inUse := heapAfter + samples[3].Value.Uint64()
	var mappings, rules, sets, exits int
	if s := cur.Load(); s != nil {
		rules, sets, exits = len(s.rules), len(s.sets), len(s.exits)
		if s.names != nil && s.names.pool != nil {
			mappings = s.names.pool.Len()
		}
	}
	return fmt.Sprintf("heapKiB=%d->%d goKiB=%d->%d releasedKiB=%d->%d inUseKiB=%d stacksKiB=%d gc=%d forced=%d goroutines=%d directUDP=%d fakeAnswers=%d fakeMappings=%d rules=%d sets=%d exits=%d",
		heap>>10, heapAfter>>10, managed>>10, managedAfter>>10, released>>10, releasedAfter>>10,
		inUse>>10, samples[4].Value.Uint64()>>10, samples[5].Value.Uint64(), samples[6].Value.Uint64(),
		runtime.NumGoroutine(), DirectUDPSocketStats().Active, RouterDNSStats().FakeIP, mappings, rules, sets, exits)
}

// GetMobileRuntimeStats reads current Go memory and live connection counters without taking heavy locks.
func GetMobileRuntimeStats() MobileRuntimeStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	tot := theConns.totals()
	limit := debug.SetMemoryLimit(-1)
	var limitMiB int64
	if limit > 0 && limit < (1<<60) {
		limitMiB = limit / (1024 * 1024)
	}
	return MobileRuntimeStats{
		HeapAllocBytes: ms.HeapAlloc,
		HeapInuseBytes: ms.HeapInuse,
		HeapSysBytes:   ms.HeapSys,
		SysBytes:       ms.Sys,
		NumGC:          ms.NumGC,
		Goroutines:     runtime.NumGoroutine(),
		ActiveConns:    theConns.count.Load(),
		UploadTotal:    tot.Upload,
		DownloadTotal:  tot.Download,
		MemoryLimitMiB: limitMiB,
		DefaultIface:   DefaultOutboundInterface(),
	}
}

// IsStrictDestination evaluates the currently registered strict-destination matcher (if any).
// In 仅 Tailscale mode (subscriptionsDormant), AppRoute proxy is off and strict destinations do not apply (matching macOS).
func IsStrictDestination(host string, ip netip.Addr) bool {
	if subscriptionsDormant.Load() {
		return false
	}
	fn := routerStrictMatcher.Load()
	if fn == nil {
		return false
	}
	return (*fn)(host, ip)
}

// SetStrictDestinations compiles a list of domain suffixes and IP/CIDR prefixes into a lock-free
// fail-closed strict destination matcher (used by iOS and standalone consumers). Empty lists clear it.
func SetStrictDestinations(domains []string, cidrs []string) error {
	matcher, err := compileStrictDestinations(domains, cidrs)
	if err != nil {
		return err
	}
	SetStrictDestinationMatcher(matcher)
	return nil
}

// ApplyMobile stages the matcher before any downloads. A failed routing update leaves both settings unchanged.
func ApplyMobile(shareLinks, rules, profile string, secrets map[string]string, domains, cidrs []string) (ApplyResult, error) {
	matcher, err := compileStrictDestinations(domains, cidrs)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("严格目的地无效：%w", err)
	}
	return applyWithSecrets(shareLinks, rules, profile, secrets, func() { SetStrictDestinationMatcher(matcher) })
}

func compileStrictDestinations(domains, cidrs []string) (func(string, netip.Addr) bool, error) {
	cleanDomains := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if d != "" {
			cleanDomains = append(cleanDomains, d)
		}
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for i, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if addr, width, ok := strings.Cut(s, "/"); ok {
			// Settings accepts Swift Int spellings such as /024 or /+64.
			// Normalize only the decimal width, including for saved profiles.
			// ParsePrefix still checks the address family and prefix bounds.
			if bits, err := strconv.Atoi(width); err == nil && bits >= 0 {
				s = addr + "/" + strconv.Itoa(bits)
			}
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("strict cidrs[%d]: %w", i, err)
			}
			prefixes = append(prefixes, p)
		} else {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("strict cidrs[%d]: %w", i, err)
			}
			ip = ip.Unmap()
			bits := 32
			if ip.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(ip, bits))
		}
	}
	if len(cleanDomains) == 0 && len(prefixes) == 0 {
		return nil, nil
	}
	return func(host string, ip netip.Addr) bool {
		if h := strings.ToLower(strings.Trim(strings.TrimSpace(host), ".")); h != "" {
			for _, d := range cleanDomains {
				if h == d || strings.HasSuffix(h, "."+d) {
					return true
				}
			}
		}
		if ip.IsValid() {
			u := ip.Unmap()
			for _, p := range prefixes {
				if p.Contains(u) {
					return true
				}
			}
		}
		return false
	}, nil
}
