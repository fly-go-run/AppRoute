package engine

import (
	"fmt"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// MobileRuntimeStats is a lightweight telemetry snapshot for mobile extensions (50 MiB Jetsam monitoring).
type MobileRuntimeStats struct {
	HeapAllocBytes  uint64 `json:"heapAllocBytes"`
	HeapInuseBytes  uint64 `json:"heapInuseBytes"`
	HeapSysBytes    uint64 `json:"heapSysBytes"`
	SysBytes        uint64 `json:"sysBytes"`
	NumGC           uint32 `json:"numGC"`
	Goroutines      int    `json:"goroutines"`
	ActiveConns     int64  `json:"activeConns"`
	UploadTotal     int64  `json:"uploadTotal"`
	DownloadTotal   int64  `json:"downloadTotal"`
	MemoryLimitMiB  int64  `json:"memoryLimitMiB"`
	DefaultIface    string `json:"defaultIface,omitempty"`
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
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("strict cidrs[%d]: %w", i, err)
			}
			prefixes = append(prefixes, p)
		} else {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("strict cidrs[%d]: %w", i, err)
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
		SetStrictDestinationMatcher(nil)
		return nil
	}
	SetStrictDestinationMatcher(func(host string, ip netip.Addr) bool {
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
	})
	return nil
}
