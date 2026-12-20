//go:build ios

package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef void (*approute_tun_write_batch_fn)(const unsigned char *packed, int totalLen);
static inline void approute_call_tun_write_batch(approute_tun_write_batch_fn fn, const unsigned char *packed, int totalLen) {
	fn(packed, totalLen);
}
*/
import "C"

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"unsafe"

	"github.com/fly-go-run/AppRoute/core/engine"
	"github.com/fly-go-run/AppRoute/core/tun"
)

var (
	tunMu    sync.Mutex
	tunStack *tun.Stack
)

// AppRouteCoreTUNStart starts the gVisor user-space TUN stack and binds it to the running core.
// `handler` receives batches of outbound L3 packets in flat packed wire format:
// repeated [uint8 proto (4 or 6)][uint32 little-endian length][packet bytes].
// Returns NULL on success, otherwise an error message (release with AppRouteCoreFree).
//
//export AppRouteCoreTUNStart
func AppRouteCoreTUNStart(mtu C.int, dnsIPv4, dnsIPv6 *C.char, fakeIP, filterAAAA C.int, handler C.approute_tun_write_batch_fn) *C.char {
	if handler == nil {
		return C.CString("tun write handler is required")
	}
	var dnsAddrs []netip.Addr
	for _, raw := range []string{goStringOrEmpty(dnsIPv4), goStringOrEmpty(dnsIPv6)} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return C.CString("invalid tunnel DNS address: " + err.Error())
		}
		dnsAddrs = append(dnsAddrs, ip.Unmap())
	}

	writeFn := handler
	cfg := tun.Config{
		MTU:      int(mtu),
		DNSAddrs: dnsAddrs,
		DNSOptions: engine.RouterDNSOptions{
			FakeIP:         fakeIP != 0,
			BlockHTTPSSVCB: true,
			FilterAAAA:     filterAAAA != 0,
			CNIPSet:        "geoip-cn",
		},
		WritePackedBatch: func(packed []byte) {
			if len(packed) == 0 {
				return
			}
			C.approute_call_tun_write_batch(writeFn, (*C.uchar)(unsafe.Pointer(&packed[0])), C.int(len(packed)))
		},
	}

	st, err := tun.New(cfg)
	if err != nil {
		return C.CString(err.Error())
	}

	tunMu.Lock()
	prev := tunStack
	tunStack = st
	tunMu.Unlock()
	if prev != nil {
		prev.Close()
	}
	return nil
}

// AppRouteCoreTUNStop shuts down the active TUN stack if one is running.
//
//export AppRouteCoreTUNStop
func AppRouteCoreTUNStop() {
	tunMu.Lock()
	st := tunStack
	tunStack = nil
	tunMu.Unlock()
	if st != nil {
		st.Close()
	}
}

// AppRouteCoreTUNInjectBatch injects a packed batch of inbound L3 packets from the platform TUN interface.
// Format: repeated [uint8 proto (ignored; inferred from IP version)][uint32 little-endian length][packet bytes].
//
//export AppRouteCoreTUNInjectBatch
func AppRouteCoreTUNInjectBatch(packed *C.uchar, totalLen C.int) {
	if packed == nil || totalLen <= 0 {
		return
	}
	tunMu.Lock()
	st := tunStack
	tunMu.Unlock()
	if st == nil {
		return
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(packed)), int(totalLen))
	off := 0
	for off+5 <= len(raw) {
		pktLen := int(binary.LittleEndian.Uint32(raw[off+1 : off+5]))
		off += 5
		if pktLen <= 0 || off+pktLen > len(raw) {
			break
		}
		st.InjectPacket(raw[off : off+pktLen])
		off += pktLen
	}
}

// AppRouteCoreSetMobileTuning configures Go memory limit (MiB), GC percent, and TCP keepalive idle seconds.
//
//export AppRouteCoreSetMobileTuning
func AppRouteCoreSetMobileTuning(memLimitMiB, gogc, keepAliveIdleSec C.int) {
	engine.SetMobileTuning(int(memLimitMiB), int(gogc), int(keepAliveIdleSec))
}

// AppRouteCoreFreeOSMemory asks the Go runtime to run GC and return unused heap memory to the OS.
//
//export AppRouteCoreFreeOSMemory
func AppRouteCoreFreeOSMemory() {
	engine.FreeOSMemory()
}

// AppRouteCoreSetDefaultInterface sets the default physical outbound interface (e.g. "en0", "pdp_ip0") for IP_BOUND_IF.
//
//export AppRouteCoreSetDefaultInterface
func AppRouteCoreSetDefaultInterface(ifName *C.char) {
	engine.SetDefaultOutboundInterface(goStringOrEmpty(ifName))
}

// AppRouteCoreSetSystemDNS sets the upstream system DNS server list from a JSON array of IP/host:port strings.
//
//export AppRouteCoreSetSystemDNS
func AppRouteCoreSetSystemDNS(serversJSON *C.char) *C.char {
	raw := strings.TrimSpace(goStringOrEmpty(serversJSON))
	if raw == "" || raw == "[]" {
		engine.SetSystemDNSServers(nil)
		return nil
	}
	var servers []string
	if err := json.Unmarshal([]byte(raw), &servers); err != nil {
		return C.CString(err.Error())
	}
	engine.SetSystemDNSServers(servers)
	return nil
}

// AppRouteCoreSetStrictDestinations configures fail-closed strict destinations from JSON {"domains":[...],"cidrs":[...]}.
//
//export AppRouteCoreSetStrictDestinations
func AppRouteCoreSetStrictDestinations(jsonConfig *C.char) *C.char {
	raw := strings.TrimSpace(goStringOrEmpty(jsonConfig))
	if raw == "" || raw == "{}" {
		_ = engine.SetStrictDestinations(nil, nil)
		return nil
	}
	var cfg mobileStrictConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return C.CString(err.Error())
	}
	if err := engine.SetStrictDestinations(cfg.Domains, cfg.CIDRs); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

type mobileStrictConfig struct {
	Domains []string `json:"domains"`
	CIDRs   []string `json:"cidrs"`
}

//export AppRouteCoreApplyMobile
func AppRouteCoreApplyMobile(shareLinks, rules, profile, secretURLs, strict *C.char, resultOut **C.char) *C.char {
	var cfg mobileStrictConfig
	if err := json.Unmarshal([]byte(goStringOrEmpty(strict)), &cfg); err != nil {
		return C.CString(err.Error())
	}
	secrets, err := engine.ParseSecretURLs(goStringOrEmpty(secretURLs))
	if err != nil {
		return C.CString(err.Error())
	}
	res, err := engine.ApplyMobile(goStringOrEmpty(shareLinks), goStringOrEmpty(rules), goStringOrEmpty(profile), secrets, cfg.Domains, cfg.CIDRs)
	if err != nil {
		return C.CString(err.Error())
	}
	if resultOut != nil {
		data, _ := json.Marshal(res)
		*resultOut = C.CString(string(data))
	}
	return nil
}

// AppRouteCoreRelieveMemoryPressure returns aggregate counters only. The
// caller owns the resulting string. Never hold tunMu during a collection.
//
//export AppRouteCoreRelieveMemoryPressure
func AppRouteCoreRelieveMemoryPressure() *C.char {
	tunMu.Lock()
	st := tunStack
	tunMu.Unlock()
	var stats tun.Stats
	if st != nil {
		stats = st.Stats()
	}
	report := engine.RelieveMobileMemoryPressure()
	return C.CString(fmt.Sprintf("%s tcp=%d udp=%d dnsQueries=%d dropped=%d", report,
		stats.ActiveTCP, stats.ActiveUDP, stats.DNSQueries, stats.Dropped))
}

// AppRouteCoreMobileRuntimeStats returns combined Go runtime memory stats and TUN packet stats as JSON.
//
//export AppRouteCoreMobileRuntimeStats
func AppRouteCoreMobileRuntimeStats() *C.char {
	type combined struct {
		engine.MobileRuntimeStats
		TUN *tun.Stats `json:"tun,omitempty"`
	}
	out := combined{MobileRuntimeStats: engine.GetMobileRuntimeStats()}
	tunMu.Lock()
	st := tunStack
	tunMu.Unlock()
	if st != nil {
		s := st.Stats()
		out.TUN = &s
	}
	data, _ := json.Marshal(out)
	return C.CString(string(data))
}

func goStringOrEmpty(s *C.char) string {
	if s == nil {
		return ""
	}
	return C.GoString(s)
}
