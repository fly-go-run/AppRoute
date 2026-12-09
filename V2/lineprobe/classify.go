package lineprobe

import (
	"net/netip"
	"time"
)

// The lines a path can be classified as.
const (
	LineCN2GIA   = "CN2 GIA"
	LineCN2GT    = "CN2 GT"
	Line163      = "163"
	Line9929     = "联通 9929"
	Line4837     = "联通 4837"
	LineCMI      = "移动 CMI"
	LineCMNET    = "移动 CMNET"
	LineRelay    = "国内中转"
	LineTakeover = "网关接管"
	LineUnknown  = "未识别"
)

// The stations a path is grouped into besides the backbone runs, which are named after their backbone (`电信 163`).
const (
	StationLocal   = "本地网络"
	StationAbroad  = "境外"
	ispTelecom     = "电信"
	ispUnicom      = "联通"
	ispMobile      = "移动"
	nameCN2        = "电信 CN2"
	name163        = "电信 163"
	name4837       = "联通 4837"
	name9929       = "联通 9929"
	nameCMNET      = "移动 CMNET"
	nameCMI        = "移动 CMI"
	takeoverMinRTT = 40 * time.Millisecond
)

type backbone struct {
	station string // the station name, also the key of a backbone run
	isp     string
}

// backbones maps an address range to the backbone that runs it. First match wins, ranges do not overlap.
//
// The 联通 and 移动 ranges are not yet checked against real traces (the owner's home is 电信): treat them as a first guess and
// correct them when a trace from such a network is at hand.
var backbones = []struct {
	prefix netip.Prefix
	backbone
}{
	{netip.MustParsePrefix("202.97.0.0/16"), backbone{name163, ispTelecom}},   // AS4134 ChinaNet 163
	{netip.MustParsePrefix("59.43.0.0/16"), backbone{nameCN2, ispTelecom}},    // AS4809 CN2
	{netip.MustParsePrefix("219.158.0.0/16"), backbone{name4837, ispUnicom}},  // AS4837 China Unicom 169
	{netip.MustParsePrefix("218.105.0.0/16"), backbone{name9929, ispUnicom}},  // AS9929 China Unicom CUG
	{netip.MustParsePrefix("210.51.0.0/16"), backbone{name9929, ispUnicom}},   // AS9929
	{netip.MustParsePrefix("221.183.0.0/16"), backbone{nameCMNET, ispMobile}}, // AS9808 CMNET
	{netip.MustParsePrefix("223.120.0.0/16"), backbone{nameCMI, ispMobile}},   // AS58453 CMI
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func backboneOf(a netip.Addr) (backbone, bool) {
	for _, b := range backbones {
		if b.prefix.Contains(a) {
			return b.backbone, true
		}
	}
	return backbone{}, false
}

// isLocal: a private, shared (CGNAT), link-local or loopback address, which only this network or the one of the ISP's
// access uses.
func isLocal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// Station is a consecutive group of hops. Server is the last one: the server itself, which the caller names (as the node
// writes its address).
type Station struct {
	Name   string
	Server bool
	// RTT is the round trip of the last hop of the station that answered; 0 when none did (an unreached server).
	RTT  time.Duration
	Hops []netip.Addr
}

// Line is the classification of a path.
type Line struct {
	Name string
	// ISP is the carrier of the first backbone hop (电信, 联通 or 移动); empty when the path touches no known backbone.
	ISP string
	// RTT is the round trip to the server; 0 when it did not answer.
	RTT      time.Duration
	Stations []Station
}

// Classify names the line of a path. serverInChina says the server's address is in mainland China (a relay entry, whose
// onward path a traceroute cannot see). First match wins:
//
//	server in China                    国内中转
//	more CN2 hops than 163 hops        CN2 GIA
//	CN2 hops, at least as many 163     CN2 GT
//	163 hops only                      163
//	9929, 4837, CMI, CMNET             in that order
//	otherwise                          未识别
func Classify(p Path, serverInChina bool) Line {
	l := Line{RTT: p.RTT()}
	l.Stations = stations(p)
	// GT carries the domestic part on 163 and takes CN2 only at the border; GIA stays on CN2. A home line on 163 access often
	// shows one 202.97 router before it enters CN2, and only when that router happens to answer (ICMP rate limits), so CN2 vs
	// GT is decided by which backbone carries more of the path, not by whether a 163 hop was seen at all.
	seen := map[string]bool{}
	count := map[string]int{}
	for _, h := range p.Hops {
		if h.Addr == p.Server {
			continue
		}
		if b, ok := backboneOf(h.Addr); ok {
			seen[b.station] = true
			count[b.station]++
			if l.ISP == "" {
				l.ISP = b.isp
			}
		}
	}
	switch {
	case serverInChina:
		l.Name = LineRelay
	case seen[nameCN2] && count[nameCN2] > count[name163]:
		l.Name = LineCN2GIA
	case seen[nameCN2]:
		l.Name = LineCN2GT
	case seen[name163]:
		l.Name = Line163
	case seen[name9929]:
		l.Name = Line9929
	case seen[name4837]:
		l.Name = Line4837
	case seen[nameCMI]:
		l.Name = LineCMI
	case seen[nameCMNET]:
		l.Name = LineCMNET
	default:
		l.Name = LineUnknown
	}
	return l
}

// Takeover says a TCP connection to the server was answered by something nearer than the server: the ICMP round trip is
// long (at least 40 ms) while one TCP connect took less than a quarter of it. A transparent proxy on the router (passwall)
// answers the SYN itself while it leaves ICMP alone, so the trace looks right while the node's traffic is hijacked.
func Takeover(rtt, connect time.Duration) bool {
	return rtt >= takeoverMinRTT && connect > 0 && connect*4 < rtt
}

// Taken is the line of a hijacked connection; the stations stay, they are what the trace saw.
func (l Line) Taken() Line {
	l.Name = LineTakeover
	return l
}

// stations groups the hops of a path: the leading local hops, one station per run of the same backbone, 境外 for the public
// hops after the last backbone hop, and the server. Hops that are public and in no table before or between the backbone
// runs, and local hops after the first public one, belong to no station; missing hops are skipped.
func stations(p Path) []Station {
	hops := p.Hops
	var server *Hop
	if p.Reached && len(hops) > 0 && hops[len(hops)-1].Addr == p.Server {
		server = &hops[len(hops)-1]
		hops = hops[:len(hops)-1]
	}
	lastBackbone := -1
	for i, h := range hops {
		if _, ok := backboneOf(h.Addr); ok {
			lastBackbone = i
		}
	}
	var out []Station
	leading := true
	var run *Station // the open run: local hops while leading, or a backbone's
	runKey := ""
	closeRun := func() {
		if run != nil {
			out = append(out, *run)
			run, runKey = nil, ""
		}
	}
	add := func(key, name string, h Hop) {
		if run == nil || runKey != key {
			closeRun()
			run, runKey = &Station{Name: name}, key
		}
		run.Hops = append(run.Hops, h.Addr)
		run.RTT = h.RTT
	}
	for i, h := range hops {
		b, isBackbone := backboneOf(h.Addr)
		switch {
		case isBackbone:
			leading = false
			add(b.station, b.station, h)
		case isLocal(h.Addr):
			if leading {
				add(StationLocal, StationLocal, h)
			}
		default:
			if leading {
				closeRun()
				leading = false
			}
			if lastBackbone >= 0 && i > lastBackbone {
				add(StationAbroad, StationAbroad, h)
			} else {
				closeRun() // a public hop outside every table ends the run before it
			}
		}
	}
	closeRun()
	srv := Station{Server: true, Hops: []netip.Addr{p.Server}}
	if server != nil {
		srv.RTT = server.RTT
	}
	return append(out, srv)
}
