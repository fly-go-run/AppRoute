package engine

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2L "github.com/fly-go-run/AppRoute/V2/lineprobe"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// LR1 (docs/specs/LR1-node-line.md): which line the path from this network to a node's server takes. The trace and the
// classification are V2/lineprobe's; this file finds the server of a node, caches what was measured and answers
// GET /proxies/{node}/line.

const (
	lineTTL           = 24 * time.Hour
	lineMaxTraces     = 4 // routers rate-limit ICMP
	lineTraceBudget   = 8 * time.Second
	lineConnectBudget = 3 * time.Second
	lineRetryPause    = time.Second
	lineChinaRuleSet  = "geoip-cn"
)

// lineTCPTypes are the node types whose transport is TCP: the gateway-takeover check connects to their server. Hysteria 2 and
// TUIC are UDP and skip it in v1.
var lineTCPTypes = map[string]bool{
	V2N.TypeShadowsocks: true, V2N.TypeVMess: true, V2N.TypeVLess: true, V2N.TypeTrojan: true, V2N.TypeAnyTLS: true,
	V2N.TypeSocks5: true, V2N.TypeHTTP: true,
}

// flights keeps what was measured for a key and lets the callers that ask for it at the same time share one measurement.
// A failed measurement is not kept.
type flights[K comparable, V any] struct {
	mu sync.Mutex
	m  map[K]*flight[V]
}

type flight[V any] struct {
	done chan struct{}
	val  V
	err  error
	at   time.Time
}

// get answers from the cache (younger than lineTTL) unless refresh, else joins the measurement in progress or starts one. The
// measurement runs under its own context, so the caller that started it going away does not cancel it for the others.
func (c *flights[K, V]) get(ctx context.Context, key K, refresh bool, run func() (V, error)) (V, time.Time, error) {
	c.mu.Lock()
	f := c.m[key]
	if f != nil && !f.isRunning() && (refresh || time.Since(f.at) >= lineTTL) {
		f = nil
	}
	if f == nil {
		f = &flight[V]{done: make(chan struct{})}
		if c.m == nil {
			c.m = map[K]*flight[V]{}
		}
		c.m[key] = f
		m := c.m
		go func() {
			f.val, f.err = run()
			f.at = time.Now()
			c.mu.Lock()
			if f.err != nil && m[key] == f {
				delete(m, key)
			}
			c.mu.Unlock()
			close(f.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.val, f.at, f.err
	case <-ctx.Done():
		var zero V
		return zero, time.Time{}, ctx.Err()
	}
}

func (f *flight[V]) isRunning() bool {
	select {
	case <-f.done:
		return false
	default:
		return true
	}
}

func (c *flights[K, V]) clear() {
	c.mu.Lock()
	c.m = nil
	c.mu.Unlock()
}

var (
	lineTraces   flights[netip.Addr, V2L.Path]
	lineConnects flights[netip.AddrPort, time.Duration]
	lineSlots    = make(chan struct{}, lineMaxTraces)

	// The seams of the tests.
	lineTrace   = V2L.Trace
	lineConnect = connectTimed
	lineResolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return resolveNodeServer(ctx, host, dnsV4)
	}
)

// clearLines drops every measurement: a different network is a different path (ChangeMajor).
func clearLines() {
	lineTraces.clear()
	lineConnects.clear()
}

// lineServer is the node whose server leaves this Mac for the exit: the node itself, or for a chained node (C1) its entry. nil
// for what has no line (DIRECT, REJECT, groups, Tailscale, a node without a server).
func lineServer(s *snapshot, x V2X.Exit) *V2N.Def {
	n, ok := x.(*nodeExit)
	if !ok || n.tailscale != nil || n.def.Server == "" {
		return nil
	}
	if n.def.DialerProxy == "" {
		return &n.def
	}
	entry, ok := s.Exit(n.def.DialerProxy)
	for i := 0; ok && entry != nil && i < 16; i++ {
		next := entry.Unwrap(V2X.TCP, false)
		if next == nil {
			break
		}
		entry = next
	}
	if en, ok := entry.(*nodeExit); ok && en.tailscale == nil && en.def.Server != "" {
		return &en.def
	}
	return nil
}

// serverInChina asks the geoip-cn rule set of the running configuration (the bundled snapshot, kept current by the rule-set
// updates). Without that set nothing is known, and the server counts as abroad.
func serverInChina(s *snapshot, ip netip.Addr) bool {
	set, ok := s.sets[lineChinaRuleSet]
	if !ok {
		return false
	}
	return set.Match(&V2R.Meta{Network: V2R.TCP, DstIP: ip})
}

// connectTimed is the time of one TCP connect to the server, by the core's own dial (the node's interface, never an app's flow).
func connectTimed(ctx context.Context, d *V2N.Def, ap netip.AddrPort) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, lineConnectBudget)
	defer cancel()
	start := time.Now()
	conn, err := (&netSockets{iface: d.Dial.Interface}).dial(ctx, []netip.AddrPort{ap}, preferNone)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	_ = conn.Close()
	return max(took, time.Microsecond), nil
}

// lineStation and lineResult are the JSON of the endpoint. Times are milliseconds; the server's station is named as the node
// writes its address.
type lineStation struct {
	Name string   `json:"name"`
	RTT  int      `json:"rtt,omitempty"`
	Hops []string `json:"hops"`
}

type lineResult struct {
	Line       string        `json:"line"`
	ISP        string        `json:"isp,omitempty"`
	RTT        int           `json:"rtt,omitempty"`
	Stations   []lineStation `json:"stations"`
	MeasuredAt int64         `json:"measuredAt"`
}

func lineMillis(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return max(int(d.Round(time.Millisecond)/time.Millisecond), 1)
}

// lineAnswer is the line of a node's server: resolved, traced (once per server address, shared by the nodes that have it),
// classified, and for a TCP node checked for a gateway that answers in the server's place.
func lineAnswer(ctx context.Context, s *snapshot, d *V2N.Def, refresh bool) (lineResult, error) {
	ip, err := lineAddress(ctx, d.Server)
	if err != nil {
		return lineResult{}, err
	}
	path, at, err := lineTraces.get(ctx, ip, refresh, func() (V2L.Path, error) {
		select {
		case lineSlots <- struct{}{}:
			defer func() { <-lineSlots }()
		case <-time.After(lineTraceBudget):
			return V2L.Path{}, errors.New("line trace queue is full")
		}
		tctx, cancel := context.WithTimeout(context.Background(), lineTraceBudget)
		defer cancel()
		path, err := lineTrace(tctx, ip)
		// Routers rate-limit ICMP: a trace in which no backbone router answered (repeated tests, several servers at once) would
		// be kept as 未识别 for a day. Trace once more after a pause; a second empty answer is what it is.
		if err == nil && V2L.Classify(path, false).Name == V2L.LineUnknown {
			select {
			case <-time.After(lineRetryPause):
				if again, err2 := lineTrace(tctx, ip); err2 == nil {
					path = again
				}
			case <-tctx.Done():
			}
		}
		return path, err
	})
	if err != nil {
		return lineResult{}, err
	}
	line := V2L.Classify(path, serverInChina(s, ip))
	if lineTCPTypes[d.Type] && d.Port > 0 && path.Reached {
		ap := netip.AddrPortFrom(ip, uint16(d.Port))
		took, _, cerr := lineConnects.get(ctx, ap, refresh, func() (time.Duration, error) {
			cctx, cancel := context.WithTimeout(context.Background(), lineConnectBudget+time.Second)
			defer cancel()
			return lineConnect(cctx, d, ap)
		})
		if cerr == nil && V2L.Takeover(path.RTT(), took) {
			line = line.Taken()
		}
	}
	out := lineResult{Line: line.Name, ISP: line.ISP, RTT: lineMillis(line.RTT), MeasuredAt: at.UnixMilli(), Stations: make([]lineStation, len(line.Stations))}
	for i, st := range line.Stations {
		name := st.Name
		if st.Server {
			name = d.Server
		}
		hops := make([]string, len(st.Hops))
		for j, h := range st.Hops {
			hops[j] = h.String()
		}
		out.Stations[i] = lineStation{Name: name, RTT: lineMillis(st.RTT), Hops: hops}
	}
	return out, nil
}

var (
	errLineIPv6    = errors.New("IPv4 servers only")
	errLineAddress = errors.New("The server address could not be resolved")
)

// lineAddress is the IPv4 address of a node's server: the literal, or the first address of the core's own resolver (never a
// fake IP).
func lineAddress(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); !ip.Is4() {
			return netip.Addr{}, errLineIPv6
		}
		return ip, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lineResolve(rctx, host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, errLineAddress
	}
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, errLineIPv6
}

// restLine answers GET /proxies/{node}/line?refresh=0|1. refresh=0 answers from the cache and measures only when there is
// nothing; refresh=1 measures again. 400: the exit has no line (a group, DIRECT, REJECT, Tailscale) or only an IPv6 server;
// 503 with a reason: the socket cannot be opened or the server cannot be resolved. Neither the node's credentials nor the hops
// are logged.
func restLine(w http.ResponseWriter, r *http.Request) {
	s, x, ok := restExitNamed(w, r)
	if !ok {
		return
	}
	d := lineServer(s, x)
	if d == nil {
		restError(w, http.StatusBadRequest, "No line")
		return
	}
	res, err := lineAnswer(r.Context(), s, d, r.URL.Query().Get("refresh") == "1")
	var socket *V2L.SocketError
	switch {
	case err == nil:
		restJSON(w, http.StatusOK, res)
	case errors.Is(err, errLineIPv6) || errors.Is(err, V2L.ErrUnsupported):
		restError(w, http.StatusBadRequest, "No line")
	case errors.As(err, &socket):
		restError(w, http.StatusServiceUnavailable, socket.Reason)
	case r.Context().Err() != nil:
		restError(w, http.StatusGatewayTimeout, "Timeout")
	case errors.Is(err, errLineAddress):
		restError(w, http.StatusServiceUnavailable, errLineAddress.Error())
	default:
		restError(w, http.StatusServiceUnavailable, "The line could not be measured")
	}
}
