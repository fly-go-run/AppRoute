package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2L "github.com/fly-go-run/AppRoute/V2/lineprobe"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// LR1 (docs/specs/LR1-node-line.md): the endpoint, the cache and the gateway-takeover check, against fakes of the trace, the
// resolver and the connect. The real traces of the classification are V2/lineprobe's tests.

type lineFixture struct {
	traces   atomic.Int32
	connect  atomic.Int64 // nanoseconds the fake connect takes; 0 fails it
	connects atomic.Int32
	server   netip.Addr
}

// withLineFake replaces the trace (the real trace of 198.51.100.28), the resolver (every name is that server) and the connect.
func withLineFake(t *testing.T) *lineFixture {
	t.Helper()
	f := &lineFixture{server: netip.MustParseAddr("198.51.100.28")}
	f.connect.Store(int64(160 * time.Millisecond))
	oldTrace, oldConnect, oldResolve := lineTrace, lineConnect, lineResolve
	lineTrace = func(_ context.Context, ip netip.Addr) (V2L.Path, error) {
		f.traces.Add(1)
		p := V2L.Path{Server: ip, Reached: true}
		for _, h := range []struct {
			ttl  int
			addr string
			ms   float64
		}{{1, "192.168.100.1", 5.2}, {2, "192.168.1.1", 5.1}, {3, "100.84.0.1", 8.4}, {7, "59.43.46.82", 30.7}, {10, "59.43.246.118", 160}, {14, ip.String(), 159.3}} {
			p.Hops = append(p.Hops, V2L.Hop{TTL: h.ttl, Addr: netip.MustParseAddr(h.addr), RTT: time.Duration(h.ms * float64(time.Millisecond))})
		}
		return p, nil
	}
	lineConnect = func(context.Context, *V2N.Def, netip.AddrPort) (time.Duration, error) {
		f.connects.Add(1)
		if d := time.Duration(f.connect.Load()); d > 0 {
			return d, nil
		}
		return 0, errors.New("refused")
	}
	lineResolve = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{f.server}, nil }
	clearLines()
	t.Cleanup(func() {
		lineTrace, lineConnect, lineResolve = oldTrace, oldConnect, oldResolve
		clearLines()
	})
	return f
}

type lineReply struct {
	Line       string `json:"line"`
	ISP        string `json:"isp"`
	RTT        int    `json:"rtt"`
	MeasuredAt int64  `json:"measuredAt"`
	Stations   []struct {
		Name string   `json:"name"`
		RTT  int      `json:"rtt"`
		Hops []string `json:"hops"`
	} `json:"stations"`
}

func lineGet(t *testing.T, port int, secret, node string, refresh bool) (int, lineReply, string) {
	t.Helper()
	url := "http://127.0.0.1:" + strconv.Itoa(port) + "/proxies/" + node + "/line?refresh=" + map[bool]string{false: "0", true: "1"}[refresh]
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out lineReply
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
	}
	return resp.StatusCode, out, string(body)
}

func TestLineEndpointClassifiesAndSharesOneTraceBetweenNodesOfAServer(t *testing.T) {
	f := withLineFake(t)
	port, secret := startCore(t, "MATCH,DIRECT")

	code, res, body := lineGet(t, port, secret, "HK-Reality", false)
	if code != 200 || res.Line != "CN2 GIA" || res.ISP != "电信" || res.RTT != 159 || res.MeasuredAt == 0 {
		t.Fatalf("answer %d %+v", code, res)
	}
	if len(res.Stations) != 3 || res.Stations[0].Name != "本地网络" || res.Stations[1].Name != "电信 CN2" || res.Stations[2].Name != "hk.example.com" ||
		res.Stations[0].RTT != 8 || res.Stations[2].RTT != 159 || len(res.Stations[0].Hops) != 3 {
		t.Fatalf("stations %+v", res.Stations)
	}
	// Neither a credential nor a node's secret is in the answer.
	for _, secretText := range []string{"11111111-1111", "secretpw", "ABCDEFGHIJ", "ab12"} {
		if strings.Contains(body, secretText) {
			t.Fatalf("answer holds %q: %s", secretText, body)
		}
	}

	// JP-Hy2 and the trojan node resolve to the same server: no second trace, the same time of measurement.
	code, again, _ := lineGet(t, port, secret, "JP-Hy2", false)
	if code != 200 || again.Line != "CN2 GIA" || again.MeasuredAt != res.MeasuredAt || again.Stations[2].Name != "jp.example.org" {
		t.Fatalf("answer %d %+v", code, again)
	}
	if code, _, _ = lineGet(t, port, secret, "SG-Trojan", false); code != 200 {
		t.Fatalf("answer %d", code)
	}
	if n := f.traces.Load(); n != 1 {
		t.Fatalf("%d traces for three nodes of one server, want 1", n)
	}
	// Only the TCP nodes were connected to (a Hysteria 2 node is UDP), and the vless and trojan nodes share one connect to
	// the same address and port.
	if n := f.connects.Load(); n != 1 {
		t.Fatalf("%d connects, want 1", n)
	}

	// refresh=1 measures again.
	if code, _, _ = lineGet(t, port, secret, "HK-Reality", true); code != 200 || f.traces.Load() != 2 {
		t.Fatalf("refresh: %d, %d traces", code, f.traces.Load())
	}
}

func TestLineGatewayTakeover(t *testing.T) {
	f := withLineFake(t)
	port, secret := startCore(t, "MATCH,DIRECT")

	f.connect.Store(int64(4 * time.Millisecond)) // round trip 159 ms, connect 4 ms
	if _, res, _ := lineGet(t, port, secret, "HK-Reality", false); res.Line != "网关接管" || len(res.Stations) != 3 {
		t.Fatalf("takeover: %+v", res)
	}
	f.connect.Store(int64(160 * time.Millisecond))
	if _, res, _ := lineGet(t, port, secret, "HK-Reality", true); res.Line != "CN2 GIA" {
		t.Fatalf("connect as slow as the round trip: %+v", res)
	}
	f.connect.Store(0) // the connect failed: no verdict, the trace's line
	if _, res, _ := lineGet(t, port, secret, "HK-Reality", true); res.Line != "CN2 GIA" {
		t.Fatalf("failed connect: %+v", res)
	}
	// A UDP node skips the check however fast a connect would be.
	f.connect.Store(int64(time.Millisecond))
	if _, res, _ := lineGet(t, port, secret, "JP-Hy2", true); res.Line != "CN2 GIA" {
		t.Fatalf("hysteria 2: %+v", res)
	}
}

func TestLineEndpointRefusesWhatHasNoLine(t *testing.T) {
	withLineFake(t)
	port, secret := startCore(t, "MATCH,DIRECT")
	for _, name := range []string{SelectGroup, "DIRECT", "REJECT"} {
		if code, _, _ := lineGet(t, port, secret, name, false); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	if code, _, _ := lineGet(t, port, secret, "no-such-node", false); code != http.StatusNotFound {
		t.Errorf("unknown node: %d, want 404", code)
	}
	// An unauthenticated request learns nothing.
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+strconv.Itoa(port)+"/proxies/HK-Reality/line", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without the secret: %d", resp.StatusCode)
	}
}

func TestLineSocketErrorIs503WithAReasonAndNothingIsCached(t *testing.T) {
	f := withLineFake(t)
	port, secret := startCore(t, "MATCH,DIRECT")
	lineTrace = func(context.Context, netip.Addr) (V2L.Path, error) {
		return V2L.Path{}, &V2L.SocketError{Reason: "the ICMP socket cannot be opened"}
	}
	code, _, body := lineGet(t, port, secret, "HK-Reality", false)
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "ICMP socket") {
		t.Fatalf("answer %d %s", code, body)
	}
	// The failure was not kept: the next ask measures.
	lineTrace = func(context.Context, netip.Addr) (V2L.Path, error) {
		f.traces.Add(1)
		return V2L.Path{Server: netip.MustParseAddr("198.51.100.28")}, nil
	}
	if code, res, _ := lineGet(t, port, secret, "HK-Reality", false); code != 200 || res.Line != "未识别" || res.RTT != 0 {
		t.Fatalf("answer %d %+v", code, res)
	}
}

// A server inside the geoip-cn set is a relay entry: 国内中转 whatever the path looks like. Without that set nothing is known
// and the server counts as abroad.
func TestLineServerInChinaIsARelay(t *testing.T) {
	withLineFake(t)
	def := ruleSetDef{Name: lineChinaRuleSet, Behavior: "ipcidr", Format: formatText}
	data, err := loadRuleSetBytes([]byte("198.51.100.0/24\n"), def)
	if err != nil {
		t.Fatal(err)
	}
	set := &ruleSet{def: def}
	set.data.Store(&ruleSetData{set: data})
	s := &snapshot{sets: map[string]*ruleSet{lineChinaRuleSet: set}}
	d := &V2N.Def{Server: "198.51.100.28", Type: V2N.TypeHysteria2}
	if res, err := lineAnswer(context.Background(), s, d, false); err != nil || res.Line != "国内中转" || res.ISP != "电信" {
		t.Fatalf("server in the set: %+v %v", res, err)
	}
	d.Server = "203.0.113.209"
	if res, err := lineAnswer(context.Background(), s, d, false); err != nil || res.Line != "CN2 GIA" {
		t.Fatalf("server outside the set: %+v %v", res, err)
	}
	if res, err := lineAnswer(context.Background(), &snapshot{}, &V2N.Def{Server: "198.51.100.28", Type: V2N.TypeHysteria2}, false); err != nil || res.Line != "CN2 GIA" {
		t.Fatalf("no set: %+v %v", res, err)
	}
}

// A major network change drops the measurements; a minor one keeps them.
func TestLineCacheClearedByAMajorNetworkChange(t *testing.T) {
	f := withLineFake(t)
	shortQuietWindow(t, time.Hour)
	target := newProbeTarget(t, true)
	useQuickProbe(t, target.url)
	port, secret := startCore(t, "MATCH,DIRECT")

	lineGet(t, port, secret, "HK-Reality", false)
	NetworkEvent(NetOnline, ChangeMinor)
	lineGet(t, port, secret, "HK-Reality", false)
	if n := f.traces.Load(); n != 1 {
		t.Fatalf("%d traces after a minor change, want 1", n)
	}
	NetworkEvent(NetOnline, ChangeMajor)
	lineGet(t, port, secret, "HK-Reality", false)
	if n := f.traces.Load(); n != 2 {
		t.Fatalf("%d traces after a major change, want 2", n)
	}
}

// A major change while no core runs (stopped, restarting) clears the measurements too.
func TestLineCacheClearedByAMajorNetworkChangeWhileTheCoreIsStopped(t *testing.T) {
	withLineFake(t)
	var traced atomic.Int32
	lineTrace = func(_ context.Context, ip netip.Addr) (V2L.Path, error) {
		traced.Add(1)
		// A backbone hop, so the empty-trace retry does not count here.
		return V2L.Path{Server: ip, Hops: []V2L.Hop{{TTL: 7, Addr: netip.MustParseAddr("59.43.46.82"), RTT: 30 * time.Millisecond}}}, nil
	}
	d := &V2N.Def{Server: "198.51.100.28", Type: V2N.TypeHysteria2}
	ask := func() {
		t.Helper()
		if _, err := lineAnswer(context.Background(), &snapshot{}, d, false); err != nil {
			t.Fatal(err)
		}
	}
	ask()
	ask()
	if traced.Load() != 1 {
		t.Fatalf("%d traces, want 1", traced.Load())
	}
	if running.Load() {
		t.Skip("a core is running")
	}
	NetworkEvent(NetOnline, ChangeMinor)
	ask()
	if traced.Load() != 1 {
		t.Fatalf("%d traces after a minor change, want 1", traced.Load())
	}
	NetworkEvent(NetOnline, ChangeMajor)
	ask()
	if traced.Load() != 2 {
		t.Fatalf("%d traces after a major change with no core, want 2", traced.Load())
	}
}

func TestLineAtMostFourTracesAtOnce(t *testing.T) {
	withLineFake(t)
	var running, peak atomic.Int32
	var mu sync.Mutex
	lineTrace = func(ctx context.Context, ip netip.Addr) (V2L.Path, error) {
		n := running.Add(1)
		defer running.Add(-1)
		mu.Lock()
		peak.Store(max(peak.Load(), n))
		mu.Unlock()
		time.Sleep(60 * time.Millisecond)
		return V2L.Path{Server: ip}, nil
	}
	var wg sync.WaitGroup
	for i := 1; i <= 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := netip.MustParseAddr("198.51.100." + strconv.Itoa(i))
			if _, err := lineAnswer(context.Background(), &snapshot{}, &V2N.Def{Server: ip.String(), Type: V2N.TypeHysteria2}, false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > lineMaxTraces || p < 2 {
		t.Fatalf("peak %d traces at once, want 2...%d", p, lineMaxTraces)
	}
}

func TestLineServerOfAnExit(t *testing.T) {
	plain := &nodeExit{def: V2N.Def{Name: "a", Type: V2N.TypeVLess, Server: "a.example.com", Port: 443}}
	entry := &nodeExit{def: V2N.Def{Name: "e", Type: V2N.TypeVLess, Server: "entry.example.com", Port: 443}}
	chained := &nodeExit{def: V2N.Def{Name: "c", Type: V2N.TypeVLess, Server: "landing.example.com", Port: 443, DialerProxy: "e"}}
	noServer := &nodeExit{def: V2N.Def{Name: "t", Type: "tailscale"}}
	s := &snapshot{exits: map[string]V2X.Exit{"a": plain, "e": entry, "c": chained, "t": noServer}}
	if d := lineServer(s, plain); d == nil || d.Server != "a.example.com" {
		t.Fatalf("plain: %+v", d)
	}
	if d := lineServer(s, chained); d == nil || d.Server != "entry.example.com" {
		t.Fatalf("chained node traces its entry: %+v", d)
	}
	if lineServer(s, noServer) != nil {
		t.Fatal("a node without a server has a line")
	}
	gone := &nodeExit{def: V2N.Def{Name: "g", Type: V2N.TypeVLess, Server: "g.example.com", DialerProxy: "missing"}}
	if lineServer(s, gone) != nil {
		t.Fatal("a chained node with no entry has a line")
	}
}

// A trace in which no backbone router answered (ICMP rate limits) is traced once more before it is kept.
func TestLineEmptyTraceIsTracedOnceMore(t *testing.T) {
	f := withLineFake(t)
	full := lineTrace
	lineTrace = func(ctx context.Context, ip netip.Addr) (V2L.Path, error) {
		if f.traces.Load() == 0 {
			f.traces.Add(1)
			return V2L.Path{Server: ip, Reached: true, Hops: []V2L.Hop{{TTL: 14, Addr: ip, RTT: 159 * time.Millisecond}}}, nil
		}
		return full(ctx, ip)
	}
	d := &V2N.Def{Server: "198.51.100.28", Type: V2N.TypeHysteria2}
	res, err := lineAnswer(context.Background(), &snapshot{}, d, false)
	if err != nil || res.Line != "CN2 GIA" || f.traces.Load() != 2 {
		t.Fatalf("answer %+v %v after %d traces", res, err, f.traces.Load())
	}
}
