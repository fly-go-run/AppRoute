package engine

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/anytls/anytlstest"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// TestDispatchBench measures the native socket-pair, rule, exit, relay and statistics path.
// Historical comparison binaries are fixed at their old revisions; this binary has only V2.
// APPROUTE_DISPATCH_BENCH=v2 enables it; RESULT lines report metrics. APPROUTE_DISPATCH_NODE
// picks direct, vless (Reality + Vision against Xray), ss, anytls or hy2.
//
//	APPROUTE_DISPATCH_BENCH=v2 APPROUTE_DISPATCH_NODE=vless go test ./engine -run TestDispatchBench -count=1 -v
func TestDispatchBench(t *testing.T) {
	impl := os.Getenv("APPROUTE_DISPATCH_BENCH")
	if impl != "v2" {
		t.Skip("set APPROUTE_DISPATCH_BENCH=v2")
	}
	kind := os.Getenv("APPROUTE_DISPATCH_NODE")
	if kind == "" {
		kind = "direct"
	}
	b := &dispBench{t: t, impl: impl, kind: kind}
	b.setup()
	b.start()
	t.Cleanup(Stop)
	// APPROUTE_DISPATCH_PHASES narrows a run to some of the phases (comma separated; default all).
	phase := func(name string) bool {
		p := os.Getenv("APPROUTE_DISPATCH_PHASES")
		return p == "" || strings.Contains(","+p+",", ","+name+",")
	}
	if phase("cold") {
		b.cold()
	}
	if phase("warm") {
		b.warm()
	}
	if phase("allocs") {
		b.allocs()
	}
	if phase("single") {
		b.throughput(1, 256<<20, "single", b.bulk, false)
	}
	if phase("16") {
		b.throughput(16, 64<<20, "16-streams", b.bulk, false)
	}
	if b.bulkTLS != 0 && phase("https") {
		b.throughput(1, 256<<20, "https-single", b.bulkTLS, true)
		b.throughput(16, 64<<20, "https-16-streams", b.bulkTLS, true)
	}
	if phase("memory") {
		b.memory()
	}
	if phase("memory-bulk") {
		b.memoryAfterBulk()
	}
	b.result("failures", b.failures)
	if b.failures != 0 {
		t.Errorf("benchmark incomplete: %d failed flows", b.failures)
	}
}

type dispBench struct {
	t          *testing.T
	impl, kind string
	link       string
	echo, bulk int
	bulkTLS    int // vless only: the bulk target behind TLS 1.3 (what Vision switches to direct copy for)
	ctl        int
	failures   int // flows that ended without an answer; a run with any is incomplete and left out of the table
}

func (b *dispBench) result(metric string, v any) {
	fmt.Printf("RESULT %s %s %s %v\n", b.impl, b.kind, metric, v)
}

// setup starts the destination and, for a node, its server, and makes the share link the core is started with.
func (b *dispBench) setup() {
	t := b.t
	switch b.kind {
	case "direct":
		b.echo, b.bulk = benchTargets(t)
	case "vless":
		e := vlesstest.Start(t)
		b.echo, b.bulk, b.bulkTLS = e.Echo, e.Bulk, e.BulkTLS
		b.link = vlessRealityLink(e)
	case "ss":
		e := vlesstest.Start(t)
		b.echo, b.bulk = e.Echo, e.Bulk
		host, port, _ := net.SplitHostPort(e.SS["aes-256-gcm"])
		b.link = fmt.Sprintf("ss://%s@%s:%s#bench", base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:"+vlesstest.SSPassword("aes-256-gcm"))), host, port)
	case "anytls":
		b.echo, b.bulk = benchTargets(t)
		s := anytlstest.Start(t, anytlstest.Options{})
		b.link = fmt.Sprintf("anytls://pw@127.0.0.1:%d?insecure=1#bench", s.Addr.Port)
	case "hy2":
		bin := filepath.Join(t.TempDir(), "hy2server")
		if out, err := exec.Command("go", "build", "-o", bin, "github.com/fly-go-run/AppRoute/V2/outbound/hy2test/cmd/hy2server").CombinedOutput(); err != nil {
			t.Fatalf("build server: %v\n%s", err, out)
		}
		cmd := exec.Command(bin, "-bbr")
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		var udp int
		var pin string
		for _, kv := range strings.Fields(line) {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "udp":
				udp, _ = strconv.Atoi(v)
			case "pin":
				pin = v
			case "echo":
				b.echo, _ = strconv.Atoi(v)
			case "bulk":
				b.bulk, _ = strconv.Atoi(v)
			}
		}
		b.link = fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?sni=localhost&pinSHA256=%s#bench", udp, pin)
	default:
		t.Fatalf("unknown node kind %q", b.kind)
	}
}

// vlessRealityLink is the share link of the Xray fixture's Reality + Vision inbound, as a node named bench.
func vlessRealityLink(e *vlesstest.Env) string {
	host, port, _ := net.SplitHostPort(e.RealityVision)
	return fmt.Sprintf("vless://%s@%s:%s?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&flow=xtls-rprx-vision#bench",
		vlesstest.UUID, host, port, vlesstest.ServerName, e.PublicKey, vlesstest.ShortID)
}

// start runs the core with every flow going to the node (or DIRECT).
func (b *dispBench) start() {
	rules := "MATCH,bench"
	links := b.link
	if b.kind == "direct" {
		rules, links = "MATCH,DIRECT", testLinks
	}
	b.ctl = freePort(b.t)
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: links, Rules: rules, ControllerPort: b.ctl, ControllerSecret: "bench"}); err != nil {
		b.t.Fatal(err)
	}
	// The groups' automatic health checks (to the internet, through the node) would land in a measurement: off.
	setBackgroundChecks(false)
	b.t.Cleanup(func() { setBackgroundChecks(true) })
}

// benchTargets: a TCP echo and a bulk source/sink (a 9-byte request: 'D' or 'U' and a size).
func benchTargets(t *testing.T) (echo, bulk int) {
	serve := func(h func(net.Conn)) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go h(c)
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	echo = serve(func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) })
	bulk = serve(func(c net.Conn) {
		defer c.Close()
		var hdr [9]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		size := int64(binary.BigEndian.Uint64(hdr[1:]))
		if hdr[0] == 'D' {
			buf := make([]byte, 64<<10)
			for sent := int64(0); sent < size; {
				chunk := buf
				if size-sent < int64(len(chunk)) {
					chunk = chunk[:size-sent]
				}
				k, err := c.Write(chunk)
				if err != nil {
					return
				}
				sent += int64(k)
			}
			return
		}
		if _, err := io.CopyN(io.Discard, c, size); err == nil {
			_, _ = c.Write([]byte{1})
		}
	})
	return
}

// open starts a flow to port the way the extension does and returns the app side.
func (b *dispBench) open(port int) net.Conn {
	fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 0, 0)
	if err != nil {
		b.t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "app")
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		b.t.Fatal(err)
	}
	return c
}

// firstByte: a new flow, from the open to the first echoed byte. A flow that fails is counted and has no time.
func (b *dispBench) firstByte() (time.Duration, bool) {
	start := time.Now()
	c := b.open(b.echo)
	defer c.Close()
	var x [1]byte
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write(x[:]); err != nil {
		b.fail("write", err, start)
		return 0, false
	}
	if _, err := io.ReadFull(c, x[:]); err != nil {
		b.fail("read", err, start)
		return 0, false
	}
	return time.Since(start), true
}

// fail counts a failed flow and says why for the first few (what it did, the error, how long it took).
func (b *dispBench) fail(what string, err error, start time.Time) {
	b.failures++
	if b.failures <= 5 {
		fmt.Printf("FAILURE %s %s %s: %v after %v\n", b.impl, b.kind, what, err, time.Since(start))
	}
}

// cold: the first flow after the node's session was dropped (resetNodeSessions, as a network change does), which has to set
// the session up again (TCP, TLS, QUIC, authentication as the protocol needs). Many samples: a p95 of eight is the maximum.
func (b *dispBench) cold() {
	for i := 0; i < 20; i++ {
		b.firstByte()
	}
	var ds []time.Duration
	for i := 0; i < 300; i++ {
		resetNodeSessions()
		if d, ok := b.firstByte(); ok {
			ds = append(ds, d)
		}
	}
	b.samples("cold", ds)
}

// samples reports the percentiles and keeps every raw sample (microseconds) on a RAW line.
func (b *dispBench) samples(name string, ds []time.Duration) {
	var raw []string
	for _, d := range ds {
		raw = append(raw, strconv.FormatInt(d.Microseconds(), 10))
	}
	fmt.Printf("RAW %s %s %s-us %s\n", b.impl, b.kind, name, strings.Join(raw, " "))
	slices.Sort(ds)
	if len(ds) == 0 {
		return
	}
	b.result(name+"-p50-ms", ms(ds[len(ds)/2]))
	b.result(name+"-p95-ms", ms(ds[len(ds)*95/100]))
	b.result(name+"-p99-ms", ms(ds[len(ds)*99/100]))
}

// warm: a new flow while the node's session is up.
func (b *dispBench) warm() {
	for i := 0; i < 50; i++ {
		b.firstByte()
	}
	var ds []time.Duration
	for i := 0; i < 2000; i++ {
		if d, ok := b.firstByte(); ok {
			ds = append(ds, d)
		}
	}
	b.samples("warm", ds)
}

// allocs: heap allocations of the whole process per flow of the loop above (the harness, the destination and the
// node's server count too, equally on both paths), and the bytes.
func (b *dispBench) allocs() {
	const n = 1000
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for i := 0; i < n; i++ {
		b.firstByte()
	}
	runtime.ReadMemStats(&m1)
	b.result("allocs-per-flow", (m1.Mallocs-m0.Mallocs)/n)
	b.result("alloc-bytes-per-flow", (m1.TotalAlloc-m0.TotalAlloc)/n)
}

// throughput moves size bytes down and up on each of streams concurrent flows, three times; the clock stops when the last
// byte of the transfer has arrived (a download) or its acknowledgement has (an upload).
func (b *dispBench) throughput(streams int, size int64, label string, port int, inner bool) {
	b.firstByte()
	for _, mode := range []byte{'D', 'U'} {
		var rates []float64
		var cpu time.Duration
		for run := 0; run < 3; run++ {
			cpu0 := cpuTime()
			start := time.Now()
			var endMu sync.Mutex
			var end time.Time
			finished := func() {
				now := time.Now()
				endMu.Lock()
				if now.After(end) {
					end = now
				}
				endMu.Unlock()
			}
			var wg sync.WaitGroup
			for i := 0; i < streams; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var c io.ReadWriteCloser = b.open(port)
					if inner {
						// The traffic of a browser: TLS 1.3 inside the flow, which Vision switches to direct copy.
						tc := tls.Client(c.(net.Conn), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
						if err := tc.Handshake(); err != nil {
							b.t.Error(err)
							return
						}
						c = tc
					}
					defer c.Close()
					var hdr [9]byte
					hdr[0] = mode
					binary.BigEndian.PutUint64(hdr[1:], uint64(size))
					if _, err := c.Write(hdr[:]); err != nil {
						b.t.Error(err)
						return
					}
					if mode == 'D' {
						if k, err := io.CopyN(io.Discard, c, size); err != nil || k != size {
							b.t.Errorf("download %d/%d: %v", k, size, err)
						}
						finished()
						return
					}
					buf := make([]byte, 64<<10)
					for sent := int64(0); sent < size; {
						chunk := buf
						if size-sent < int64(len(chunk)) {
							chunk = chunk[:size-sent]
						}
						k, err := c.Write(chunk)
						if err != nil {
							b.t.Error(err)
							return
						}
						sent += int64(k)
					}
					var ack [1]byte
					if _, err := io.ReadFull(c, ack[:]); err != nil {
						b.t.Errorf("upload ack: %v", err)
					}
					finished()
				}()
			}
			wg.Wait()
			rates = append(rates, float64(size)*float64(streams)/(1<<20)/end.Sub(start).Seconds())
			cpu += cpuTime() - cpu0
		}
		slices.Sort(rates)
		dir := map[byte]string{'D': "down", 'U': "up"}[mode]
		b.result(label+"-"+dir+"-MBps", fmt.Sprintf("%.0f", rates[1]))
		b.result(label+"-"+dir+"-cpu-ms-per-GB", fmt.Sprintf("%.0f", float64(cpu.Milliseconds())/(3*float64(size)*float64(streams)/(1<<30))))
	}
}

// memory: heap plus stacks of this process, and goroutines, per idle flow (one byte exchanged, then silence), as a
// browser's keep-alive pool holds them.
func (b *dispBench) memory() {
	const flows = 500
	time.Sleep(time.Second)
	base := heap()
	g0 := runtime.NumGoroutine()
	var cs []net.Conn
	for i := 0; i < flows; i++ {
		c := b.open(b.echo)
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		var x [1]byte
		_, _ = c.Write(x[:])
		_, _ = io.ReadFull(c, x[:])
		cs = append(cs, c)
	}
	time.Sleep(500 * time.Millisecond)
	b.result("memory-per-flow-KB", fmt.Sprintf("%.1f", float64(int64(heap())-int64(base))/flows/1024))
	b.result("goroutines-per-flow", fmt.Sprintf("%.2f", float64(runtime.NumGoroutine()-g0)/flows))
	for _, c := range cs {
		_ = c.Close()
	}
}

// memoryAfterBulk: what a flow holds once it has moved a burst of data and is idle again, as a browser's keep-alive
// connection does after a page: a 1 MiB exchange (and a little) on each of 200 flows, then silence.
func (b *dispBench) memoryAfterBulk() {
	const flows = 200
	payload := make([]byte, 1<<20+777) // not a multiple of any buffer: a real response ends wherever it ends
	time.Sleep(time.Second)
	base := heap()
	g0 := runtime.NumGoroutine()
	var cs []net.Conn
	for i := 0; i < flows; i++ {
		c := b.open(b.echo)
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		go func() { _, _ = c.Write(payload) }()
		if _, err := io.ReadFull(c, make([]byte, len(payload))); err != nil {
			b.failures++
		}
		cs = append(cs, c)
	}
	time.Sleep(500 * time.Millisecond)
	b.result("memory-after-bulk-per-flow-KB", fmt.Sprintf("%.1f", float64(int64(heap())-int64(base))/flows/1024))
	b.result("goroutines-after-bulk-per-flow", fmt.Sprintf("%.2f", float64(runtime.NumGoroutine()-g0)/flows))
	for _, c := range cs {
		_ = c.Close()
	}
}

func ms(d time.Duration) string { return fmt.Sprintf("%.3f", float64(d)/float64(time.Millisecond)) }
func cpuTime() time.Duration {
	var r syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r)
	return time.Duration(r.Utime.Sec+r.Stime.Sec)*time.Second + time.Duration(r.Utime.Usec+r.Stime.Usec)*time.Microsecond
}
func heap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}
