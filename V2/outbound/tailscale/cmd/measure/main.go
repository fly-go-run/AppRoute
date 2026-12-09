// Command measure runs the Tailscale node of this package, as a plain program (no test process, so tsnet starts all of
// its machinery), against a lab control server (lab.TestServe) and reports time, memory and throughput. It is the
// measurement tool of V2-R7 and the way to run the shipped build's tags for real; it is not part of any product.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

func rssMB() float64 {
	out, _ := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	kb, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return float64(kb) / 1024
}

func main() {
	control := flag.String("control", "", "control URL")
	dir := flag.String("dir", "", "state dir")
	peer := flag.String("peer", "", "peer tailnet IPv4")
	bulk := flag.Int("bulk", 0, "MB to echo through the peer")
	conns := flag.Int("conns", 0, "new-connection latency samples")
	udp := flag.Int("udp", 0, "UDP echo round trips")
	idle := flag.Duration("idle", 8*time.Second, "idle time before sampling")
	resolve := flag.String("resolve", "", "host=ip: the engine's resolver stand-in for one name (a control URL with a made-up host)")
	hold := flag.Duration("hold", 0, "keep running this long after the run (to look at files and sockets)")
	flag.Parse()
	key := os.Getenv("LAB_AUTHKEY") // never a flag: it would show in ps

	t0 := time.Now()
	cfg := tailscale.Config{Dir: *dir, Hostname: "approute", ControlURL: *control, AuthKey: key, Ephemeral: key != ""}
	if host, ip, ok := strings.Cut(*resolve, "="); ok {
		cfg.Resolve = func(ctx context.Context, h string) ([]netip.Addr, error) {
			if h == host {
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}
			return nil, fmt.Errorf("unknown host")
		}
	}
	n, err := tailscale.New(cfg)
	must(err)
	must(n.Start())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		if raw := n.Snapshot(ctx, false); raw.BackendState == "Running" {
			break
		}
		if ctx.Err() != nil {
			must(ctx.Err())
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Printf("start to Running: %v\n", time.Since(t0).Round(time.Millisecond))

	ap := netip.MustParseAddr(*peer)
	cn, err := n.DialTCP(ctx, ap.String(), 7001)
	must(err)
	t1 := time.Now()
	cn.Write([]byte("x"))
	b := make([]byte, 1)
	_, err = io.ReadFull(cn, b)
	must(err)
	fmt.Printf("first byte after Running: %v\n", time.Since(t1).Round(time.Millisecond))

	runtime.GC()
	time.Sleep(*idle)
	fmt.Printf("RSS idle (connected, 1 conn): %.1f MB\n", rssMB())

	if *bulk > 0 {
		total := *bulk << 20
		var ms runtime.MemStats
		peak := 0.0
		done := make(chan struct{})
		go func() {
			chunk := make([]byte, 64<<10)
			for sent := 0; sent < total; {
				k, err := cn.Write(chunk)
				if err != nil {
					break
				}
				sent += k
			}
			close(done)
		}()
		tb := time.Now()
		got := 0
		rb := make([]byte, 64<<10)
		for got < total {
			k, err := cn.Read(rb)
			got += k
			if err != nil {
				break
			}
			if got%(16<<20) < 64<<10 {
				if r := rssMB(); r > peak {
					peak = r
				}
			}
		}
		<-done
		el := time.Since(tb)
		runtime.ReadMemStats(&ms)
		fmt.Printf("bulk echo %d MB each way: %v (%.1f MB/s each way), RSS peak %.1f MB, Go heap in use %.1f MB\n",
			*bulk, el.Round(time.Millisecond), float64(*bulk)/el.Seconds(), peak, float64(ms.HeapInuse)/(1<<20))
	}
	cn.Close()

	if *conns > 0 {
		var total, worst time.Duration
		for i := 0; i < *conns; i++ {
			s := time.Now()
			c2, err := n.DialTCP(ctx, ap.String(), 7001)
			must(err)
			c2.Write([]byte("y"))
			_, err = io.ReadFull(c2, b)
			must(err)
			d := time.Since(s)
			total += d
			worst = max(worst, d)
			c2.Close()
		}
		fmt.Printf("new connection to first byte: mean %v max %v over %d\n", (total / time.Duration(*conns)).Round(time.Microsecond), worst.Round(time.Microsecond), *conns)
	}

	if *udp > 0 {
		pc, err := n.ListenUDP(ctx)
		must(err)
		dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap, 7002))
		buf := make([]byte, 1200)
		rb := make([]byte, 2048)
		var total, worst time.Duration
		lost := 0
		for i := 0; i < *udp; i++ {
			s := time.Now()
			_, err := pc.WriteTo(buf, dst)
			must(err)
			pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, _, err := pc.ReadFrom(rb); err != nil {
				lost++
				continue
			}
			d := time.Since(s)
			total += d
			worst = max(worst, d)
		}
		ok := *udp - lost
		if ok > 0 {
			fmt.Printf("UDP echo 1200 B: mean %v max %v over %d (%d lost)\n", (total / time.Duration(ok)).Round(time.Microsecond), worst.Round(time.Microsecond), ok, lost)
		}
		pc.Close()
	}

	runtime.GC()
	time.Sleep(3 * time.Second)
	fmt.Printf("RSS after transfer: %.1f MB\n", rssMB())
	time.Sleep(*hold)
	n.Close()
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
