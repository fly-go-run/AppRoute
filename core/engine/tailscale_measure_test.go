//go:build !approute_no_tailscale

package engine

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

// TestTailscaleAdapterMeasure measures the production nodeExit with a lab tsnet instance,
// against a control server that is already running:
//
//	(cd V2 && LAB_SERVE=/tmp/lab.info go test ./outbound/tailscale/lab -run TestServe -timeout 3h) &
//	cd core && TS_LAB=/tmp/lab.info go test ./engine -run TestTailscaleAdapterMeasure -v -count=1
//
// The same numbers for mihomo's outbound (the one this replaced) came from a throw-away program driving
// outbound.NewTailscale the same way. Skipped without TS_LAB.
func TestTailscaleAdapterMeasure(t *testing.T) {
	info := os.Getenv("TS_LAB")
	if info == "" {
		t.Skip("set TS_LAB=<lab info file>")
	}
	raw, err := os.ReadFile(info)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(raw))
	control, peer := f[0], netip.MustParseAddr(f[1])

	home := t.TempDir()
	ob, err := V2T.New(V2T.Config{Hostname: "approute", ControlURL: control, Dir: home + "/tailscale"})
	if err != nil {
		t.Fatal(err)
	}
	a := &nodeExit{def: V2N.Def{Name: TailscaleName, Type: "tailscale", UDP: true}, ob: ob}
	defer a.Close()

	t0 := time.Now()
	if err := ob.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for ob.Snapshot(ctx, false).BackendState != "Running" {
		if ctx.Err() != nil {
			t.Fatal("Tailscale did not reach Running before the deadline")
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Printf("start to Running: %v\n", time.Since(t0).Round(time.Millisecond))
	d := &V2X.Dial{Dest: V2X.Dest{IP: peer, Port: 7001}}
	r, err := a.DialTCP(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	cn := r.Conn
	defer cn.Close()
	_ = cn.SetDeadline(time.Now().Add(2 * time.Minute))
	t1 := time.Now()
	cn.Write([]byte("x"))
	b := make([]byte, 1)
	if _, err := io.ReadFull(cn, b); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("first byte after Running: %v\n", time.Since(t1).Round(time.Millisecond))

	runtime.GC()
	time.Sleep(3 * time.Second)
	fmt.Printf("RSS idle (connected, 1 conn): %.1f MB\n", rssMB())
	const bulk = 200
	total := bulk << 20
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
			peak = max(peak, rssMB())
		}
	}
	<-done
	el := time.Since(tb)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Printf("bulk echo %d MB each way: %v (%.1f MB/s each way), RSS peak %.1f MB, Go heap in use %.1f MB\n",
		bulk, el.Round(time.Millisecond), float64(bulk)/el.Seconds(), peak, float64(ms.HeapInuse)/(1<<20))
	cn.Close()

	const samples = 200
	var sum, worst time.Duration
	for i := 0; i < samples; i++ {
		s := time.Now()
		r, err := a.DialTCP(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		c2 := r.Conn
		_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
		c2.Write([]byte("y"))
		if _, err := io.ReadFull(c2, b); err != nil {
			t.Fatal(err)
		}
		d := time.Since(s)
		sum += d
		worst = max(worst, d)
		c2.Close()
	}
	fmt.Printf("new connection to first byte: mean %v max %v over %d\n", (sum / samples).Round(time.Microsecond), worst.Round(time.Microsecond), samples)
	runtime.GC()
	time.Sleep(3 * time.Second)
	fmt.Printf("RSS after transfer: %.1f MB\n", rssMB())
}

func rssMB() float64 {
	out, _ := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	kb, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return float64(kb) / 1024
}
