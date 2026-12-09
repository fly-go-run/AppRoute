package vless

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// TestVisionSwitchStatistics measures how often a Vision connection switches to direct copy, how soon, and what the
// connections that do not switch look like, against the Xray and the sing-box server. A measurement, not a check: it
// runs with APPROUTE_VISION_STATS=<connections per case> (try 400) and prints a table.
//
//	APPROUTE_VISION_STATS=400 go test ./outbound/vless -run TestVisionSwitchStatistics -count=1 -v
func TestVisionSwitchStatistics(t *testing.T) {
	var runs int
	if v := os.Getenv("APPROUTE_VISION_STATS"); v == "" {
		t.Skip("set APPROUTE_VISION_STATS=400 to measure")
	} else if _, err := fmt.Sscan(v, &runs); err != nil || runs < 1 {
		t.Fatalf("APPROUTE_VISION_STATS=%q", v)
	}
	xray, sb := fixture(t), vlesstest.StartSingBox(t)
	type server struct {
		name string
		node Config
		echo int // an echo behind TLS 1.3
		bulk int
	}
	servers := []server{
		{"xray reality+vision", nodeConfig(xray, kindRealityVision), xray.EchoTLS, xray.BulkTLS},
		{"xray tls+vision", nodeConfig(xray, kindTLSVision), xray.EchoTLS, xray.BulkTLS},
		{"sing-box reality+vision", singboxNode(sb, KeyExchangeAuto), sb.EchoTLS, sb.BulkTLS},
	}
	shapes := []struct {
		name string
		run  func(t *testing.T, tc io.ReadWriter, echo, bulk int)
	}{
		{"echo 64 KB", func(t *testing.T, tc io.ReadWriter, echo, bulk int) {
			msg := []byte(strings.Repeat("e", 64<<10))
			if _, err := tc.Write(msg); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(tc, make([]byte, len(msg))); err != nil {
				t.Fatal(err)
			}
		}},
		{"request 300 B, response 1 MB", func(t *testing.T, tc io.ReadWriter, echo, bulk int) {
			var hdr [9]byte
			hdr[0] = 'D'
			binary.BigEndian.PutUint64(hdr[1:], 1<<20)
			if _, err := tc.Write(hdr[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, tc, 1<<20); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, srv := range servers {
		for _, shape := range shapes {
			resetForms()
			o := newNode(t, srv.node)
			var (
				switched, up int
				toSwitch     []time.Duration
				cpuSwitched  []time.Duration
				cpuMissed    []time.Duration
				missed       = map[string]int{}
			)
			for i := 0; i < runs; i++ {
				cpu0 := cpuNow()
				c := dial(t, o, srv.echo)
				if shape.name != "echo 64 KB" {
					_ = c.Close()
					c = dial(t, o, srv.bulk)
				}
				f := c.(*flow)
				start := time.Now()
				tc := innerTLS(t, c)
				shape.run(t, tc, srv.echo, srv.bulk)
				cpu := cpuNow() - cpu0
				f.vis.mu.Lock()
				st := f.vis.state
				did := f.downRaw
				if did {
					switched++
					toSwitch = append(toSwitch, f.vis.switchedAt.Sub(start))
					cpuSwitched = append(cpuSwitched, cpu)
				} else {
					cpuMissed = append(cpuMissed, cpu)
					missed[fmt.Sprintf("IsTLS=%v tls12+=%v enableXtls=%v packetsLeftToFilter=%d remainingServerHello=%d downlinkReaderDirect=%v uplinkPadding=%v",
						st.IsTLS, st.IsTLS12orAbove, st.EnableXtls, st.NumberOfPacketToFilter, st.RemainingServerHello, st.Outbound.DownlinkReaderDirectCopy, st.Outbound.IsPadding)]++
				}
				if f.upFast == f.socket {
					up++
				}
				f.vis.mu.Unlock()
				_ = c.Close()
			}
			slices.Sort(toSwitch)
			med := func(d []time.Duration) string {
				if len(d) == 0 {
					return "-"
				}
				s := slices.Clone(d)
				slices.Sort(s)
				return fmt.Sprintf("%.2f ms", float64(s[len(s)/2].Microseconds())/1000)
			}
			p := func(d []time.Duration, q int) string {
				if len(d) == 0 {
					return "-"
				}
				return fmt.Sprintf("%.2f ms", float64(d[len(d)*q/100].Microseconds())/1000)
			}
			fmt.Printf("VISION %-26s %-30s downlink switched %3d/%d (%.1f%%), uplink switched %3d/%d; time from the inner handshake to the switch p50 %s p95 %s; process CPU per connection switched %s, not switched %s\n",
				srv.name, shape.name, switched, runs, 100*float64(switched)/float64(runs), up, runs, p(toSwitch, 50), p(toSwitch, 95), med(cpuSwitched), med(cpuMissed))
			for k, n := range missed {
				fmt.Printf("VISION   not switched %3dx: %s\n", n, k)
			}
		}
	}
	// With APPROUTE_XRAY_LOG=debug the Xray server says, for each connection, what its Vision filter concluded.
	if os.Getenv("APPROUTE_XRAY_LOG") == "debug" {
		counts := map[string]int{}
		for _, line := range strings.Split(xray.Log.String(), "\n") {
			if i := strings.Index(line, "XtlsFilterTls"); i >= 0 {
				msg := line[i:]
				if j := strings.Index(msg, "!"); j > 0 {
					msg = msg[:j+1]
				}
				if strings.HasPrefix(msg, "XtlsFilterTls short server hello") {
					msg = "XtlsFilterTls short server hello"
				}
				counts[msg]++
			}
		}
		for k, n := range counts {
			fmt.Printf("XRAYLOG %5dx %s\n", n, k)
		}
	}
}

func cpuNow() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
