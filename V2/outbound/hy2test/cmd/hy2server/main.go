// Command hy2server runs the loopback Hysteria 2 server and its targets in a process of their own, so a benchmark can
// measure the client's memory and CPU without the server's. It prints one line: "udp=<port> pin=<hex> echo=<port>
// bulk=<port>" and serves until its input closes.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"testing"

	"github.com/fly-go-run/AppRoute/V2/outbound/hy2test"
)

// tb is the part of testing.TB the helpers use.
type tb struct {
	testing.TB
	cleanups []func()
}

func (*tb) Helper()            {}
func (*tb) Fatal(args ...any)  { log.Fatal(args...) }
func (t *tb) Cleanup(f func()) { t.cleanups = append(t.cleanups, f) }

func main() {
	pw := flag.String("password", "pw", "")
	obfs := flag.String("obfs-password", "", "salamander password; empty for none")
	ignore := flag.Bool("bbr", false, "ask clients for BBR instead of letting them send at their speed")
	flag.Parse()
	t := &tb{}
	o := hy2test.Options{Password: *pw, IgnoreClientBandwidth: *ignore}
	if *obfs != "" {
		o.Obfs, o.ObfsPassword = "salamander", *obfs
	}
	s := hy2test.Start(t, o)
	echo := hy2test.Echo(t)
	bulk := hy2test.Bulk(t)
	fmt.Printf("udp=%d pin=%s echo=%d bulk=%d\n", s.Addr.Port, s.PinSHA256, echo, bulk)
	_, _ = io.Copy(io.Discard, os.Stdin)
	for _, f := range t.cleanups {
		f()
	}
}
