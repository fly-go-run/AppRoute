package lab

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// TestServe runs the lab as a long-lived process for the measurement runs (LAB_SERVE=<info file>): it writes the
// control URL and the peer's address to the file and serves until killed.
func TestServe(t *testing.T) {
	info := os.Getenv("LAB_SERVE")
	if info == "" {
		t.Skip("set LAB_SERVE=<file>")
	}
	c := StartControl(t, false, os.Getenv("LAB_AUTHKEY"))
	p := StartPeer(t, c, "peer", os.Getenv("LAB_AUTHKEY"))
	os.WriteFile(info+".tmp", []byte(fmt.Sprintf("%s %s %s\n", c.URL, p.IP, p.IP6)), 0o600)
	os.Rename(info+".tmp", info)
	time.Sleep(time.Hour)
}
