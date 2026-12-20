//go:build darwin && !ios

package tailnetlab

import (
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// TestTailnetGuest runs rust-tailnet/tests/mobile.c, linked with the Rust core
// and rust-tailnet's lab build, in an iOS Simulator or an Android emulator.
func TestTailnetGuest(t *testing.T) {
	kind := os.Getenv("APPROUTE_GUEST")
	if kind == "" {
		t.Skip("use scripts/test-tailnet-guest.sh")
	}
	dir := os.Getenv("APPROUTE_GUEST_DIR")
	key := "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	c := lab.StartControl(t, false, key)
	peer := lab.StartPeer(t, c, "peer", key)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch kind {
	case "ios":
		cmd = exec.CommandContext(ctx, "xcrun", "simctl", "spawn", "--standalone", os.Getenv("APPROUTE_SIMULATOR"), filepath.Join(dir, "mobile"), c.URL, peer.IP.String(), t.TempDir())
		cmd.Env = append(os.Environ(), "SIMCTL_CHILD_APPROUTE_LAB_CONTROL="+c.URL, "SIMCTL_CHILD_APPROUTE_LAB_KEY="+key)
	case "android":
		serial := os.Getenv("APPROUTE_EMULATOR")
		if !regexp.MustCompile("^emulator-[0-9]+$").MatchString(serial) {
			t.Fatal("an Android emulator is required")
		}
		adb := func(args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, os.Getenv("APPROUTE_ADB"), append([]string{"-s", serial}, args...)...)
		}
		run := func(args ...string) string {
			b, err := adb(args...).CombinedOutput()
			if err != nil {
				t.Fatalf("emulator: %v: %s", err, b)
			}
			return strings.TrimSpace(string(b))
		}
		u, err := url.Parse(c.URL)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range []string{u.Port(), strconv.Itoa(c.Srv.DERPMap.Regions[1].Nodes[0].DERPPort)} {
			endpoint := "tcp:" + port
			run("reverse", "--no-rebind", endpoint, endpoint)
			defer adb("reverse", "--remove", endpoint).Run()
		}
		root := run("shell", "mktemp", "-d", "/data/local/tmp/ar-tailnet.XXXXXXXX")
		if !regexp.MustCompile("^/data/local/tmp/ar-tailnet[.][a-zA-Z0-9]+$").MatchString(root) {
			t.Fatal("invalid guest path")
		}
		for _, file := range []string{"mobile", "libapproute_tailnet.so", "libapproute_rust.so"} {
			run("push", filepath.Join(dir, file), root+"/"+file)
		}
		run("shell", "chmod", "700", root+"/mobile")
		cmd = adb("shell", "APPROUTE_LAB_CONTROL="+c.URL, "APPROUTE_LAB_KEY="+key, "HOME="+root, "LD_LIBRARY_PATH="+root, root+"/mobile", c.URL, peer.IP.String(), root)
		defer func() {
			// Only files created in this invocation's private directory.
			_ = adb("shell", "rm", "-f", root+"/mobile", root+"/libapproute_rust.so", root+"/libapproute_tailnet.so", root+"/tailscale-rust/identity.json").Run()
			_ = adb("shell", "rmdir", root+"/tailscale-rust", root).Run()
		}()
	default:
		t.Fatal("unknown guest")
	}
	out, err := cmd.CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "guest ") || strings.HasPrefix(line, "MOBILE PASS") || strings.Contains(line, "panicked at") || strings.Contains(line, "assertion") || strings.Contains(line, "CANNOT LINK") {
			t.Logf("%s %s", kind, line)
		}
	}
	if err != nil || strings.Contains(string(out), "panicked at") || !strings.Contains(string(out), "MOBILE PASS") {
		t.Fatalf("guest failed: %v", err)
	}
}
