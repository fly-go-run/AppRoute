package tailscale

import (
	"os"
	"testing"
)

// The tests run a node against a local control server; nothing of the developer's environment may reach it or be
// touched by it: no proxy settings (the release build ignores them, a build without the release tags would not), and a
// throw-away home (a build without the release tags keeps log state under it).
func TestMain(m *testing.M) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		os.Unsetenv(k)
	}
	home, err := os.MkdirTemp("", "tailscale-test-home")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}
