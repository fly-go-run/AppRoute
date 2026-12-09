package exit

import (
	"net/netip"
	"testing"
)

func TestIsLocalAddr(t *testing.T) {
	for _, text := range []string{
		"10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255", "169.254.1.1",
		"224.0.0.251", "239.255.255.250", "255.255.255.255", "fe80::1", "febf::1", "fc00::1", "fd00::1", "fdff::1", "ff02::fb",
		"::ffff:192.168.1.9", "::ffff:10.0.0.1", "fe80::1%en0",
	} {
		if !IsLocalAddr(netip.MustParseAddr(text)) {
			t.Errorf("%s should be local", text)
		}
	}
	for _, text := range []string{
		"8.8.8.8", "1.1.1.1", "172.15.255.255", "172.32.0.1", "192.167.255.255", "192.169.0.1", "100.64.0.1", "100.127.255.254",
		"198.18.0.5", "198.19.255.1", "127.0.0.1", "0.0.0.0", "169.253.1.1", "2001:4860:4860::8888", "fec0::1", "::1", "fd7a:115c:a1e0::1",
		"fd7a:115c:a1e0:ab12::1", "::ffff:8.8.8.8", "::ffff:100.64.1.1",
	} {
		if IsLocalAddr(netip.MustParseAddr(text)) {
			t.Errorf("%s should not be local", text)
		}
	}
	if IsLocalAddr(netip.Addr{}) {
		t.Error("the zero address is not local")
	}
	// The tailnet's /48 is carved out of fc00::/7, its neighbours are not.
	if !IsLocalAddr(netip.MustParseAddr("fd7a:115c:a1e1::1")) || !IsLocalAddr(netip.MustParseAddr("fd7a:115c:a1df:ffff::1")) {
		t.Error("only the tailnet's own /48 is excluded")
	}
}

func TestLocalLiteralNeedsAnAddressNotPort53AndNoName(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.9")
	cases := []struct {
		host string
		ip   netip.Addr
		port uint16
		want bool
	}{
		{"", ip, 443, true},
		{"", ip, 853, true},
		{"", ip, 53, false},
		{"nas", ip, 443, false},
		{"", netip.MustParseAddr("8.8.8.8"), 443, false},
		{"", netip.MustParseAddr("100.64.1.1"), 443, false},
		{"", netip.Addr{}, 443, false},
	}
	for _, c := range cases {
		if got := LocalLiteral(c.host, c.ip, c.port, IsLocalAddr); got != c.want {
			t.Errorf("LocalLiteral(%q, %v, %d) = %v, want %v", c.host, c.ip, c.port, got, c.want)
		}
	}
	if LocalLiteral("", ip, 443, nil) {
		t.Error("without a judge nothing is local")
	}
	// A caller's stricter judge (a fake-IP range inside the private space) wins.
	fake := netip.MustParsePrefix("10.20.0.0/16")
	judge := func(a netip.Addr) bool { return IsLocalAddr(a) && !fake.Contains(a) }
	if LocalLiteral("", netip.MustParseAddr("10.20.1.1"), 443, judge) || !LocalLiteral("", netip.MustParseAddr("10.21.1.1"), 443, judge) {
		t.Error("the stricter judge is not used")
	}
}
