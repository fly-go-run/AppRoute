package router

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"strings"
)

// DeviceNames maps a LAN IPv4 address to a readable device name: the host name from dnsmasq's lease file, overridden by
// the name of a single-address device policy. Unknown addresses are left out; the UI shows them as an address.
func DeviceNames(leasesPath string, policies []DevicePolicy) map[string]string {
	names := map[string]string{}
	if f, err := os.Open(leasesPath); err == nil {
		names = parseDHCPLeases(f)
		f.Close()
	}
	for _, p := range policies {
		if p.Name == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(p.CIDR); err == nil && pfx.IsSingleIP() {
			names[pfx.Addr().String()] = p.Name
		} else if a, err := netip.ParseAddr(p.CIDR); err == nil {
			names[a.String()] = p.Name
		}
	}
	return names
}

// parseDHCPLeases reads dnsmasq's lease format: "<expiry> <mac> <ip> <hostname|*> <client-id>".
func parseDHCPLeases(r io.Reader) map[string]string {
	names := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] == "*" {
			continue
		}
		if a, err := netip.ParseAddr(f[2]); err == nil && a.Is4() {
			names[a.String()] = f[3]
		}
	}
	return names
}
