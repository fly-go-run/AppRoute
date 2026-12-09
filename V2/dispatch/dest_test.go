package dispatch

import (
	"net/netip"
	"testing"

	"github.com/fly-go-run/AppRoute/V2/exit"
)

func TestDestOfAMappedAddressIsTheAddressAlone(t *testing.T) {
	d := New(Options{Source: nil, IsLocal: exit.IsLocalAddr})
	m := &Meta{Host: "pinned.test", IP: netip.MustParseAddr("192.168.1.9"), Port: 3478, Via: NameMapping, Strict: true}
	for _, nw := range []exit.Network{exit.UDP} {
		dst := d.dest(m, nw)
		if dst.Host != "" || dst.IP != m.IP || dst.Strict || !dst.Exempt {
			t.Errorf("%+v: want the address alone, exempted from strict", dst)
		}
	}
	// A public mapped address is refused as an address, and still carries no name.
	m.IP = netip.MustParseAddr("93.184.216.34")
	if dst := d.dest(m, exit.UDP); dst.Host != "" || !dst.Strict || dst.Exempt {
		t.Errorf("%+v: want a strict address", dst)
	}
	// A name that is not a mapping keeps it, and a strict flow to it is strict.
	m = &Meta{Host: "example.com", Port: 443, Strict: true}
	if dst := d.dest(m, exit.UDP); dst.Host == "" || !dst.Strict {
		t.Errorf("%+v", dst)
	}
}
