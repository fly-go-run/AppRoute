package dns

import (
	D "github.com/miekg/dns"
	"net/netip"
	"testing"
)

type localData struct {
	ips        map[string][]netip.Addr
	remembered map[netip.Addr]string
	issued     []string
}

func (d *localData) Addresses(h string) []netip.Addr  { return d.ips[h] }
func (d *localData) Remember(ip netip.Addr, h string) { d.remembered[ip] = h }
func (d *localData) Lookup(h string) netip.Addr {
	d.issued = append(d.issued, h)
	return netip.MustParseAddr("198.18.0.4")
}
func TestLocalBehaviorTable(t *testing.T) {
	data := &localData{ips: map[string][]netip.Addr{"host.test": {netip.MustParseAddr("127.0.0.1")}}, remembered: map[netip.Addr]string{}}
	service := Local{Records: data, Pool: data}
	for _, c := range []struct {
		name         string
		typ          uint16
		count, rcode int
		ttl          uint32
	}{
		{"fake.test", D.TypeA, 1, 0, 1}, {"fake.test", D.TypeAAAA, 0, 0, 0}, {"fake.test", D.TypeHTTPS, 0, 0, 0}, {"fake.test", D.TypeSVCB, 0, 0, 0},
		{"use-application-dns.net", D.TypeA, 0, D.RcodeNameError, 0}, {"host.test", D.TypeA, 1, 0, 10},
	} {
		q := new(D.Msg)
		q.SetQuestion(D.Fqdn(c.name), c.typ)
		q.Id = 4711
		q.SetEdns0(4096, true)
		r, e := service.Answer(q)
		if e != nil || r.Id != q.Id || r.Rcode != c.rcode || len(r.Answer) != c.count || r.IsEdns0() == nil || !r.IsEdns0().Do() || r.IsEdns0().UDPSize() != 1232 {
			t.Fatalf("%s/%d: %v %v", c.name, c.typ, r, e)
		}
		for _, rr := range r.Answer {
			if rr.Header().Ttl != c.ttl {
				t.Fatalf("TTL %v", rr)
			}
		}
	}
	if len(data.issued) != 1 || data.issued[0] != "fake.test" {
		t.Fatal(data.issued)
	}
	for _, c := range []struct {
		name string
		typ  uint16
	}{{"mx.test", D.TypeMX}} {
		q := new(D.Msg)
		q.SetQuestion(c.name, c.typ)
		if _, e := service.Answer(q); e != ErrNotLocal {
			t.Fatalf("%v", e)
		}
	}
	if data.remembered[netip.MustParseAddr("127.0.0.1")] != "host.test" {
		t.Fatal(data.remembered)
	}
}
