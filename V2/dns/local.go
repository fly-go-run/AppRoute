package dns

import (
	"errors"
	D "github.com/miekg/dns"
	"net/netip"
	"strings"
)

// LocalRecords is deliberately incapable of opening a socket or resolving a name.
type LocalRecords interface {
	Addresses(string) []netip.Addr
	Remember(netip.Addr, string)
}
type Allocator interface{ Lookup(string) netip.Addr }

var ErrNotLocal = errors.New("dns: question is not handled locally")

// Local answers the enhanced-mode behavior table (R6/E0). Its dependencies are
// local data only; an unhandled question remains the caller's routing decision.
type Local struct {
	Records LocalRecords
	Pool    Allocator
}

func (s Local) Answer(q *D.Msg) (*D.Msg, error) {
	if q == nil || q.Response || q.Opcode != D.OpcodeQuery || len(q.Question) != 1 || q.Question[0].Qclass != D.ClassINET {
		return nil, ErrNotLocal
	}
	question := q.Question[0]
	name := strings.TrimSuffix(strings.ToLower(question.Name), ".")
	out := new(D.Msg)
	out.SetReply(q)
	out.RecursionAvailable = true
	if opt := q.IsEdns0(); opt != nil {
		out.SetEdns0(1232, opt.Do())
	}
	if name == "use-application-dns.net" {
		out.Rcode = D.RcodeNameError
		return out, nil
	}
	switch question.Qtype {
	case D.TypeA, D.TypeAAAA, D.TypeHTTPS, D.TypeSVCB:
	default:
		return nil, ErrNotLocal
	}
	if s.Records != nil {
		if ips := s.Records.Addresses(name); len(ips) > 0 {
			for _, ip := range ips {
				ip = ip.Unmap()
				h := D.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: D.ClassINET, Ttl: 10}
				if question.Qtype == D.TypeA && ip.Is4() {
					a := ip.As4()
					out.Answer = append(out.Answer, &D.A{Hdr: h, A: a[:]})
					s.Records.Remember(ip, name)
				}
				if question.Qtype == D.TypeAAAA && ip.Is6() {
					a := ip.As16()
					out.Answer = append(out.Answer, &D.AAAA{Hdr: h, AAAA: a[:]})
					s.Records.Remember(ip, name)
				}
			}
			return out, nil
		}
	}
	if question.Qtype == D.TypeA {
		if s.Pool == nil {
			return nil, ErrNotLocal
		}
		ip := s.Pool.Lookup(name)
		if !ip.Is4() {
			return nil, ErrNotLocal
		}
		a := ip.As4()
		out.Answer = append(out.Answer, &D.A{Hdr: D.RR_Header{Name: D.Fqdn(name), Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 1}, A: a[:]})
	}
	return out, nil
}
