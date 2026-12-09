package xconn

import (
	"errors"
	"net"
	"net/netip"
	"strconv"

	xnet "github.com/xtls/xray-core/common/net"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// TCPDestination is host:port for Xray's protocol code; host is a name or an IP literal.
func TCPDestination(host string, port uint16) xnet.Destination {
	return xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port))
}

var errBadAddress = errors.New("invalid datagram destination")

// UDPDestination reads the destination of a datagram: a *net.UDPAddr, an *outbound.HostAddr, or text.
func UDPDestination(addr net.Addr) (xnet.Destination, error) {
	var (
		ip   netip.Addr
		host string
		port uint16
	)
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return xnet.Destination{}, errBadAddress
		}
		var ok bool
		if ip, ok = netip.AddrFromSlice(a.IP); !ok {
			return xnet.Destination{}, errBadAddress
		}
		port = uint16(a.Port)
	case *outbound.HostAddr:
		if a == nil {
			return xnet.Destination{}, errBadAddress
		}
		host, port = a.Host, a.Port
	case nil:
		return xnet.Destination{}, errBadAddress
	default:
		h, p, err := net.SplitHostPort(addr.String())
		if err != nil {
			return xnet.Destination{}, errBadAddress
		}
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return xnet.Destination{}, errBadAddress
		}
		host, port = h, uint16(n)
	}
	if port == 0 {
		return xnet.Destination{}, errBadAddress
	}
	if host != "" {
		if parsed, err := netip.ParseAddr(host); err == nil {
			ip, host = parsed, ""
		}
	}
	switch {
	case host != "":
		if len(host) > 255 {
			return xnet.Destination{}, errBadAddress
		}
		return xnet.UDPDestination(xnet.DomainAddress(host), xnet.Port(port)), nil
	case ip.IsValid():
		return xnet.UDPDestination(xnet.IPAddress(ip.Unmap().AsSlice()), xnet.Port(port)), nil
	}
	return xnet.Destination{}, errBadAddress
}

// AddrOf turns a datagram's source, as Xray's code has it, into the address the packet connection reports.
func AddrOf(d xnet.Destination) net.Addr {
	if d.Address.Family().IsDomain() {
		return &outbound.HostAddr{Host: d.Address.Domain(), Port: uint16(d.Port)}
	}
	return &net.UDPAddr{IP: d.Address.IP(), Port: int(d.Port)}
}
