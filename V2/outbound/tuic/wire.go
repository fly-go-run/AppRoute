// Package tuic is AppRoute's TUIC v5 client outbound, written from the protocol specification
// (https://github.com/tuic-protocol/tuic/blob/dev/SPEC.md) on the QUIC library Hysteria 2 already uses
// (apernet/quic-go, MIT). TCP rides on bidirectional streams, UDP on QUIC datagrams ("native") or on one unidirectional
// stream per packet ("quic"), with fragmentation and reassembly in both.
package tuic

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

const (
	version = 5

	cmdAuthenticate = 0
	cmdConnect      = 1
	cmdPacket       = 2
	cmdDissociate   = 3
	cmdHeartbeat    = 4

	atypDomain = 0
	atypIPv4   = 1
	atypIPv6   = 2
	atypNone   = 0xff // the address of a fragment after the first

	// packetHeader is a Packet command without its address: VER TYPE ASSOC_ID PKT_ID FRAG_TOTAL FRAG_ID SIZE.
	packetHeader = 10
)

var errMalformed = errors.New("tuic: malformed message")

// address is the destination or source a command carries.
type address struct {
	kind byte
	host string // atypDomain
	ip   netip.Addr
	port uint16
}

func (a address) size() int {
	switch a.kind {
	case atypDomain:
		return 1 + 1 + len(a.host) + 2
	case atypIPv4:
		return 1 + 4 + 2
	case atypIPv6:
		return 1 + 16 + 2
	}
	return 1 // atypNone
}

func (a address) append(b []byte) []byte {
	b = append(b, a.kind)
	switch a.kind {
	case atypDomain:
		b = append(b, byte(len(a.host)))
		b = append(b, a.host...)
	case atypIPv4:
		v := a.ip.As4()
		b = append(b, v[:]...)
	case atypIPv6:
		v := a.ip.As16()
		b = append(b, v[:]...)
	default:
		return b
	}
	return binary.BigEndian.AppendUint16(b, a.port)
}

// newAddress makes the address of a destination; a name longer than the format allows is an error.
func newAddress(host string, port uint16) (address, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return newIPAddress(ip, port), nil
	}
	if host == "" || len(host) > 255 {
		return address{}, errors.New("tuic: invalid destination name")
	}
	return address{kind: atypDomain, host: host, port: port}, nil
}

func newIPAddress(ip netip.Addr, port uint16) address {
	ip = ip.Unmap()
	if ip.Is4() {
		return address{kind: atypIPv4, ip: ip, port: port}
	}
	return address{kind: atypIPv6, ip: ip, port: port}
}

// parseAddress reads an address from b and returns what follows it.
func parseAddress(b []byte) (address, []byte, error) {
	if len(b) < 1 {
		return address{}, nil, errMalformed
	}
	a := address{kind: b[0]}
	b = b[1:]
	switch a.kind {
	case atypNone:
		return a, b, nil
	case atypDomain:
		if len(b) < 1 || len(b) < 1+int(b[0])+2 {
			return address{}, nil, errMalformed
		}
		l := int(b[0])
		a.host = string(b[1 : 1+l])
		b = b[1+l:]
	case atypIPv4:
		if len(b) < 4+2 {
			return address{}, nil, errMalformed
		}
		a.ip = netip.AddrFrom4([4]byte(b[:4]))
		b = b[4:]
	case atypIPv6:
		if len(b) < 16+2 {
			return address{}, nil, errMalformed
		}
		a.ip = netip.AddrFrom16([16]byte(b[:16]))
		b = b[16:]
	default:
		return address{}, nil, errMalformed
	}
	a.port = binary.BigEndian.Uint16(b)
	return a, b[2:], nil
}

// packet is one Packet command: a datagram or a fragment of one.
type packet struct {
	assoc, id     uint16
	total, fragID uint8
	addr          address
	data          []byte
}

func (p packet) append(b []byte) []byte {
	b = append(b, version, cmdPacket)
	b = binary.BigEndian.AppendUint16(b, p.assoc)
	b = binary.BigEndian.AppendUint16(b, p.id)
	b = append(b, p.total, p.fragID)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.data)))
	b = p.addr.append(b)
	return append(b, p.data...)
}

// parsePacket reads a complete Packet message (a datagram's whole content); data aliases b.
func parsePacket(b []byte) (packet, error) {
	if len(b) < packetHeader || b[0] != version || b[1] != cmdPacket {
		return packet{}, errMalformed
	}
	p := packet{assoc: binary.BigEndian.Uint16(b[2:]), id: binary.BigEndian.Uint16(b[4:]), total: b[6], fragID: b[7]}
	size := int(binary.BigEndian.Uint16(b[8:]))
	addr, rest, err := parseAddress(b[packetHeader:])
	if err != nil || len(rest) < size || p.total == 0 {
		return packet{}, errMalformed
	}
	p.addr, p.data = addr, rest[:size]
	return p, nil
}

// readPacket reads a Packet message whose first two bytes (version, type) were already consumed from a stream.
func readPacket(r io.Reader) (packet, error) {
	var hdr [packetHeader - 2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return packet{}, err
	}
	p := packet{assoc: binary.BigEndian.Uint16(hdr[0:]), id: binary.BigEndian.Uint16(hdr[2:]), total: hdr[4], fragID: hdr[5]}
	size := int(binary.BigEndian.Uint16(hdr[6:]))
	var kind [1]byte
	if _, err := io.ReadFull(r, kind[:]); err != nil {
		return packet{}, err
	}
	var rest int
	switch kind[0] {
	case atypNone:
	case atypIPv4:
		rest = 4 + 2
	case atypIPv6:
		rest = 16 + 2
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return packet{}, err
		}
		// Hand the name to parseAddress in its wire form.
		buf := make([]byte, 0, 2+int(l[0])+2)
		buf = append(buf, atypDomain, l[0])
		buf = buf[:cap(buf)]
		if _, err := io.ReadFull(r, buf[2:]); err != nil {
			return packet{}, err
		}
		addr, _, err := parseAddress(buf)
		if err != nil {
			return packet{}, err
		}
		p.addr = addr
		return p, readData(r, &p, size)
	default:
		return packet{}, errMalformed
	}
	buf := make([]byte, 1+rest)
	buf[0] = kind[0]
	if _, err := io.ReadFull(r, buf[1:]); err != nil {
		return packet{}, err
	}
	addr, _, err := parseAddress(buf)
	if err != nil {
		return packet{}, err
	}
	p.addr = addr
	return p, readData(r, &p, size)
}

func readData(r io.Reader, p *packet, size int) error {
	if p.total == 0 {
		return errMalformed
	}
	p.data = make([]byte, size)
	_, err := io.ReadFull(r, p.data)
	return err
}
