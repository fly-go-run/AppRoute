package anytls

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
)

const (
	cmdWaste               = 0
	cmdSYN                 = 1
	cmdPSH                 = 2
	cmdFIN                 = 3
	cmdSettings            = 4
	cmdAlert               = 5
	cmdUpdatePaddingScheme = 6
	cmdSYNACK              = 7
	cmdHeartRequest        = 8
	cmdHeartResponse       = 9
	cmdServerSettings      = 10
)

const (
	hdrLen = 1 + 4 + 2
	// maxFrame is the largest data length of a frame (16 bits).
	maxFrame = 0xFFFF
	// maxGroup is how much of one Write goes out in one TLS write, as one run of frames.
	maxGroup = 256 << 10
)

func putHeader(b []byte, cmd byte, sid uint32, n int) []byte {
	b = append(b, cmd, 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[len(b)-6:], sid)
	binary.BigEndian.PutUint16(b[len(b)-2:], uint16(n))
	return b
}

// appendFrame appends a frame with its data.
func appendFrame(b []byte, cmd byte, sid uint32, data []byte) []byte {
	b = putHeader(b, cmd, sid, len(data))
	return append(b, data...)
}

// SOCKS-style address (the destination of a stream, the destination of a UDP over TCP request): ATYP 1 / 3 / 4,
// the address (a domain with a length byte), the port.
const (
	atypIPv4 = 1
	atypFQDN = 3
	atypIPv6 = 4
)

var errAddr = errors.New("anytls: invalid destination")

func appendSocksIP(b []byte, ip netip.Addr, port uint16) []byte {
	ip = ip.Unmap()
	if ip.Is4() {
		b = append(b, atypIPv4)
		v := ip.As4()
		b = append(b, v[:]...)
	} else {
		b = append(b, atypIPv6)
		v := ip.As16()
		b = append(b, v[:]...)
	}
	return binary.BigEndian.AppendUint16(b, port)
}

func appendSocksAddr(b []byte, host string, port uint16) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return appendSocksIP(b, ip, port), nil
	}
	if host == "" || len(host) > 255 {
		return nil, errAddr
	}
	b = append(b, atypFQDN, byte(len(host)))
	b = append(b, host...)
	return binary.BigEndian.AppendUint16(b, port), nil
}

// A UDP over TCP (v2) packet carries its own address form: 0 IPv4, 1 IPv6, 2 domain.
const (
	uotIPv4 = 0
	uotIPv6 = 1
	uotFQDN = 2
)

func appendUoTIP(b []byte, ip netip.Addr, port uint16) []byte {
	ip = ip.Unmap()
	if ip.Is4() {
		b = append(b, uotIPv4)
		v := ip.As4()
		b = append(b, v[:]...)
	} else {
		b = append(b, uotIPv6)
		v := ip.As16()
		b = append(b, v[:]...)
	}
	return binary.BigEndian.AppendUint16(b, port)
}

func appendUoTAddr(b []byte, host string, port uint16) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return appendUoTIP(b, ip, port), nil
	}
	if host == "" || len(host) > 255 {
		return nil, errAddr
	}
	b = append(b, uotFQDN, byte(len(host)))
	b = append(b, host...)
	return binary.BigEndian.AppendUint16(b, port), nil
}

// Buffers are pooled by size class: the frames of a busy stream are many and short-lived.
var bufClasses = [...]int{512, 2 << 10, 8 << 10, 32 << 10, 66 << 10, maxGroup + 8*hdrLen}

var bufPools [len(bufClasses)]sync.Pool

func getBuf(n int) *[]byte {
	for i, c := range bufClasses {
		if n <= c {
			if p, _ := bufPools[i].Get().(*[]byte); p != nil {
				*p = (*p)[:n]
				return p
			}
			b := make([]byte, n, c)
			return &b
		}
	}
	b := make([]byte, n)
	return &b
}

func putBuf(p *[]byte) {
	if p == nil {
		return
	}
	c := cap(*p)
	for i, size := range bufClasses {
		if c == size {
			*p = (*p)[:0]
			bufPools[i].Put(p)
			return
		}
	}
}
