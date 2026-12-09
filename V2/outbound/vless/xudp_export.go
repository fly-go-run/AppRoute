package vless

import (
	"io"
	"net"
	"time"
)

// NewDatagramConn carries datagrams on s in XUDP frames, one association per stream: the same framing VMess uses for its
// UDP (V2/outbound/vmess), where the stream is a VMess connection whose command is "mux". s must start the protocol's
// request with the first write.
func NewDatagramConn(s interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
}) net.PacketConn {
	return newXUDPConn(s)
}
