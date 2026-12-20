package lab

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"syscall"
)

// Keep test listeners outside the ephemeral port range.
const (
	lowPortFirst = 20000
	lowPortLast  = 30000 // exclusive; below macOS and Linux default ephemeral ranges
)

// ListenPacketLow listens for UDP on host (an IP literal, no brackets) at a random port below the ephemeral range.
func ListenPacketLow(network, host string) (net.PacketConn, error) {
	for try := 0; try < 500; try++ {
		pc, err := net.ListenPacket(network, net.JoinHostPort(host, fmt.Sprint(lowPortFirst+rand.IntN(lowPortLast-lowPortFirst))))
		if err == nil {
			return pc, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			return nil, err
		}
	}
	return nil, errors.New("no UDP port free below the ephemeral range")
}

// ListenLow listens for TCP on host at a random port below the ephemeral range.
func ListenLow(network, host string) (net.Listener, error) {
	for try := 0; try < 500; try++ {
		ln, err := net.Listen(network, net.JoinHostPort(host, fmt.Sprint(lowPortFirst+rand.IntN(lowPortLast-lowPortFirst))))
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			return nil, err
		}
	}
	return nil, errors.New("no TCP port free below the ephemeral range")
}
