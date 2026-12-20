//go:build !linux

package router

import (
	"errors"
	"log"
)

// ErrTProxyUnsupported is returned when starting Linux TPROXY on non-Linux hosts.
var ErrTProxyUnsupported = errors.New("linux tproxy is only supported on linux")

type TProxyServer struct {
	port int
}

func NewTProxyServer(port int, _ bool, _ int, _ *DeviceTable, _ *log.Logger) *TProxyServer {
	return &TProxyServer{port: port}
}

func (*TProxyServer) SetDevices(*DeviceTable) {}

func (*TProxyServer) UDPStats() TProxyUDPStatsSnapshot { return TProxyUDPStatsSnapshot{} }

func (*TProxyServer) SetEmergencyLocalUDPCap(int) {}

func (s *TProxyServer) Start() error {
	if s.port <= 0 {
		return nil
	}
	return ErrTProxyUnsupported
}

func (*TProxyServer) Close() error { return nil }
