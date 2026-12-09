//go:build !linux

package router

import (
	"errors"
	"log"
)

var ErrRedirectUnsupported = errors.New("linux tcp redirect is only supported on linux")

type RedirectServer struct {
	port int
}

func NewRedirectServer(port int, _ *DeviceTable, _ *log.Logger) *RedirectServer {
	return &RedirectServer{port: port}
}

func (*RedirectServer) SetDevices(*DeviceTable) {}

func (s *RedirectServer) Start() error {
	if s.port <= 0 {
		return nil
	}
	return ErrRedirectUnsupported
}

func (*RedirectServer) Close() error { return nil }
