package router

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	D "github.com/miekg/dns"

	"github.com/fly-go-run/AppRoute/core/engine"
)

// DNSServer serves UDP and TCP DNS queries on the router via engine.AnswerRouterDNS.
type DNSServer struct {
	addr    string
	opts    engine.RouterDNSOptions
	devices *DeviceTable
	logger  *log.Logger

	mu     sync.Mutex
	udpSrv *D.Server
	tcpSrv *D.Server
}

// NewDNSServer creates a router DNS server listening on addr (e.g. "0.0.0.0:1053").
func NewDNSServer(addr string, opts engine.RouterDNSOptions, devices *DeviceTable, logger *log.Logger) *DNSServer {
	if logger == nil {
		logger = log.Default()
	}
	return &DNSServer{addr: addr, opts: opts, devices: devices, logger: logger}
}

// SetDevices atomically updates the device & strict-destination table.
func (s *DNSServer) SetDevices(devices *DeviceTable) {
	s.mu.Lock()
	s.devices = devices
	s.mu.Unlock()
}

// SetOptions atomically updates hot-reloadable Smart DNS options (such as BlockHTTPSSVCB, FilterAAAA,
// CNIPSet, and ReverseMapTTL).
func (s *DNSServer) SetOptions(opts engine.RouterDNSOptions) {
	s.mu.Lock()
	s.opts = opts
	s.mu.Unlock()
}

// Start binds both UDP and TCP listeners synchronously before returning.
func (s *DNSServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr == "" {
		return nil
	}
	pc, err := net.ListenPacket("udp", s.addr)
	if err != nil {
		return fmt.Errorf("dns udp listen %s: %w", s.addr, err)
	}
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("dns tcp listen %s: %w", s.addr, err)
	}
	handler := D.HandlerFunc(s.serveDNS)
	s.udpSrv = &D.Server{PacketConn: pc, Handler: handler, UDPSize: 1232}
	s.tcpSrv = &D.Server{Listener: ln, Handler: handler}

	go func() {
		if err := s.udpSrv.ActivateAndServe(); err != nil {
			s.logger.Printf("[dns] udp server stopped: %v", err)
		}
	}()
	go func() {
		if err := s.tcpSrv.ActivateAndServe(); err != nil {
			s.logger.Printf("[dns] tcp server stopped: %v", err)
		}
	}()
	return nil
}

// Close stops both UDP and TCP DNS servers.
func (s *DNSServer) Close() error {
	s.mu.Lock()
	udpSrv, tcpSrv := s.udpSrv, s.tcpSrv
	s.udpSrv, s.tcpSrv = nil, nil
	s.mu.Unlock()
	var firstErr error
	if udpSrv != nil {
		if err := udpSrv.Shutdown(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if tcpSrv != nil {
		if err := tcpSrv.Shutdown(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *DNSServer) serveDNS(w D.ResponseWriter, r *D.Msg) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var srcIP netip.Addr
	isUDP := false
	if ra := w.RemoteAddr(); ra != nil {
		switch a := ra.(type) {
		case *net.UDPAddr:
			srcIP = a.AddrPort().Addr().Unmap()
			isUDP = true
		case *net.TCPAddr:
			srcIP = a.AddrPort().Addr().Unmap()
		}
	}
	if !isUDP {
		if la := w.LocalAddr(); la != nil {
			_, isUDP = la.(*net.UDPAddr)
		}
	}
	// When forwarded by local dnsmasq (127.0.0.1 / ::1) with EDNS Client Subnet enabled,
	// recover the real LAN client IP so device-level DNS policies still match.
	if srcIP.IsLoopback() && r != nil {
		if ecsIP, ok := ednsClientSubnetIP(r); ok {
			srcIP = ecsIP
		}
	}

	s.mu.Lock()
	opts := s.opts
	dev := s.devices
	s.mu.Unlock()
	if dev != nil && r != nil && len(r.Question) == 1 {
		_, flags := dev.LookupFlow(srcIP, r.Question[0].Name, netip.Addr{})
		if flags&engine.FlagStrict != 0 {
			opts.Strict = true
		}
	}
	resp, _ := engine.AnswerRouterDNS(ctx, r, srcIP, opts)
	if resp != nil {
		if isUDP {
			resp.Truncate(dnsUDPSize(r))
		}
		_ = w.WriteMsg(resp)
	}
}

func dnsUDPSize(req *D.Msg) int {
	if req != nil {
		if opt := req.IsEdns0(); opt != nil {
			return min(max(int(opt.UDPSize()), 512), 1232)
		}
	}
	return 512
}

func ednsClientSubnetIP(req *D.Msg) (netip.Addr, bool) {
	opt := req.IsEdns0()
	if opt == nil {
		return netip.Addr{}, false
	}
	for _, o := range opt.Option {
		if ecs, ok := o.(*D.EDNS0_SUBNET); ok && ecs.Address != nil {
			if ip, ok := netip.AddrFromSlice(ecs.Address); ok {
				ip = ip.Unmap()
				if ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() {
					return ip, true
				}
			}
		}
	}
	return netip.Addr{}, false
}
