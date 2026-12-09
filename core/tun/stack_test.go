package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/fly-go-run/AppRoute/core/engine"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// startEchoSocks5 runs a minimal offline SOCKS5 server (no-auth, CONNECT + UDP ASSOCIATE)
// that echoes TCP payloads (preserving half-close) and echoes UDP datagrams back with the
// SOCKS5 header intact. This lets us test full Fake-IP -> V2 rule -> proxy node -> echo flows.
func startEchoSocks5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocks5Client(c)
		}
	}()
	return ln.Addr().String()
}

func handleSocks5Client(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	switch req[3] {
	case 1:
		_, _ = io.ReadFull(c, make([]byte, 4+2))
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		_, _ = io.ReadFull(c, make([]byte, int(l[0])+2))
	case 4:
		_, _ = io.ReadFull(c, make([]byte, 16+2))
	default:
		return
	}
	switch req[1] {
	case 1: // CONNECT -> echo TCP + half-close
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		_, _ = io.Copy(c, c)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	case 3: // UDP ASSOCIATE -> echo UDP datagrams
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer pc.Close()
		uport := pc.LocalAddr().(*net.UDPAddr).Port
		rep := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(uport >> 8), byte(uport)}
		if _, err := c.Write(rep); err != nil {
			return
		}
		go func() {
			buf := make([]byte, 65535)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], addr)
			}
		}()
		_, _ = io.Copy(io.Discard, c)
	}
}

type clientStack struct {
	s      *stack.Stack
	ep     *channel.Endpoint
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newTestPair(t *testing.T, dnsAddr netip.Addr, dnsOpts engine.RouterDNSOptions) (*Stack, *clientStack) {
	t.Helper()

	clientEP := channel.New(256, 1500, "")
	cs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	const clientNIC = tcpip.NICID(1)
	if err := cs.CreateNIC(clientNIC, clientEP); err != nil {
		t.Fatalf("client CreateNIC: %s", err)
	}
	clientIP := tcpip.AddrFrom4([4]byte{198, 18, 0, 1})
	if err := cs.AddProtocolAddress(clientNIC, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   clientIP,
			PrefixLen: 16,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress: %s", err)
	}
	cs.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: clientNIC},
	})

	tunStack, err := New(Config{
		MTU:        1500,
		DNSAddrs:   []netip.Addr{dnsAddr},
		DNSOptions: dnsOpts,
		WriteBatch: func(pkts []OutPacket) {
			for _, p := range pkts {
				if p.Proto != 4 {
					continue
				}
				pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(p.Data),
				})
				clientEP.InjectInbound(ipv4.ProtocolNumber, pb)
				pb.DecRef()
			}
		},
	})
	if err != nil {
		t.Fatalf("tun.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	client := &clientStack{s: cs, ep: clientEP, cancel: cancel}
	client.wg.Add(1)
	go func() {
		defer client.wg.Done()
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			raw := append([]byte(nil), view.AsSlice()...)
			view.Release()
			pkt.DecRef()
			tunStack.InjectPacket(raw)
		}
	}()

	t.Cleanup(func() {
		cancel()
		clientEP.Close()
		client.wg.Wait()
		cs.Close()
		tunStack.Close()
	})
	return tunStack, client
}

func TestTUNStackFakeIPTCPUDPAndQUICRefusal(t *testing.T) {
	socksAddr := startEchoSocks5(t)

	if err := engine.SetEnhancedMode(engine.EnhancedOn, "198.18.0.1/16"); err != nil {
		t.Fatalf("SetEnhancedMode: %v", err)
	}
	t.Cleanup(func() {
		_ = engine.SetEnhancedMode(engine.EnhancedOff, "")
		engine.Stop()
	})
	socksHost, socksPortStr, _ := net.SplitHostPort(socksAddr)
	localYAML := "proxies:\n  - name: ProxyNode\n    type: socks5\n    server: " + socksHost + "\n    port: " + socksPortStr + "\n    udp: true\n"
	profileJSON := `{"version":1,"localSources":[{"id":"ls1","name":"test"}]}`
	_, err := engine.Start(engine.Options{
		HomeDir:          t.TempDir(),
		Profile:          profileJSON,
		SecretURLs:       map[string]string{"ls1": localYAML},
		Rules:            "DOMAIN-SUFFIX,proxied.example,ProxyNode · ls1\nIP-CIDR,203.0.113.0/24,ProxyNode · ls1,no-resolve\nMATCH,DIRECT",
		ControllerPort:   freePort(t),
		ControllerSecret: "tun-test",
	})
	if err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	dnsIP := netip.MustParseAddr("198.18.0.2")
	tunStack, client := newTestPair(t, dnsIP, engine.RouterDNSOptions{
		FakeIP:         true,
		BlockHTTPSSVCB: true,
		FilterAAAA:     true,
	})

	// 1. UDP DNS query to tunnel DNS 198.18.0.2:53 returns a Fake-IP in 198.18.0.0/16.
	dnsUDP, err := gonet.DialUDP(client.s, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP DNS: %v", err)
	}
	q := new(D.Msg)
	q.SetQuestion("api.proxied.example.", D.TypeA)
	qRaw, _ := q.Pack()
	if _, err := dnsUDP.Write(qRaw); err != nil {
		t.Fatalf("dns udp write: %v", err)
	}
	_ = dnsUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
	dBuf := make([]byte, 512)
	dn, err := dnsUDP.Read(dBuf)
	_ = dnsUDP.Close()
	if err != nil {
		t.Fatalf("dns udp read: %v", err)
	}
	var resp D.Msg
	if err := resp.Unpack(dBuf[:dn]); err != nil || len(resp.Answer) != 1 {
		t.Fatalf("dns unpack failed: err=%v answers=%d", err, len(resp.Answer))
	}
	fakeA, ok := resp.Answer[0].(*D.A)
	if !ok {
		t.Fatalf("expected A record, got %T", resp.Answer[0])
	}
	fakeIP, ok := netip.AddrFromSlice(fakeA.A.To4())
	if !ok || !netip.MustParsePrefix("198.18.0.0/16").Contains(fakeIP) {
		t.Fatalf("expected fake IP in 198.18.0.0/16, got %v", fakeA.A)
	}

	// 2. TCP echo + half-close dialing the Fake-IP -> restored to api.proxied.example -> ProxyNode -> echo!
	tcpConn, err := gonet.DialTCP(client.s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP Fake-IP: %v", err)
	}
	msg := []byte("hello-approute-ios-fakeip-tcp")
	if _, err := tcpConn.Write(msg); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("tcp CloseWrite: %v", err)
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("tcp echo = %q, want %q", got, msg)
	}

	// 3. UDP echo to 203.0.113.10:3478 (STUN-like non-443 port) -> ProxyNode -> SOCKS5 UDP echo!
	udpConn, err := gonet.DialUDP(client.s, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 10}),
		Port: 3478,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	uMsg := []byte("udp-ping-ios-proxy")
	if _, err := udpConn.Write(uMsg); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	uBuf := make([]byte, 128)
	n, err := udpConn.Read(uBuf)
	_ = udpConn.Close()
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !bytes.Equal(uBuf[:n], uMsg) {
		t.Fatalf("udp echo = %q, want %q", uBuf[:n], uMsg)
	}

	// 4. TCP DNS query to 198.18.0.2:53 also answers cleanly.
	dnsTCP, err := gonet.DialTCP(client.s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP DNS: %v", err)
	}
	var lenPrefix [2]byte
	binary.BigEndian.PutUint16(lenPrefix[:], uint16(len(qRaw)))
	_, _ = dnsTCP.Write(append(lenPrefix[:], qRaw...))
	_ = dnsTCP.SetReadDeadline(time.Now().Add(3 * time.Second))
	var outLen [2]byte
	if _, err := io.ReadFull(dnsTCP, outLen[:]); err != nil {
		t.Fatalf("dns tcp read len: %v", err)
	}
	outBody := make([]byte, binary.BigEndian.Uint16(outLen[:]))
	if _, err := io.ReadFull(dnsTCP, outBody); err != nil {
		t.Fatalf("dns tcp read body: %v", err)
	}
	_ = dnsTCP.Close()
	var tcpResp D.Msg
	if err := tcpResp.Unpack(outBody); err != nil || len(tcpResp.Answer) != 1 {
		t.Fatalf("dns tcp unpack failed: err=%v answers=%d", err, len(tcpResp.Answer))
	}

	// 5. QUIC UDP/443 to a proxied Fake-IP must be fast-refused (zero new UDP session created, never echoed).
	beforeUDP := tunStack.Stats().ActiveUDP
	quicConn, err := gonet.DialUDP(client.s, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP QUIC: %v", err)
	}
	_, _ = quicConn.Write([]byte("quic-initial"))
	_ = quicConn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	qBuf := make([]byte, 64)
	if qn, qerr := quicConn.Read(qBuf); qerr == nil {
		t.Fatalf("QUIC UDP/443 to proxied destination should be refused, got %d bytes", qn)
	}
	if afterUDP := tunStack.Stats().ActiveUDP; afterUDP != beforeUDP {
		t.Fatalf("QUIC UDP/443 should fast-refuse without creating a UDP flow: activeUDP before=%d after=%d", beforeUDP, afterUDP)
	}
	_ = quicConn.Close()

	// 6. Verify stats recorded packets and DNS queries.
	stats := tunStack.Stats()
	if stats.PacketsIn == 0 || stats.PacketsOut == 0 || stats.DNSQueries < 2 {
		t.Fatalf("unexpected tun stats: %+v", stats)
	}
	_ = strconv.Itoa(int(stats.PacketsIn))
}

func TestTUNStackWritePackedBatchZeroAllocPath(t *testing.T) {
	clientEP := channel.New(64, 4096, "")
	cs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	const nic = tcpip.NICID(1)
	if err := cs.CreateNIC(nic, clientEP); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	_ = cs.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{198, 18, 0, 1}), PrefixLen: 16},
	}, stack.AddressProperties{})
	cs.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})

	if err := engine.SetEnhancedMode(engine.EnhancedOn, "198.18.0.1/16"); err != nil {
		t.Fatalf("SetEnhancedMode: %v", err)
	}
	t.Cleanup(func() {
		_ = engine.SetEnhancedMode(engine.EnhancedOff, "")
		engine.Stop()
	})
	if _, err := engine.Start(engine.Options{
		HomeDir:          t.TempDir(),
		ShareLinks:       "socks5://127.0.0.1:1080#NodeA",
		Rules:            "MATCH,DIRECT",
		ControllerPort:   freePort(t),
		ControllerSecret: "packed-test",
	}); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	tunStack, err := New(Config{
		MTU:        4096,
		DNSAddrs:   []netip.Addr{netip.MustParseAddr("198.18.0.2")},
		DNSOptions: engine.RouterDNSOptions{FakeIP: true},
		WritePackedBatch: func(packed []byte) {
			off := 0
			for off+5 <= len(packed) {
				proto := packed[off]
				n := int(binary.LittleEndian.Uint32(packed[off+1 : off+5]))
				off += 5
				if n <= 0 || off+n > len(packed) {
					break
				}
				if proto == 4 {
					pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: buffer.MakeWithData(packed[off : off+n]),
					})
					clientEP.InjectInbound(ipv4.ProtocolNumber, pb)
					pb.DecRef()
				}
				off += n
			}
		},
	})
	if err != nil {
		t.Fatalf("tun.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := append([]byte(nil), v.AsSlice()...)
			v.Release()
			pkt.DecRef()
			tunStack.InjectPacket(raw)
		}
	}()
	t.Cleanup(func() {
		cancel()
		clientEP.Close()
		wg.Wait()
		cs.Close()
		tunStack.Close()
	})

	conn, err := gonet.DialUDP(cs, nil, &tcpip.FullAddress{
		NIC:  nic,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()
	req := new(D.Msg)
	req.SetQuestion("packed.example.", D.TypeA)
	rawReq, _ := req.Pack()
	_, _ = conn.Write(rawReq)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read packed DNS reply: %v", err)
	}
	var resp D.Msg
	if err := resp.Unpack(buf[:n]); err != nil || len(resp.Answer) != 1 {
		t.Fatalf("unexpected packed DNS reply: err=%v answers=%d", err, len(resp.Answer))
	}
}

// startHalfCloseStallSocks5 runs a minimal offline SOCKS5 server that accepts CONNECT,
// reads until client EOF, signals `sawEOF`, and intentionally keeps the server side open
// until `release` is closed (simulating a remote peer/proxy that holds a half-closed
// StateCloseWait connection open during tunnel teardown).
func startHalfCloseStallSocks5(t *testing.T) (addr string, sawEOF <-chan struct{}, release func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall socks5: %v", err)
	}
	eofCh := make(chan struct{})
	relCh := make(chan struct{})
	var eofOnce sync.Once
	var relOnce sync.Once
	doRelease := func() {
		relOnce.Do(func() {
			close(relCh)
			_ = ln.Close()
		})
	}
	t.Cleanup(doRelease)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, hdr[1])); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 1:
					_, _ = io.ReadFull(c, make([]byte, 4+2))
				case 3:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					_, _ = io.ReadFull(c, make([]byte, int(l[0])+2))
				case 4:
					_, _ = io.ReadFull(c, make([]byte, 16+2))
				default:
					return
				}
				if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
				eofOnce.Do(func() { close(eofCh) })
				<-relCh
			}(c)
		}
	}()
	return ln.Addr().String(), eofCh, doRelease
}

func TestTUNStackStopAfterCoreStopWithHalfClosedTCP(t *testing.T) {
	socksAddr, sawEOF, release := startHalfCloseStallSocks5(t)
	defer release()
	socksHost, socksPortStr, _ := net.SplitHostPort(socksAddr)
	localYAML := "proxies:\n  - name: StallProxy\n    type: socks5\n    server: " + socksHost + "\n    port: " + socksPortStr + "\n"
	profileJSON := `{"version":1,"localSources":[{"id":"ls1","name":"test"}]}`

	if _, err := engine.Start(engine.Options{
		HomeDir:          t.TempDir(),
		Profile:          profileJSON,
		SecretURLs:       map[string]string{"ls1": localYAML},
		Rules:            "IP-CIDR,203.0.113.0/24,StallProxy · ls1,no-resolve\nMATCH,DIRECT",
		ControllerPort:   freePort(t),
		ControllerSecret: "halfclose-order-test",
	}); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	t.Cleanup(engine.Stop)

	tunStack, client := newTestPair(t, netip.MustParseAddr("198.18.0.2"), engine.RouterDNSOptions{})

	conn, err := gonet.DialTCP(client.s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 55}),
		Port: 9000,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP stall server: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	select {
	case <-sawEOF:
	case <-time.After(3 * time.Second):
		t.Fatal("stall server did not observe client FIN")
	}

	// Simulate PacketTunnelProvider.stopTunnel: stop core FIRST (theConns.CloseAll kills remote),
	// then stop TUN stack. Must drain cleanly well below closeWaitTimeout.
	start := time.Now()
	engine.Stop()
	tunStack.Close()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("stop order (core -> tun) took %v, expected < 1s", elapsed)
	}
}

func TestTUNStackCloseTimeoutWithStalledHalfClosedTCP(t *testing.T) {
	prevTimeout := closeWaitTimeout
	closeWaitTimeout = 150 * time.Millisecond
	t.Cleanup(func() { closeWaitTimeout = prevTimeout })

	socksAddr, sawEOF, release := startHalfCloseStallSocks5(t)
	defer release()
	socksHost, socksPortStr, _ := net.SplitHostPort(socksAddr)
	localYAML := "proxies:\n  - name: StallProxy\n    type: socks5\n    server: " + socksHost + "\n    port: " + socksPortStr + "\n"
	profileJSON := `{"version":1,"localSources":[{"id":"ls1","name":"test"}]}`

	if _, err := engine.Start(engine.Options{
		HomeDir:          t.TempDir(),
		Profile:          profileJSON,
		SecretURLs:       map[string]string{"ls1": localYAML},
		Rules:            "IP-CIDR,203.0.113.0/24,StallProxy · ls1,no-resolve\nMATCH,DIRECT",
		ControllerPort:   freePort(t),
		ControllerSecret: "halfclose-timeout-test",
	}); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	t.Cleanup(engine.Stop)

	tunStack, client := newTestPair(t, netip.MustParseAddr("198.18.0.2"), engine.RouterDNSOptions{})

	conn, err := gonet.DialTCP(client.s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 56}),
		Port: 9000,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP stall server: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	select {
	case <-sawEOF:
	case <-time.After(3 * time.Second):
		t.Fatal("stall server did not observe client FIN")
	}

	// Even if Stack.Close() is called before engine.Stop() while a half-closed remote stalls,
	// bounded waitDrain guarantees Close() returns promptly instead of deadlocking forever.
	start := time.Now()
	tunStack.Close()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("tunStack.Close() blocked for %v with closeWaitTimeout=150ms", elapsed)
	}
	engine.Stop()
}

func TestTUNFakeIPQUICRefusesUndecidableIPRule(t *testing.T) {
	// With Fake-IP enabled and an IP-CIDR rule without no-resolve (equivalent to RULE-SET,geoip-cn,DIRECT),
	// PreviewRouteFromNoLookup returns ErrRouteUndecidable. UDP/443 (QUIC) must be refused immediately
	// (ICMP Port Unreachable) rather than forwarded into a slow DNS-resolving UDP path.
	if err := engine.SetEnhancedMode(engine.EnhancedOn, "198.18.0.0/16"); err != nil {
		t.Fatalf("SetEnhancedMode: %v", err)
	}
	t.Cleanup(func() { _ = engine.SetEnhancedMode(engine.EnhancedOff, "") })

	localYAML := "proxies:\n  - name: DummyProxy\n    type: socks5\n    server: 127.0.0.1\n    port: 1\n"
	if _, err := engine.Start(engine.Options{
		HomeDir:          t.TempDir(),
		Profile:          `{"version":1,"localSources":[{"id":"ls1","name":"test"}]}`,
		SecretURLs:       map[string]string{"ls1": localYAML},
		Rules:            "IP-CIDR,1.2.3.4/32,DIRECT\nMATCH,DIRECT",
		ControllerPort:   freePort(t),
		ControllerSecret: "quic-undecidable-test",
	}); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	t.Cleanup(engine.Stop)

	dnsIP := netip.MustParseAddr("198.18.0.2")
	tunStack, client := newTestPair(t, dnsIP, engine.RouterDNSOptions{FakeIP: true})

	// Resolve a hostname via TUN DNS to allocate a Fake-IP in 198.18.0.0/16.
	dnsConn, err := gonet.DialUDP(client.s, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(dnsIP.As4()),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP dns: %v", err)
	}
	defer dnsConn.Close()

	req := new(D.Msg)
	req.SetQuestion("quic-geoip.example.", D.TypeA)
	rawReq, _ := req.Pack()
	_, _ = dnsConn.Write(rawReq)
	_ = dnsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := dnsConn.Read(buf)
	if err != nil {
		t.Fatalf("Read DNS reply: %v", err)
	}
	var resp D.Msg
	if err := resp.Unpack(buf[:n]); err != nil || len(resp.Answer) == 0 {
		t.Fatalf("unexpected DNS reply: err=%v answers=%d", err, len(resp.Answer))
	}
	aRec, ok := resp.Answer[0].(*D.A)
	if !ok {
		t.Fatalf("expected A record, got %T", resp.Answer[0])
	}
	fakeIP, ok := netip.AddrFromSlice(aRec.A.To4())
	if !ok {
		t.Fatalf("invalid fake IP %v", aRec.A)
	}

	// Send UDP/443 (QUIC) to the Fake-IP: handleUDP must refuse it instead of opening a UDP session.
	quicConn, err := gonet.DialUDP(client.s, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP quic: %v", err)
	}
	defer quicConn.Close()
	if _, err := quicConn.Write([]byte("quic-initial")); err != nil {
		t.Fatalf("Write quic: %v", err)
	}
	_ = quicConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = quicConn.Read(make([]byte, 64))
	if err == nil {
		t.Fatal("expected UDP/443 to Fake-IP to be refused, got a reply")
	}
	if tunStack.Stats().ActiveUDP != 0 {
		t.Fatalf("expected 0 active UDP sessions after QUIC refusal, got %d", tunStack.Stats().ActiveUDP)
	}
}
