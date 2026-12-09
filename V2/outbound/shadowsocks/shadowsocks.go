// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package shadowsocks is AppRoute's Shadowsocks outbound: the AEAD ciphers and SIP022 (2022) over TCP, and UDP as one
// datagram per packet. The protocol (key derivation, chunking, headers, the 2022 handshake and session ids) is
// Xray-core's (MPL-2.0); what is ours is the glue that drives it without Xray's core instance, pipes, dispatcher or
// goroutines per connection (docs/specs/V2-R8a-ss-trojan-vmess.md). Plugins, the older stream ciphers and UDP over TCP
// are not offered.
//
// Adapted from Xray-core proxy/shadowsocks/client.go and proxy/shadowsocks_2022/outbound.go Process (MPL-2.0).
package shadowsocks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/xtls/xray-core/common/protocol"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	ss22 "github.com/xtls/xray-core/proxy/shadowsocks_2022"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/internal/xconn"
)

type node struct {
	s    settings
	x    *xconn.Node
	acct *ss.MemoryAccount // AEAD
	user *protocol.MemoryUser
	udp  *ss22.UDPCodec // 2022
	// salts remembers the salts 2022 servers answered with.
	salts saltPool
}

// New checks the configuration; it opens nothing, the first dial connects.
func New(cfg Config) (outbound.Outbound, error) {
	s, err := cfg.check()
	if err != nil {
		return nil, err
	}
	n := &node{s: s, x: xconn.NewNode(cfg.HandshakeTimeout)}
	if s.is2022() {
		if n.udp, err = ss22.NewUDPPacketCodec(s.method22, s.psk); err != nil {
			return nil, errors.New("invalid key")
		}
		return n, nil
	}
	acct, err := (&ss.Account{CipherType: s.cipherType, Password: s.Password}).AsAccount()
	if err != nil {
		return nil, errors.New("unsupported cipher")
	}
	n.acct = acct.(*ss.MemoryAccount)
	n.user = &protocol.MemoryUser{Account: n.acct}
	return n, nil
}

func (n *node) SupportsUDP() bool { return n.s.UDP }

func (n *node) ResetSession() { n.x.Reset() }

func (n *node) Close() error { return n.x.Close() }

func (n *node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	dctx, done, err := n.x.BeginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	raw, err := n.s.Dialer.DialServer(dctx, net.JoinHostPort(n.s.Server, strconv.Itoa(int(n.s.Port))))
	if err != nil {
		return nil, xconn.DialError(dctx, err)
	}
	dest := xconn.TCPDestination(host, port)
	var codec xconn.Codec
	if n.s.is2022() {
		codec = &codec22{n: n, dest: dest}
	} else {
		codec = &codecAEAD{n: n, dest: dest}
	}
	st, ok := n.x.Open(raw, codec)
	if !ok {
		return nil, outbound.ErrClosed
	}
	return st, nil
}

// ListenUDP opens an association: a UDP socket to the server that carries every datagram written to it, each with its
// own destination, and every reply with the address it came from.
func (n *node) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	if !n.s.UDP {
		return nil, outbound.ErrUDPUnsupported
	}
	dctx, done, err := n.x.BeginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	ips, err := n.s.Dialer.ResolveServer(dctx, n.s.Server)
	if err != nil {
		return nil, xconn.DialError(dctx, err)
	}
	if len(ips) == 0 {
		return nil, errors.New("server has no address")
	}
	server := netip.AddrPortFrom(ips[0], n.s.Port)
	pc, err := n.s.Dialer.ListenServer(dctx, server)
	if err != nil {
		return nil, xconn.DialError(dctx, err)
	}
	var codec datagramCodec
	if n.s.is2022() {
		sess, err := n.udp.NewClientSession()
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		codec = &datagram22{sess: sess}
	} else {
		codec = &datagramAEAD{n: n}
	}
	p := &packetConn{pc: pc, node: n, server: &net.UDPAddr{IP: server.Addr().AsSlice(), Port: int(server.Port())}, codec: codec}
	if !n.x.Track(p) {
		_ = pc.Close()
		return nil, outbound.ErrClosed
	}
	return p, nil
}
