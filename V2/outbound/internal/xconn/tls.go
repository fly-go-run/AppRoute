// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package xconn

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"net"
	"strings"

	utls "github.com/refraction-networking/utls"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// TLS is the TLS layer under a protocol that rides on one (Trojan always, VMess when the node says so).
type TLS struct {
	ServerName string // SNI and name checked
	// Fingerprint is the uTLS ClientHello to imitate, one of Xray's names; "" sends the standard library's hello.
	Fingerprint string
	SkipVerify  bool
	PinSHA256   string // hex SHA-256 of a certificate in the chain, replaces the system trust check
	ALPN        []string
	// WebSocket says a WebSocket upgrade follows: the handshake offers http/1.1 only, whatever ALPN says (a server that
	// picked h2 could not upgrade), and a uTLS hello keeps its fingerprint with just that ALPN.
	WebSocket bool
}

// Checked is a TLS configuration that passed Check.
type Checked struct {
	TLS
	pin       []byte
	fp        string
	tlsCache  gotls.ClientSessionCache
	utlsCache utls.ClientSessionCache
}

// Check validates the settings: the fingerprint name and the pin.
func (t TLS) Check() (Checked, error) {
	c := Checked{TLS: t}
	name := strings.ToLower(t.Fingerprint)
	if name == "none" {
		name = ""
	}
	if name != "" && xtls.GetFingerprint(name) == nil {
		return c, errors.New("unknown fingerprint")
	}
	c.fp = name
	if c.fp == "" {
		c.tlsCache = gotls.NewLRUClientSessionCache(32)
	} else {
		c.utlsCache = utls.NewLRUClientSessionCache(32)
	}
	if t.PinSHA256 != "" {
		pin, err := outbound.ParsePin(t.PinSHA256)
		if err != nil {
			return c, err
		}
		c.pin = pin
	}
	return c, nil
}

// Client runs the handshake on raw, honouring ctx while it runs; the connection is independent of ctx afterwards. On
// error raw is closed.
//
// Adapted from Xray-core transport/internet/tls (Client, UClient) and V2/outbound/vless tlsClient (MPL-2.0).
func (c Checked) Client(ctx context.Context, raw net.Conn) (net.Conn, error) {
	cfg := &gotls.Config{
		ServerName:         c.ServerName,
		InsecureSkipVerify: c.SkipVerify,
		MinVersion:         gotls.VersionTLS12,
		NextProtos:         c.ALPN,
		ClientSessionCache: c.tlsCache,
	}
	if c.WebSocket {
		cfg.NextProtos = []string{"http/1.1"}
	}
	if c.pin != nil {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = outbound.PinVerifier(c.pin, c.ServerName)
	}
	var conn xtls.Interface
	if c.fp == "" {
		conn = xtls.Client(raw, cfg).(xtls.Interface)
	} else {
		conn = xtls.UClient(raw, cfg, xtls.GetFingerprint(c.fp)).(xtls.Interface)
		if u, ok := conn.(*xtls.UConn); ok && c.utlsCache != nil {
			u.SetSessionCache(c.utlsCache)
		}
	}
	var err error
	if u, ok := conn.(*xtls.UConn); ok && c.WebSocket {
		err = u.WebsocketHandshakeContext(ctx) // the same hello with its ALPN extension replaced
	} else {
		err = conn.HandshakeContext(ctx)
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}
