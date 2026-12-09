// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package vless

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/crypto/hkdf"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// The transport handshakes. Both run on a socket the caller's dialer opened, honour ctx while they run, and leave a
// connection that is independent of ctx afterwards.

// authError is a Reality handshake that ended with a certificate that is not Reality-signed (what a server answers a
// ClientHello it does not accept, or a stranger answering for it). Network errors are never one.
type authError struct {
	cause error
	// canTry: the hello had an X25519MLKEM768 share, so the other form is a different hello.
	canTry bool
}

func (e *authError) Error() string { return "REALITY authentication failed: " + e.cause.Error() }
func (e *authError) Unwrap() error { return e.cause }

// secure runs the handshake the node's security needs on raw and returns the connection to speak VLESS over. On error
// raw is closed.
func (n *node) secure(ctx context.Context, raw net.Conn, keep bool) (net.Conn, error) {
	switch n.s.Security {
	case SecurityReality:
		c, err := n.realityClient(ctx, raw, keep)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return c, nil
	case SecurityTLS:
		c, err := n.tlsClient(ctx, raw)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return c, nil
	}
	return raw, nil
}

func (n *node) tlsClient(ctx context.Context, raw net.Conn) (net.Conn, error) {
	s := &n.s
	cfg := &gotls.Config{
		ServerName:         s.ServerName,
		InsecureSkipVerify: s.SkipVerify,
		MinVersion:         gotls.VersionTLS12,
		NextProtos:         s.ALPN,
		ClientSessionCache: n.tlsCache,
	}
	if s.ws != nil {
		cfg.NextProtos = []string{"http/1.1"} // a server that picked h2 could not upgrade
	}
	if s.pin != nil {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = outbound.PinVerifier(s.pin, s.ServerName)
	}
	var c xtls.Interface
	if s.fp == "" {
		c = xtls.Client(raw, cfg).(xtls.Interface)
	} else {
		c = xtls.UClient(raw, cfg, xtls.GetFingerprint(s.fp)).(xtls.Interface)
		if u, ok := c.(*xtls.UConn); ok && n.utlsCache != nil {
			u.SetSessionCache(n.utlsCache)
		}
	}
	var err error
	if u, ok := c.(*xtls.UConn); ok && (s.ws != nil || s.XHTTP != nil) && len(cfg.NextProtos) > 0 {
		err = handshakeWithALPN(ctx, u, cfg.NextProtos)
	} else {
		err = c.HandshakeContext(ctx)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// handshakeWithALPN runs a uTLS handshake whose hello is the fingerprint's with its ALPN extension set to alpn: a
// transport that must not be offered h2 (WebSocket, XHTTP over HTTP/1.1) or must not fall back to HTTP/1.1 (XHTTP over
// HTTP/2) cannot take the fingerprint's own list.
//
// Adapted from Xray-core transport/internet/tls/tls.go UConn.WebsocketHandshakeContext (MPL-2.0).
func handshakeWithALPN(ctx context.Context, c *xtls.UConn, alpn []string) error {
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	set := false
	for _, ext := range c.Extensions {
		if a, ok := ext.(*utls.ALPNExtension); ok {
			a.AlpnProtocols = alpn
			set = true
			break
		}
	}
	if !set {
		c.Extensions = append(c.Extensions, &utls.ALPNExtension{AlpnProtocols: alpn})
	}
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	return c.HandshakeContext(ctx)
}

// realityClient is the client side of the Reality handshake: the ClientHello carries, in its session id, the short id
// and the time sealed with a key derived from our key share and the server's public key. Only the server holding the
// private key can read it, and it proves itself by signing its certificate with the same key material.
//
// Adapted from Xray-core transport/internet/reality/reality.go UClient (MPL-2.0). Differences: no probing of the dest
// site (SpiderX) when the certificate is a stranger's, the failure is reported (authError) so the node can try the
// other key exchange form; the X25519MLKEM768 share can be left out of the hello; no ML-DSA-65 check and no debug
// output.
func (n *node) realityClient(ctx context.Context, raw net.Conn, keep bool) (net.Conn, error) {
	s := &n.s
	u := &reality.UConn{Config: n.realityCfg, ServerName: s.ServerName}
	notReality := false
	ucfg := &utls.Config{
		ServerName:             s.ServerName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error {
			err := u.VerifyPeerCertificate(raw, chains)
			if !u.Verified {
				notReality = true
			}
			return err
		},
	}
	fp := *xtls.GetFingerprint(s.fp)
	var hadShare bool
	if !keep {
		// Build directly from a fresh spec without X25519MLKEM768 so ApplyPreset skips ML-KEM-768 key generation
		// and avoids building the handshake state twice. UTLSIdToSpec allocates a new spec per call (preserving
		// extension shuffling) and only fails for randomized/golang presets, which fall back below.
		if spec, err := utls.UTLSIdToSpec(fp); err == nil {
			hadShare = stripSpecMLKEM(&spec)
			u.UConn = utls.UClient(raw, ucfg, utls.HelloCustom)
			if err := u.ApplyPreset(&spec); err != nil {
				return nil, err
			}
			if err := u.BuildHandshakeState(); err != nil {
				return nil, err
			}
		}
	}
	if u.UConn == nil {
		u.UConn = utls.UClient(raw, ucfg, fp)
		if err := u.BuildHandshakeState(); err != nil {
			return nil, err
		}
		hadShare = helloHasMLKEM(u.UConn)
		if !keep && hadShare {
			for _, ext := range u.Extensions {
				switch e := ext.(type) {
				case *utls.SupportedCurvesExtension:
					e.Curves = slices.DeleteFunc(e.Curves, func(c utls.CurveID) bool { return c == utls.X25519MLKEM768 })
				case *utls.KeyShareExtension:
					e.KeyShares = slices.DeleteFunc(e.KeyShares, func(k utls.KeyShare) bool { return k.Group == utls.X25519MLKEM768 })
				}
			}
			if err := u.BuildHandshakeState(); err != nil {
				return nil, err
			}
		}
	}

	hello := u.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // the fixed place of the session id in the marshalled hello
	hello.SessionId[0] = core.Version_x
	hello.SessionId[1] = core.Version_y
	hello.SessionId[2] = core.Version_z
	hello.SessionId[3] = 0 // reserved
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], s.shortID[:])
	pub := n.realityPub
	if pub == nil {
		var err error
		if pub, err = ecdh.X25519().NewPublicKey(s.pub); err != nil {
			return nil, err
		}
	}
	var err error
	keys := u.HandshakeState.State13.KeyShareKeys
	if keys == nil {
		return nil, errors.New("REALITY: the hello has no key share")
	}
	ecdhe := keys.Ecdhe
	if ecdhe == nil {
		ecdhe = keys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, errors.New("REALITY: the fingerprint does not support TLS 1.3")
	}
	if u.AuthKey, err = ecdhe.ECDH(pub); err != nil || u.AuthKey == nil {
		return nil, errors.New("REALITY: no shared key")
	}
	if _, err := hkdf.New(sha256.New, u.AuthKey, hello.Random[:20], []byte("REALITY")).Read(u.AuthKey); err != nil {
		return nil, err
	}
	crypto.NewAesGcm(u.AuthKey).Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := u.HandshakeContext(ctx); err != nil {
		if notReality && ctx.Err() == nil {
			return nil, &authError{cause: err, canTry: hadShare}
		}
		return nil, err
	}
	if !u.Verified {
		return nil, &authError{cause: errors.New("real certificate"), canTry: hadShare}
	}
	return u, nil
}

func stripSpecMLKEM(spec *utls.ClientHelloSpec) bool {
	hadShare := false
	for _, ext := range spec.Extensions {
		if ks, ok := ext.(*utls.KeyShareExtension); ok {
			for _, k := range ks.KeyShares {
				if k.Group == utls.X25519MLKEM768 {
					hadShare = true
					break
				}
			}
		}
	}
	if !hadShare {
		return false
	}
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.SupportedCurvesExtension:
			e.Curves = slices.DeleteFunc(e.Curves, func(c utls.CurveID) bool { return c == utls.X25519MLKEM768 })
		case *utls.KeyShareExtension:
			e.KeyShares = slices.DeleteFunc(e.KeyShares, func(k utls.KeyShare) bool { return k.Group == utls.X25519MLKEM768 })
			// Presets such as Firefox 148 pair X25519MLKEM768 with an X25519 share carrying a 1-byte hybrid-reuse
			// marker; clearing that marker lets ApplyPreset generate a standalone X25519 key share.
			for i := range e.KeyShares {
				if e.KeyShares[i].Group == utls.X25519 && len(e.KeyShares[i].Data) == 1 {
					e.KeyShares[i].Data = nil
				}
			}
		}
	}
	return true
}

func helloHasMLKEM(u *utls.UConn) bool {
	for _, ext := range u.Extensions {
		if ks, ok := ext.(*utls.KeyShareExtension); ok {
			for _, k := range ks.KeyShares {
				if k.Group == utls.X25519MLKEM768 {
					return true
				}
			}
		}
	}
	return false
}
