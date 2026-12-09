package anytls

import (
	"context"
	gotls "crypto/tls"
	"math/rand/v2"
	"net"

	utls "github.com/refraction-networking/utls"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

var helloNames = map[string]*utls.ClientHelloID{
	"chrome":  &utls.HelloChrome_Auto,
	"firefox": &utls.HelloFirefox_Auto,
	"safari":  &utls.HelloSafari_Auto,
	"ios":     &utls.HelloIOS_Auto,
	"android": &utls.HelloAndroid_11_OkHttp,
	"edge":    &utls.HelloEdge_Auto,
	"360":     &utls.Hello360_Auto,
	"qq":      &utls.HelloQQ_Auto,
}

// helloID resolves a fingerprint name. "random" picks one browser per node, weighted towards the common ones.
func helloID(name string) (*utls.ClientHelloID, bool) {
	if name == "random" {
		pick := []string{"chrome", "chrome", "chrome", "chrome", "chrome", "chrome", "safari", "safari", "safari", "ios", "ios", "firefox"}
		name = pick[rand.IntN(len(pick))]
	}
	h, ok := helloNames[name]
	return h, ok
}

type handshaker interface {
	net.Conn
	HandshakeContext(context.Context) error
}

// secure runs the TLS handshake on raw, honouring ctx; on error raw is closed.
func (s *settings) secure(ctx context.Context, raw net.Conn) (net.Conn, error) {
	verify := s.PinSHA256 != ""
	var c handshaker
	if s.hello == nil {
		cfg := &gotls.Config{ServerName: s.ServerName, InsecureSkipVerify: s.SkipVerify || verify, MinVersion: gotls.VersionTLS12, NextProtos: s.ALPN, ClientSessionCache: s.tlsCache}
		if verify {
			cfg.VerifyPeerCertificate = outbound.PinVerifier(s.pin, s.ServerName)
		}
		c = gotls.Client(raw, cfg)
	} else {
		cfg := &utls.Config{ServerName: s.ServerName, InsecureSkipVerify: s.SkipVerify || verify, MinVersion: utls.VersionTLS12, NextProtos: s.ALPN, ClientSessionCache: s.utlsCache}
		if verify {
			cfg.VerifyPeerCertificate = outbound.PinVerifier(s.pin, s.ServerName)
		}
		c = utls.UClient(raw, cfg, *s.hello)
	}
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}
