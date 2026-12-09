package anytls

import (
	gotls "crypto/tls"
	"errors"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// Config is one AnyTLS node. Zero values mean the defaults.
type Config struct {
	Server   string // host name or IP literal; the dialer resolves it
	Port     uint16
	Password string

	ServerName  string // SNI and the name checked; default Server. An IP literal sends no SNI.
	Fingerprint string // uTLS ClientHello name (chrome, firefox, safari, ios, android, edge, 360, qq, random); "" is the standard library's hello
	SkipVerify  bool
	PinSHA256   string // hex SHA-256 of a certificate in the chain, replaces the system trust check
	ALPN        []string

	// UDP says the node carries UDP (as UDP over TCP, version 2, on a stream to the magic address).
	UDP bool
	// ClientName is the "client" line of the settings frame. The protocol document suggests the real software name; it
	// is empty by default, like the implementation the node ran on before, because some providers match on it.
	ClientName string

	// The idle session pool, in the terms of the settings of the same name in Clash files. A check interval or timeout
	// of 5 s or less means the default (30 s).
	IdleCheckInterval time.Duration
	IdleTimeout       time.Duration
	MinIdleSessions   int
	DisableReuse      bool

	// HandshakeTimeout bounds one dial (connect, TLS and the first request) when the caller's context sets none;
	// default 10 s.
	HandshakeTimeout time.Duration
	Dialer           outbound.Dialer
	// Logf receives one-line notices (a server alert, a padding scheme update). Never the node's name, address or
	// password. nil: silent.
	Logf func(string)
}

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultIdleInterval     = 30 * time.Second
	defaultIdleTimeout      = 30 * time.Second
)

type settings struct {
	Config
	pin       []byte
	hello     *utls.ClientHelloID
	tlsCache  gotls.ClientSessionCache
	utlsCache utls.ClientSessionCache
}

func (c Config) check() (settings, error) {
	s := settings{Config: c}
	if c.Server == "" {
		return s, errors.New("missing server")
	}
	if c.Port == 0 {
		return s, errors.New("invalid port")
	}
	if c.Password == "" {
		return s, errors.New("missing password")
	}
	if s.ServerName == "" {
		s.ServerName = c.Server
	}
	if s.HandshakeTimeout <= 0 {
		s.HandshakeTimeout = defaultHandshakeTimeout
	}
	if s.IdleCheckInterval <= 5*time.Second {
		s.IdleCheckInterval = defaultIdleInterval
	}
	if s.IdleTimeout <= 5*time.Second {
		s.IdleTimeout = defaultIdleTimeout
	}
	if s.MinIdleSessions < 0 {
		s.MinIdleSessions = 0
	}
	if name := strings.ToLower(c.Fingerprint); name != "" && name != "none" {
		h, ok := helloID(name)
		if !ok {
			return s, errors.New("unknown fingerprint")
		}
		s.hello = h
		s.utlsCache = utls.NewLRUClientSessionCache(32)
	} else {
		s.tlsCache = gotls.NewLRUClientSessionCache(32)
	}
	if c.PinSHA256 != "" {
		pin, err := outbound.ParsePin(c.PinSHA256)
		if err != nil {
			return s, err
		}
		s.pin = pin
	}
	return s, nil
}
