package vless

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/uuid"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
)

// Security is what protects the TCP connection to the server.
type Security uint8

const (
	// SecurityNone is a plain TCP connection: the VLESS header and the data are in the clear.
	SecurityNone Security = iota
	// SecurityTLS is TLS 1.2 or 1.3 with the server's certificate checked (or pinned).
	SecurityTLS
	// SecurityReality is the Reality handshake: a TLS 1.3 ClientHello that only the holder of the private key
	// answers with its own key, everyone else gets the site the server borrows its handshake from.
	SecurityReality
)

// KeyExchange says whether a Reality ClientHello offers the X25519MLKEM768 key share (RL1, docs/specs/RL1-*.md).
type KeyExchange uint8

const (
	// KeyExchangeAuto starts without the share and follows the server: when the handshake ends with a certificate that
	// is not Reality-signed (what a server answers a hello it does not accept) it dials once more with the other form
	// and remembers the one that worked, per server and key, for the life of the process.
	KeyExchangeAuto KeyExchange = iota
	// KeyExchangeKeep always offers the share (Xray servers from v26.9 require it).
	KeyExchangeKeep
	// KeyExchangeRemove never offers it (older servers do not cope with it).
	KeyExchangeRemove
)

// FlowVision is the only flow control this outbound speaks (XTLS Vision).
const FlowVision = "xtls-rprx-vision"

// Config is one VLESS node over TCP. Zero values mean the defaults.
type Config struct {
	Server string // host name or IP literal; the dialer resolves it
	Port   uint16
	UUID   string // an id in UUID form or any string of at most 30 bytes, which maps to one (as Xray does)
	Flow   string // "" or FlowVision (needs TLS or Reality)

	Security   Security
	ServerName string // SNI and name checked; default Server
	// Fingerprint is the uTLS ClientHello to imitate, one of Xray's names (chrome, firefox, safari, ios, android, edge,
	// 360, qq, random). Reality needs one; TLS without one sends the standard library's hello.
	Fingerprint string
	SkipVerify  bool     // TLS only
	PinSHA256   string   // TLS only: hex SHA-256 of a certificate in the chain, replaces the system trust check
	ALPN        []string // TLS only

	// WebSocket or XHTTP, at most one, carry the VLESS stream over that transport instead of the bare connection (V2-R8b).
	// Neither goes with a flow (Vision needs the TLS connection itself); WebSocket does not go with Reality; with
	// WebSocket the TLS offers http/1.1 only, with XHTTP over TLS ALPN is h2 unless it says http/1.1 alone.
	WebSocket *transport.WebSocket
	XHTTP     *transport.XHTTP

	RealityPublicKey string // base64url, 32 bytes
	RealityShortID   string // hex, at most 8 bytes
	KeyExchange      KeyExchange

	// HandshakeTimeout bounds one dial (connect and handshake) when the caller's context sets none; default 10 s.
	HandshakeTimeout time.Duration
	Dialer           outbound.Dialer
	// Logf receives the one-line notices (a Reality node switching its key exchange); never a node name, address or
	// key. nil: silent.
	Logf func(string)
}

const defaultHandshakeTimeout = 10 * time.Second

// settings is a checked Config.
type settings struct {
	Config
	id      uuid.UUID
	ws      *transport.WSClient
	pin     []byte
	pub     []byte
	pubKey  *ecdh.PublicKey
	shortID [8]byte
	fp      string
	// formKey identifies the node in the Reality key-exchange memory: server, port and public key.
	formKey string
}

func (c Config) check() (settings, error) {
	s := settings{Config: c}
	if c.Server == "" {
		return s, errors.New("missing server")
	}
	if c.Port == 0 {
		return s, errors.New("invalid port")
	}
	id, err := uuid.ParseString(c.UUID)
	if err != nil {
		return s, errors.New("invalid uuid")
	}
	s.id = id
	switch c.Flow {
	case "":
	case FlowVision:
		if c.Security == SecurityNone {
			return s, errors.New("flow needs TLS or Reality")
		}
	default:
		return s, fmt.Errorf("unsupported flow")
	}
	if c.ServerName == "" {
		s.ServerName = c.Server
	}
	if c.WebSocket != nil || c.XHTTP != nil {
		switch {
		case c.WebSocket != nil && c.XHTTP != nil:
			return s, errors.New("one transport only")
		case c.Flow != "":
			return s, errors.New("flow does not go with a transport")
		case c.WebSocket != nil && c.Security == SecurityReality:
			return s, errors.New("WebSocket does not go with Reality")
		}
		if c.WebSocket != nil {
			if s.ws, err = c.WebSocket.Check(c.Server); err != nil {
				return s, err
			}
		}
		if c.XHTTP != nil && c.Security == SecurityTLS && len(c.ALPN) == 0 {
			s.ALPN = []string{"h2"}
		}
	}
	if s.HandshakeTimeout <= 0 {
		s.HandshakeTimeout = defaultHandshakeTimeout
	}
	name := strings.ToLower(c.Fingerprint)
	if name == "none" {
		name = ""
	}
	if name != "" && xtls.GetFingerprint(name) == nil {
		return s, errors.New("unknown fingerprint")
	}
	s.fp = name
	switch c.Security {
	case SecurityNone:
	case SecurityTLS:
		if c.PinSHA256 != "" {
			if s.pin, err = outbound.ParsePin(c.PinSHA256); err != nil {
				return s, err
			}
		}
	case SecurityReality:
		if s.fp == "" {
			return s, errors.New("Reality needs a client fingerprint")
		}
		pub, err := base64.RawURLEncoding.DecodeString(c.RealityPublicKey)
		if err != nil || len(pub) != 32 {
			return s, errors.New("invalid Reality public key")
		}
		pubKey, err := ecdh.X25519().NewPublicKey(pub)
		if err != nil {
			return s, errors.New("invalid Reality public key")
		}
		s.pub = pub
		s.pubKey = pubKey
		if len(c.RealityShortID) > 16 || len(c.RealityShortID)%2 != 0 {
			return s, errors.New("invalid Reality short id")
		}
		sid, err := hex.DecodeString(c.RealityShortID)
		if err != nil {
			return s, errors.New("invalid Reality short id")
		}
		copy(s.shortID[:], sid)
		s.formKey = fmt.Sprintf("%s:%d|%s", c.Server, c.Port, c.RealityPublicKey)
	default:
		return s, errors.New("unknown security")
	}
	return s, nil
}
