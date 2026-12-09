package shadowsocks

import (
	"errors"
	"strings"
	"time"

	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	ss22 "github.com/xtls/xray-core/proxy/shadowsocks_2022"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// The ciphers this outbound speaks. The older stream ciphers (rc4-md5, the cfb and ctr families) and any cipher Xray's
// implementation does not have are not here: a node that asks for one stays on the proxy engine's outbound.
const (
	AES128GCM         = "aes-128-gcm"
	AES256GCM         = "aes-256-gcm"
	ChaCha20Poly1305  = "chacha20-ietf-poly1305"
	XChaCha20Poly1305 = "xchacha20-ietf-poly1305"

	Blake3AES128GCM        = "2022-blake3-aes-128-gcm"
	Blake3AES256GCM        = "2022-blake3-aes-256-gcm"
	Blake3ChaCha20Poly1305 = "2022-blake3-chacha20-poly1305"
)

// Config is one Shadowsocks node (AEAD or 2022), over TCP and UDP, with no plugin. Zero values mean the defaults.
type Config struct {
	Server   string // host name or IP literal; the dialer resolves it
	Port     uint16
	Method   string // one of the constants above (case does not matter)
	Password string // a 2022 method takes the base64 key (or the "server key:user key" pair)
	UDP      bool   // whether the node carries UDP

	// HandshakeTimeout bounds one dial when the caller's context sets none; default 10 s.
	HandshakeTimeout time.Duration
	Dialer           outbound.Dialer
}

type settings struct {
	Config
	method string
	// AEAD (the original protocol)
	cipherType ss.CipherType
	// 2022
	method22 *ss22.CipherMethod
	psk      [][]byte
}

func (c Config) check() (settings, error) {
	s := settings{Config: c, method: strings.ToLower(c.Method)}
	if c.Server == "" {
		return s, errors.New("missing server")
	}
	if c.Port == 0 {
		return s, errors.New("invalid port")
	}
	if c.Password == "" {
		return s, errors.New("missing password")
	}
	switch s.method {
	case AES128GCM:
		s.cipherType = ss.CipherType_AES_128_GCM
	case AES256GCM:
		s.cipherType = ss.CipherType_AES_256_GCM
	case ChaCha20Poly1305:
		s.cipherType = ss.CipherType_CHACHA20_POLY1305
	case XChaCha20Poly1305:
		s.cipherType = ss.CipherType_XCHACHA20_POLY1305
	case Blake3AES128GCM, Blake3AES256GCM, Blake3ChaCha20Poly1305:
		m, err := ss22.GetCipherMethod(s.method)
		if err != nil {
			return s, errors.New("unsupported cipher")
		}
		psk, err := ss22.ParsePSKList(c.Password, m.KeySaltLength)
		if err != nil {
			return s, errors.New("invalid key")
		}
		if m.IsChaCha && len(psk) > 1 {
			return s, errors.New("invalid key")
		}
		s.method22, s.psk = m, psk
	default:
		return s, errors.New("unsupported cipher")
	}
	return s, nil
}

func (s *settings) is2022() bool { return s.method22 != nil }
