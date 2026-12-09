// Package reality is a minimal compile-time stub for github.com/xtls/reality.
// AppRoute is a client-only proxy whose REALITY handshake uses uTLS directly;
// server-side REALITY entry points referenced by xray-core are intentionally unsupported.
package reality

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

// ErrServerUnsupported is returned if any REALITY server-side API is called.
var ErrServerUnsupported = errors.New("reality: server mode is not included in AppRoute client builds")

// LimitFallback mirrors the server fallback rate-limit configuration fields referenced by xray-core.
type LimitFallback struct {
	AfterBytes       uint64
	BytesPerSec      uint64
	BurstBytesPerSec uint64
}

// Config mirrors the fields populated by xray-core's transport/internet/reality/config.go.
type Config struct {
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	Show bool
	Type string
	Dest string
	Xver byte

	ServerNames  map[string]bool
	PrivateKey   []byte
	MinClientVer []byte
	MaxClientVer []byte
	MaxTimeDiff  time.Duration
	ShortIds     map[[8]byte]bool
	Mldsa65Key   []byte

	LimitFallbackUpload   LimitFallback
	LimitFallbackDownload LimitFallback

	NextProtos             []string
	SessionTicketsDisabled bool
	KeyLogWriter           io.Writer
}

// Conn mirrors the server connection type embedded by xray-core's transport/internet/reality.Conn.
type Conn struct {
	net.Conn
}

func (c *Conn) NetConn() net.Conn                 { return c.Conn }
func (c *Conn) Handshake() error                  { return ErrServerUnsupported }
func (c *Conn) ConnectionState() tls.ConnectionState { return tls.ConnectionState{} }

// Server is unsupported in client-only builds.
func Server(_ context.Context, _ net.Conn, _ *Config) (*Conn, error) {
	return nil, ErrServerUnsupported
}

type stubListener struct {
	net.Listener
}

func (l *stubListener) Accept() (net.Conn, error) {
	return nil, ErrServerUnsupported
}

// NewListener returns a listener whose Accept always fails with ErrServerUnsupported.
func NewListener(inner net.Listener, _ *Config) net.Listener {
	return &stubListener{Listener: inner}
}

// DetectPostHandshakeRecordsLens is a no-op in client-only builds.
func DetectPostHandshakeRecordsLens(_ *Config) {}
