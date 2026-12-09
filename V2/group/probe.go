package group

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

// DialFunc opens the connection to addr ("host:port") through the one member under test. It is the only way a probe reaches
// the network: the probe never dials by itself, so it cannot end up on the system's direct path.
type DialFunc func(ctx context.Context, addr string) (net.Conn, error)

// ErrProbeScheme: only http and https URLs can be probed.
var ErrProbeScheme = errors.New("group: the probe URL is neither http nor https")

// ProbeError is a failed probe without the URL: the error of the standard library quotes the whole URL, and a probe URL
// may carry a token, so only the cause is kept.
type ProbeError struct{ Err error }

func (e *ProbeError) Error() string { return "probe failed: " + e.Err.Error() }
func (e *ProbeError) Unwrap() error { return e.Err }

// Probe measures how long a HEAD request for rawURL takes through dial: connecting, the TLS handshake and the response
// headers together, within ctx. A redirect is not followed (it is the answer). ok says whether the status counts as a pass; a
// probe that got any answer returns the delay and no error, so the caller can tell "answered the wrong thing" from "did
// not answer". The delay is at least one millisecond: zero means "no delay" to everything that reads it.
func Probe(ctx context.Context, rawURL string, dial DialFunc, ok func(status int) bool) (delay time.Duration, pass bool, err error) {
	u, perr := url.Parse(rawURL)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return 0, false, ErrProbeScheme
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	req, rerr := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if rerr != nil {
		return 0, false, ErrProbeScheme
	}
	tr := &http.Transport{
		// No environment proxy, no shared pool: this transport lives for one probe and reaches the network only through dial.
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, addr)
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	start := time.Now()
	resp, derr := client.Do(req)
	if derr != nil {
		var ue *url.Error
		if errors.As(derr, &ue) {
			derr = ue.Err
		}
		if ctx.Err() != nil {
			derr = ctx.Err()
		}
		return 0, false, &ProbeError{Err: derr}
	}
	_ = resp.Body.Close()
	delay = time.Since(start)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	return delay, ok == nil || ok(resp.StatusCode), nil
}
