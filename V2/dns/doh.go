package dns

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/miekg/dns"
)

// dohUpstream speaks RFC 8484 over HTTP/1.1 or HTTP/2 (GET, ID 0 so the request is cacheable by HTTP caches). The
// transport keeps connections for reuse; every connection is made through the Resolver, so Dial and Reset apply.
type dohUpstream struct {
	r      *Resolver
	url    *url.URL
	client *http.Client
}

func newDoHUpstream(r *Resolver, s Server, u *url.URL) *dohUpstream {
	name := s.ServerName
	if name == "" {
		name = u.Hostname()
	}
	tr := &http.Transport{
		DialContext:           r.dial,
		ForceAttemptHTTP2:     true,
		TLSClientConfig: &tls.Config{
			ServerName:         name,
			InsecureSkipVerify: s.SkipVerify,
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(32),
		},
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       5 * time.Minute,
		MaxIdleConnsPerHost:   2,
		ResponseHeaderTimeout: 10 * time.Second,
		// A connection that stopped answering is found by a ping, not by the next query timing out.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 5 * time.Second},
	}
	return &dohUpstream{r: r, url: u, client: &http.Client{Transport: tr}}
}

func (d *dohUpstream) reset() {
	if tr, ok := d.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

// maxDoHReply bounds what a server may send back for one query: a DNS message cannot be longer.
const maxDoHReply = 65535

func (d *dohUpstream) exchange(ctx context.Context, q *query) (*dns.Msg, error) {
	if q.wire == nil {
		return nil, errBadQuery
	}
	wire := append([]byte(nil), q.wire...)
	wire[0], wire[1] = 0, 0
	u := *d.url
	query := u.Query()
	query.Set("dns", base64.RawURLEncoding.EncodeToString(wire))
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, ctxOr(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("dns: DoH server answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHReply))
	if err != nil {
		return nil, ctxOr(ctx, err)
	}
	m, err := q.accept(body, 0)
	if err != nil {
		return nil, err
	}
	m.Id = q.id
	return m, nil
}
