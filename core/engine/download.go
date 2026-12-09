package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const downloadTimeout = 20 * time.Second

var errDownloadSize = errors.New("the download is larger than the size limit")

type downloadStatus int

func (s downloadStatus) Error() string {
	return fmt.Sprintf("the server answered %d %s", s, http.StatusText(int(s)))
}

// Maintenance downloads use the current named exit directly. No system proxy or
// hidden direct retry can bypass the update group's own fallback policy.
func downloadBytes(ctx context.Context, raw, proxy string, limit int64, header func(http.Header)) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("invalid download address")
	}
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	tr := &http.Transport{TLSHandshakeTimeout: downloadTimeout, DisableKeepAlives: true, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if proxy == "" {
			return dialMaintenanceDirect(ctx, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		return theV2Dispatcher().DialNamed(ctx, proxy, host, uint16(n))
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("invalid redirect")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", subUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, downloadStatus(resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, errDownloadSize
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		return nil, errDownloadSize
	}
	if header != nil {
		header(resp.Header)
	}
	return buf, nil
}

// nativeFetcher advances its hash only after parsing and the owner's commit gate
// succeed. Concurrent updates share the same result; Close cancels network work.
type nativeFetcher[T any] struct {
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	read       func(context.Context) ([]byte, error)
	parse      func([]byte) (T, error)
	commit     func(T) error
	sameCommit func() error
	hash       [32]byte
	hasHash    bool
	kind       string
	active     *fetchResult[T]
}

// Each error carries its own stage. Later refreshes cannot change whether this
// particular result needs redaction, even after its flight has been released.
type fetchError struct {
	kind  string
	cause error
}

func (e *fetchError) Error() string {
	if e.kind == "download" {
		return downloadReason(e.cause)
	}
	return e.cause.Error()
}
func (e *fetchError) Unwrap() error { return e.cause }

type fetchResult[T any] struct {
	done  chan struct{}
	value T
	same  bool
	err   error
}

func newNativeFetcher[T any](read func(context.Context) ([]byte, error), parse func([]byte) (T, error), commit func(T) error) *nativeFetcher[T] {
	ctx, cancel := context.WithCancel(context.Background())
	return &nativeFetcher[T]{ctx: ctx, cancel: cancel, read: read, parse: parse, commit: commit}
}
func (f *nativeFetcher[T]) LastErrorKind() string { f.mu.Lock(); defer f.mu.Unlock(); return f.kind }
func (f *nativeFetcher[T]) Close() error          { f.cancel(); return nil }
func (f *nativeFetcher[T]) Update() (T, bool, error) {
	f.mu.Lock()
	if r := f.active; r != nil {
		f.mu.Unlock()
		<-r.done
		return r.value, r.same, r.err
	}
	r := &fetchResult[T]{done: make(chan struct{})}
	f.active = r
	old, has := f.hash, f.hasHash
	f.mu.Unlock()
	kind := "download"
	buf, err := f.read(f.ctx)
	hash := sha256.Sum256(buf)
	if err == nil {
		if has && hash == old {
			r.same = true
			kind = "validate"
			if f.sameCommit != nil {
				err = f.sameCommit()
			}
		} else {
			kind = "parse"
			r.value, err = f.parse(buf)
			if err == nil {
				kind = "validate"
				err = f.commit(r.value)
			}
		}
	}
	f.mu.Lock()
	if err != nil {
		err = &fetchError{kind: kind, cause: err}
	}
	r.err = err
	if err == nil {
		f.hash, f.hasHash, f.kind = hash, true, ""
	} else {
		f.kind = kind
	}
	f.active = nil
	close(r.done)
	f.mu.Unlock()
	return r.value, r.same, r.err
}
