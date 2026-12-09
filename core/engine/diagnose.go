package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2S "github.com/fly-go-run/AppRoute/V2/outbound/socks5"
)

// Diagnosis (DG1, docs/specs/DG1-diagnose.md): goes to a destination once, along the route the rules pick for an app, and says
// which step failed. This is AppRoute's API, not a mihomo one: the steps below only need "decide the route" (previewMatch,
// V2's Dispatcher.Decide) and "dial through the decided exit" (V2X.Exit.DialTCP).
//
// It never falls back: a failed node is the answer, the probe never tries DIRECT to see whether the site works. The dial carries
// the flow's strict flag, so the exit constraint, strict mode and chained entries are enforced exactly as for a real flow. It registers no connection and emits no event: nothing is counted in today's traffic and nothing reaches the flow log.
// The host is never logged.

// Step names and outcome tokens of a DiagStep; the app turns them into text.
const (
	DiagStepDNS    = "dns"
	DiagStepNode   = "node"
	DiagStepTarget = "target"

	DiagOK          = "ok"
	DiagByNode      = "by-node"     // dns: a proxy route has the node resolve the name
	DiagFailed      = "failed"      // dns: the name did not resolve; target: it did not connect for another reason
	DiagTimeout     = "timeout"     // node, target
	DiagUnreachable = "unreachable" // node: could not be connected to
	DiagHandshake   = "handshake"   // node: the handshake was rejected or broke off
	DiagRefused     = "refused"     // target: the connection was refused
	DiagTLS         = "tls"         // target: the TLS handshake failed
	DiagHTTP5xx     = "http5xx"     // target: answered with a 5xx status (the code is the detail)
)

// DiagStep is one step of a diagnosis. Ms is how long it took (at least 1 once it ran). Detail is a fixed token or number, never
// the error text: the HTTP status of a target that answered.
type DiagStep struct {
	Step    string `json:"step"`
	Outcome string `json:"outcome"`
	Ms      int64  `json:"ms"`
	Detail  string `json:"detail,omitempty"`
}

// Diagnosis is the preview of the route plus the steps that ran after the policy: none when the policy closes the flow.
type Diagnosis struct {
	RoutePreview
	Steps []DiagStep `json:"steps"`
}

var (
	// diagStepTimeout bounds each step, diagTotalTimeout the whole diagnosis (the spec: 5 s and 15 s). Variables so tests can shorten them.
	diagStepTimeout  = 5 * time.Second
	diagTotalTimeout = 15 * time.Second
	// diagRootCAs replaces the system roots for the target's certificate; tests set it for their own server.
	diagRootCAs *x509.CertPool
	// diagSilenceWait is how long a connection through a proxy to a port other than 80 / 443 is watched for a refusal (a node that
	// sends the request lazily only learns the target's answer with the first read).
	diagSilenceWait = time.Second
	// The ports the probe speaks TLS and plain HTTP on; variables so tests can serve on a port they may bind.
	diagTLSPort, diagPlainPort uint16 = 443, 80
)

// Diagnose matches the rules for host:port as for a TCP flow of id with flags and walks the route. The error is what PreviewRoute
// returns (the core is busy or stopped, a fake IP it no longer knows). timeout is the whole budget (0 or more than 15 s: 15 s).
func Diagnose(host string, port uint16, id Identity, flags Flags, timeout time.Duration) (Diagnosis, error) {
	// The whole budget starts here: matching (which may resolve a name for an IP rule) and every step share this one deadline.
	if timeout <= 0 || timeout > diagTotalTimeout {
		timeout = diagTotalTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	m, err := previewMatchWithin(ctx, host, port, id, flags)
	if err != nil {
		return Diagnosis{}, err
	}
	d := Diagnosis{RoutePreview: m.preview, Steps: []DiagStep{}}
	// Closed by the rules, or refused for being strict: nothing is dialled and no step is run.
	if d.Outcome != "direct" && d.Outcome != "proxy" {
		return d, nil
	}
	d.run(ctx, m)
	return d, nil
}

// previewMatchWithin is previewMatch bounded by ctx: the match itself cannot be interrupted (an IP rule's lookup ends within the
// resolver's own 5 s), so a late answer is dropped and its goroutine ends on its own.
func previewMatchWithin(ctx context.Context, host string, port uint16, id Identity, flags Flags) (routeMatch, error) {
	type answer struct {
		m   routeMatch
		err error
	}
	done := make(chan answer, 1)
	go func() {
		m, err := previewMatch(host, port, "tcp", id, flags)
		done <- answer{m, err}
	}()
	select {
	case a := <-done:
		return a.m, a.err
	case <-ctx.Done():
		return routeMatch{}, errors.New("diagnosis timed out")
	}
}

func (d *Diagnosis) add(step, outcome string, began time.Time, detail string) {
	ms := time.Since(began).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	d.Steps = append(d.Steps, DiagStep{Step: step, Outcome: outcome, Ms: ms, Detail: detail})
}

// run does steps 2 to 4. A step that fails ends the diagnosis: the later ones are not run.
func (d *Diagnosis) run(ctx context.Context, m routeMatch) {
	viaProxy := d.Outcome == "proxy"
	var targetBegan time.Time
	if viaProxy {
		// The name is the node's to resolve; nothing is looked up here.
		d.Steps = append(d.Steps, DiagStep{Step: DiagStepDNS, Outcome: DiagByNode})
	} else if m.meta.Host != "" {
		began := time.Now()
		rctx, cancel := context.WithTimeout(ctx, diagStepTimeout)
		_, err := resolveDirect(rctx, m.meta.Host)
		cancel()
		if err != nil {
			d.add(DiagStepDNS, DiagFailed, began, "")
			return
		}
		d.add(DiagStepDNS, DiagOK, began, "")
	}

	// The dial, as the dispatcher makes it: the destination carries the strict flag of the flow, which a chained node's entry
	// inherits.
	dctx, cancelDial := context.WithTimeout(ctx, diagStepTimeout)
	defer cancelDial()
	dial := m.exit
	if viaProxy {
		// Only the node the route selects now. A fallback group (the hidden 可回退 group of a non-strict app) would otherwise dial
		// DIRECT when the node and 自动选择 fail and report the site as reachable; the diagnosis says the node failed instead.
		// The leaf keeps its own chain entry (dialer-proxy).
		dial = V2X.Leaf(m.exit, V2X.TCP)
	}
	began := time.Now()
	var conn net.Conn
	res, err := dial.DialTCP(dctx, &V2X.Dial{Dest: m.dest})
	if err == nil {
		conn = res.Conn
	}
	if err == nil && viaProxy && needsHandshake(conn) {
		// A node that sends its header with the first write: write nothing but let it, so the node's own answer belongs to this
		// step. The write has no deadline of its own, so the step's context closes the connection under it.
		done := context.AfterFunc(dctx, func() { _ = conn.Close() })
		_, err = conn.Write(nil)
		done()
		if dctx.Err() != nil {
			err = dctx.Err()
		}
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		d.dialFailed(err, dial, viaProxy, began)
		return
	}
	defer conn.Close()
	if viaProxy {
		d.add(DiagStepNode, DiagOK, began, "")
		targetBegan = time.Now()
	} else {
		targetBegan = began // a direct route has no node step: the connect is part of reaching the target
	}

	tctx, cancelTarget := context.WithTimeout(ctx, diagStepTimeout)
	defer cancelTarget()
	outcome, detail := diagProbeTarget(tctx, conn, m.meta, viaProxy)
	d.add(DiagStepTarget, outcome, targetBegan, detail)
}

// dialFailed turns a failed dial into the step that failed. A refusal by policy (REJECT somewhere in the chain, or a strict flow
// that reached DIRECT because a group was switched meanwhile) is the policy's answer and leaves no step.
func (d *Diagnosis) dialFailed(err error, dial V2X.Exit, viaProxy bool, began time.Time) {
	de := classifyFailure(err, dial.Kind())
	kind := de.Kind
	switch {
	case de.Reason == V2X.ReasonLinkLocalViaProxy:
		// A link-local neighbour is only reachable directly; the node is not at fault.
		d.add(DiagStepTarget, DiagFailed, began, "")
		return
	case kind == V2X.FailStrictDirect:
		d.Outcome, d.Steps = "strict-direct", d.Steps[:0]
		return
	case kind == V2X.FailRejected:
		d.Outcome, d.Steps = "reject", d.Steps[:0]
		return
	}
	if !viaProxy {
		d.add(DiagStepTarget, diagTargetKind(kind, err), began, "")
		return
	}
	// A SOCKS node that answers with a failure reply reached its end of the dial: the node works, the target does not.
	var nativeReply *V2S.ReplyError
	answered := errors.As(err, &nativeReply)
	if answered {
		d.Steps = append(d.Steps, DiagStep{Step: DiagStepNode, Outcome: DiagOK, Ms: diagElapsedMs(began)})
		switch nativeReply.Code {
		case 5:
			d.add(DiagStepTarget, DiagRefused, time.Now(), "")
		case 6:
			d.add(DiagStepTarget, DiagTimeout, time.Now(), "")
		default:
			d.add(DiagStepTarget, DiagFailed, time.Now(), "")
		}
		return
	}
	switch kind {
	case V2X.FailTimeout:
		d.add(DiagStepNode, DiagTimeout, began, "")
	case V2X.FailAuth:
		d.add(DiagStepNode, DiagHandshake, began, "")
	default:
		d.add(DiagStepNode, DiagUnreachable, began, "")
	}
}

func diagElapsedMs(began time.Time) int64 {
	if ms := time.Since(began).Milliseconds(); ms >= 1 {
		return ms
	}
	return 1
}

// targetKind is the outcome of a direct dial that failed.
func diagTargetKind(kind string, err error) string {
	switch kind {
	case V2X.FailTimeout:
		return DiagTimeout
	case V2X.FailRefused:
		return DiagRefused
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return DiagRefused
	}
	return DiagFailed
}

// diagProbeTarget runs step 4 on a connection to the target: for 443 a TLS handshake with the name as SNI, for 80 and 443 an HTTP
// HEAD. Any HTTP answer counts as reachable (4xx included); a 5xx is named. Another port only has to stay connected.
func diagProbeTarget(ctx context.Context, conn net.Conn, md V2D.Meta, viaProxy bool) (outcome, detail string) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	name := md.Host
	if name == "" {
		name = md.IP.String()
	}
	port := md.Port
	secure, plain := port == diagTLSPort, port == diagPlainPort
	var rw net.Conn = conn
	if secure {
		// An IP literal is verified against the certificate's IP addresses (Go sends no SNI for it).
		cfg := &tls.Config{RootCAs: diagRootCAs, ServerName: name, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return diagHandshakeFailure(err, viaProxy), ""
		}
		rw = tc
	}
	if !secure && !plain {
		return diagConnectedOnly(conn, viaProxy)
	}

	scheme, hostPort := "http", name
	if secure {
		scheme = "https"
	}
	if port != 80 && port != 443 || diagParseAddr(name).Is6() {
		hostPort = net.JoinHostPort(name, strconv.Itoa(int(port)))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, (&url.URL{Scheme: scheme, Host: hostPort, Path: "/"}).String(), nil)
	if err != nil {
		return DiagFailed, ""
	}
	req.Header.Set("User-Agent", "AppRoute")
	req.Close = true
	// After a TLS handshake the target was there; plain HTTP through a proxy is the first word it hears of the target.
	firstContact := viaProxy && !secure
	if err := req.Write(rw); err != nil {
		return diagRequestFailure(err, firstContact), ""
	}
	resp, err := http.ReadResponse(bufio.NewReader(rw), req)
	if err != nil {
		return diagRequestFailure(err, firstContact), ""
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return DiagHTTP5xx, strconv.Itoa(resp.StatusCode)
	}
	return DiagOK, strconv.Itoa(resp.StatusCode)
}

func diagParseAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}

// connectedOnly is the whole check for a port the probe does not speak: through a proxy that sends the request lazily the dial
// proves nothing about the target, so the connection is watched briefly for a refusal. A server that speaks first or stays quiet
// both count as connected.
func diagConnectedOnly(conn net.Conn, viaProxy bool) (string, string) {
	if !viaProxy {
		return DiagOK, ""
	}
	_ = conn.SetReadDeadline(time.Now().Add(diagSilenceWait))
	var one [1]byte
	_, err := conn.Read(one[:])
	switch {
	case err == nil, diagIsTimeout(err):
		return DiagOK, ""
	case diagClosedByPeer(err):
		return DiagRefused, ""
	}
	return DiagFailed, ""
}

func diagIsTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// closedByPeer: the other end closed or reset without saying anything.
func diagClosedByPeer(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNREFUSED)
}

// handshakeFailure names why a TLS handshake did not complete. Through a proxy, a connection closed before the server said
// anything is what a refused port looks like (the node's dial succeeded without reaching the target).
func diagHandshakeFailure(err error, viaProxy bool) string {
	switch {
	case diagIsTimeout(err):
		return DiagTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return DiagRefused
	case viaProxy && diagClosedByPeer(err):
		return DiagRefused
	}
	return DiagTLS
}

// requestFailure names why the HEAD got no answer. firstContact: nothing was exchanged with the target before it (plain HTTP through
// a proxy), so a close is the refusal; after a TLS handshake the target was there.
func diagRequestFailure(err error, firstContact bool) string {
	switch {
	case diagIsTimeout(err):
		return DiagTimeout
	case errors.Is(err, syscall.ECONNREFUSED), firstContact && diagClosedByPeer(err):
		return DiagRefused
	}
	return DiagFailed
}

func needsHandshake(c net.Conn) bool {
	h, ok := c.(interface{ NeedHandshake() bool })
	return ok && h.NeedHandshake()
}
