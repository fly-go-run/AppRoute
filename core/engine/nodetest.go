package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// Testing a node before it is added (NT1, docs/specs/NT1-test-before-adding.md): the add sheet asks "does this link work?"
// for links that are not in any configuration. The adapter is built for the test, outside the running configuration (not a
// member of any group or provider, not in the proxy table), measured with the same URL test as the 节点 page, and closed.
//
// V2 boundary: this is AppRoute's API, not mihomo's. NodeProber is the whole contract (build an outbound from a node and
// dial through it); mihomo is today's implementation, and a V2 core provides its own behind AppRouteCoreTestNodes.

// NodeTestMaxLinks and NodeTestMaxLinkBytes bound one request; the app sends far less.
const (
	NodeTestMaxLinks     = 64
	NodeTestMaxLinkBytes = 16 << 10
	// NodeTestParallel is how many tests run at once, across all callers: each opens a real connection to a server the user has
	// not vetted yet.
	NodeTestParallel = 4
)

// nodeTestTimeout is the URL test's budget, as the 节点 page's (ControllerClient.delayTimeoutMilliseconds).
var nodeTestTimeout = 5 * time.Second

// nodeTestURL is what the node is asked to fetch, as the 节点 page (ControllerClient.delayURL); a variable so tests avoid the
// internet.
var nodeTestURL = probeURL

// Failure kinds of a node test. A fixed vocabulary: the raw error may quote the server or credentials and never leaves.
const (
	NodeTestTimeout   = "timeout"   // nothing answered within the budget
	NodeTestRefused   = "refused"   // the server refused the connection
	NodeTestOffline   = "offline"   // no route / the network is down
	NodeTestDNS       = "dns"       // the server's name did not resolve
	NodeTestAuth      = "auth"      // the server rejected the credentials
	NodeTestHandshake = "handshake" // the server closed or broke the handshake (wrong key, SNI, protocol)
	NodeTestInvalid   = "invalid"   // the link is not a node the core can build
	NodeTestUnknown   = "unknown"
)

// NodeTestResult is one link's answer: Index is its position in the request; Ms is the delay on success, else Failure is
// one of the kinds above.
type NodeTestResult struct {
	Index   int    `json:"index"`
	Ms      int    `json:"ms,omitempty"`
	Failure string `json:"failure,omitempty"`
}

// NodeProber builds an outbound for one share link and measures it with a URL test. It returns the delay, or a failure kind
// (never a raw error).
type NodeProber interface {
	Probe(ctx context.Context, link, url string) (time.Duration, string)
}

// nativeProber is today's implementation.
type nativeProber struct{}

func (nativeProber) Probe(ctx context.Context, link, url string) (time.Duration, string) {
	d, ok := firstNodeDefinition(link)
	if !ok {
		return 0, NodeTestInvalid
	}
	d.Name = "node-test"
	node, err := newNativeNode(d)
	if err != nil || node.ob == nil {
		return 0, NodeTestInvalid
	}
	defer node.Close()
	ms, err := node.Probe(ctx, url, "", currentCheckGeneration())
	if err != nil {
		return 0, classifyNodeTestError(ctx, err, nil)
	}
	return time.Duration(ms) * time.Millisecond, ""
}
func firstNodeDefinition(link string) (V2N.Def, bool) {
	for _, line := range normalizeLines(link) {
		if d, err := V2N.ParseLink(line); err == nil {
			return d, true
		}
	}
	return V2N.Def{}, false
}

// classifyNodeTestError reduces the failure to a kind with the same classifier as a real dial's failure (decisions.go), then
// tells a rejected credential from a broken handshake where the error says so.
func classifyNodeTestError(ctx context.Context, err error, _ any) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return NodeTestTimeout
	}
	// A rejected credential says so in words (SOCKS: "rejected username/password", Trojan / HTTP: "unauthorized"); a bare
	// "auth" would also match an x509 "unknown authority", which is a handshake problem.
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"auth failed", "authentication", "unauthorized", "username/password", "need auth", "forbidden", "wrong password", "invalid user"} {
		if strings.Contains(msg, s) {
			return NodeTestAuth
		}
	}
	switch classifyFailure(err, V2X.KindProxy).Kind {
	case V2X.FailTimeout:
		return NodeTestTimeout
	case V2X.FailRefused:
		return NodeTestRefused
	case V2X.FailOffline:
		return NodeTestOffline
	case V2X.FailDNS:
		return NodeTestDNS
	case V2X.FailAuth:
		return NodeTestHandshake
	}
	return NodeTestUnknown
}

var nodeTestSlots = make(chan struct{}, NodeTestParallel)

// activeProber is replaced by tests only.
var activeProber NodeProber = nativeProber{}

// RunNodeTests tests each link and returns one result per link, in order. At most NodeTestParallel tests run at once in the
// whole process; links beyond that wait for a slot (the wait does not count against a test's budget). It needs the running
// core (its resolver, its interface binding) but holds no engine lock: an apply is never made to wait for a test. The links are
// credentials: nothing here logs them, and a failure carries only a kind.
func RunNodeTests(links []string) ([]NodeTestResult, error) {
	if !running.Load() {
		return nil, errors.New("core is not running")
	}
	if len(links) == 0 || len(links) > NodeTestMaxLinks {
		return nil, errors.New("wrong number of links")
	}
	for _, l := range links {
		if len(l) > NodeTestMaxLinkBytes {
			return nil, errors.New("link too long")
		}
	}
	results := make([]NodeTestResult, len(links))
	done := make(chan struct{}, len(links))
	for i, link := range links {
		go func() {
			defer func() { done <- struct{}{} }()
			results[i] = NodeTestResult{Index: i}
			nodeTestSlots <- struct{}{}
			defer func() { <-nodeTestSlots }()
			ctx, cancel := context.WithTimeout(context.Background(), nodeTestTimeout)
			defer cancel()
			d, failure := activeProber.Probe(ctx, link, nodeTestURL)
			if failure != "" {
				results[i].Failure = failure
				return
			}
			results[i].Ms = max(1, int(d/time.Millisecond)) // 0 is how mihomo records "failed"
		}()
	}
	for range links {
		<-done
	}
	return results, nil
}

// RunNodeTestsJSON is the C export's entry: {"links":["..."]} in, {"results":[{"index":0,"ms":86},...]} out.
func RunNodeTestsJSON(request string) (string, error) {
	var req struct {
		Links []string `json:"links"`
	}
	if err := json.Unmarshal([]byte(request), &req); err != nil {
		return "", errors.New("unreadable request")
	}
	results, err := RunNodeTests(req.Links)
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(struct {
		Results []NodeTestResult `json:"results"`
	}{results})
	return string(data), nil
}
