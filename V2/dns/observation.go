package dns

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/miekg/dns"
)

// QueryObserver sees one Exchange invocation, not a wire request: coalesced callers each have their own observation.
// Ownership metadata remains in ctx, while messages, names, addresses and error strings never enter the observation.
type QueryObserver func(context.Context) func(QueryObservation)

type QueryResult uint8

const (
	QueryError QueryResult = iota
	QueryNoError
	QueryNXDomain
	QueryServfail
	QueryRefused
	QueryOtherResponse
	QueryMalformed
	QueryTimeout
	QueryCancelled
)

type QueryObservation struct {
	Result   QueryResult
	CacheHit bool
	// NoData means NOERROR and no answer records, not a conclusion about CNAME resolution or address usability.
	NoData  bool
	Elapsed time.Duration
}

func observeQuery(reply *dns.Msg, err error, cacheHit bool, elapsed time.Duration) QueryObservation {
	o := QueryObservation{CacheHit: cacheHit, Elapsed: max(elapsed, 0)}
	if err != nil {
		var timeout net.Error
		var rc rcodeError
		switch {
		case errors.Is(err, context.Canceled):
			o.Result = QueryCancelled
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
			o.Result = QueryTimeout
		case errors.Is(err, errBadQuery):
			o.Result = QueryMalformed
		case errors.As(err, &rc):
			// The resolver rejects these replies, but the typed terminal error preserves their RCODE.
			// This is evidence from that error chain, not a successful reply or a verdict on every upstream.
			o.Result = queryResultForRcode(int(rc))
		}
		return o
	}
	if reply == nil {
		return o
	}
	o.Result = queryResultForRcode(reply.Rcode)
	o.NoData = reply.Rcode == dns.RcodeSuccess && len(reply.Answer) == 0
	return o
}

func queryResultForRcode(rcode int) QueryResult {
	switch rcode {
	case dns.RcodeSuccess:
		return QueryNoError
	case dns.RcodeNameError:
		return QueryNXDomain
	case dns.RcodeServerFailure:
		return QueryServfail
	case dns.RcodeRefused:
		return QueryRefused
	default:
		return QueryOtherResponse
	}
}
