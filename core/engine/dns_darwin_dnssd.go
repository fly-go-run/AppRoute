//go:build darwin && cgo

package engine

/*
#include <dns_sd.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
	uint16_t rrtype;
	uint16_t rrclass;
	uint32_t ttl;
	uint16_t rdlen;
	uint8_t *rdata;
} approute_dnssd_rr_t;

typedef struct {
	approute_dnssd_rr_t *items;
	int count;
	int cap;
	DNSServiceErrorType err;
	int done;
	int got_negative; // 1 = NODATA / NoSuchRecord, 2 = NXDOMAIN / NoSuchName
} approute_dnssd_result_t;

static void approute_dnssd_result_free(approute_dnssd_result_t *res) {
	if (!res) return;
	for (int i = 0; i < res->count; i++) {
		free(res->items[i].rdata);
	}
	free(res->items);
	res->items = NULL;
	res->count = 0;
	res->cap = 0;
}

static int64_t approute_monotonic_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static void DNSSD_API approute_dnssd_cb(
	DNSServiceRef sdRef,
	DNSServiceFlags flags,
	uint32_t interfaceIndex,
	DNSServiceErrorType errorCode,
	const char *fullname,
	uint16_t rrtype,
	uint16_t rrclass,
	uint16_t rdlen,
	const void *rdata,
	uint32_t ttl,
	void *context
) {
	(void)sdRef;
	(void)interfaceIndex;
	(void)fullname;
	approute_dnssd_result_t *res = (approute_dnssd_result_t *)context;
	if (!res) return;

	if (errorCode != kDNSServiceErr_NoError) {
		if (errorCode == kDNSServiceErr_NoSuchName) {
			res->got_negative = 2;
		} else if (errorCode == kDNSServiceErr_NoSuchRecord) {
			if (res->got_negative == 0) res->got_negative = 1;
		} else if (res->count == 0) {
			res->err = errorCode;
		}
		res->done = 1;
		return;
	}

	if ((flags & kDNSServiceFlagsAdd) != 0 && rdlen > 0 && rdata != NULL) {
		if (res->count < 64) {
			if (res->count == res->cap) {
				int newCap = res->cap > 0 ? res->cap * 2 : 8;
				if (newCap > 64) newCap = 64;
				approute_dnssd_rr_t *next = (approute_dnssd_rr_t *)realloc(
					res->items, (size_t)newCap * sizeof(approute_dnssd_rr_t));
				if (next) {
					res->items = next;
					res->cap = newCap;
				}
			}
			if (res->count < res->cap) {
				uint8_t *buf = (uint8_t *)malloc(rdlen);
				if (buf) {
					memcpy(buf, rdata, rdlen);
					res->items[res->count].rrtype = rrtype;
					res->items[res->count].rrclass = rrclass;
					res->items[res->count].ttl = ttl;
					res->items[res->count].rdlen = rdlen;
					res->items[res->count].rdata = buf;
					res->count++;
				}
			}
		}
	} else if (rdlen == 0) {
		if (res->got_negative == 0) res->got_negative = 1;
	}

	if ((flags & kDNSServiceFlagsMoreComing) == 0) {
		res->done = 1;
	}
}

static int approute_dnssd_query(
	uint32_t ifIndex,
	const char *fullname,
	uint16_t rrtype,
	int cancelFD,
	int timeoutMs,
	approute_dnssd_result_t *out
) {
	if (!out || !fullname || ifIndex == 0) {
		if (out) out->err = kDNSServiceErr_BadParam;
		return -1;
	}
	memset(out, 0, sizeof(*out));
	if (timeoutMs <= 0) timeoutMs = 5000;

	DNSServiceRef sdRef = NULL;
	DNSServiceErrorType err = DNSServiceQueryRecord(
		&sdRef,
		kDNSServiceFlagsTimeout,
		ifIndex,
		fullname,
		rrtype,
		kDNSServiceClass_IN,
		approute_dnssd_cb,
		out
	);
	if (err != kDNSServiceErr_NoError || !sdRef) {
		out->err = err ? err : kDNSServiceErr_Unknown;
		return -1;
	}

	int sdFD = DNSServiceRefSockFD(sdRef);
	if (sdFD < 0) {
		DNSServiceRefDeallocate(sdRef);
		out->err = kDNSServiceErr_Unknown;
		return -1;
	}

	int64_t deadline = approute_monotonic_ms() + (int64_t)timeoutMs;
	while (!out->done) {
		int64_t remain = deadline - approute_monotonic_ms();
		if (remain <= 0) {
			if (out->count == 0) out->err = kDNSServiceErr_Timeout;
			break;
		}
		struct pollfd pfds[2];
		pfds[0].fd = sdFD;
		pfds[0].events = POLLIN;
		pfds[0].revents = 0;
		int nfds = 1;
		if (cancelFD >= 0) {
			pfds[1].fd = cancelFD;
			pfds[1].events = POLLIN;
			pfds[1].revents = 0;
			nfds = 2;
		}
		int pr = poll(pfds, (nfds_t)nfds, (int)remain);
		if (pr < 0) {
			if (errno == EINTR) continue;
			if (out->count == 0) out->err = kDNSServiceErr_Unknown;
			break;
		}
		if (pr == 0) {
			if (out->count == 0) out->err = kDNSServiceErr_Timeout;
			break;
		}
		if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
			if (out->count == 0) out->err = kDNSServiceErr_Timeout;
			break;
		}
		if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			DNSServiceErrorType perr = DNSServiceProcessResult(sdRef);
			if (perr != kDNSServiceErr_NoError) {
				if (out->count == 0) out->err = perr;
				break;
			}
		}
	}

	DNSServiceRefDeallocate(sdRef);
	return 0;
}
*/
import "C"

import (
	"context"
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	D "github.com/miekg/dns"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"
)

const (
	dnssdMaxConcurrent = 32
	dnssdDefaultMillis = 5000
)

var dnssdSem = make(chan struct{}, dnssdMaxConcurrent)

type dnssdRawRR struct {
	rrtype  uint16
	rrclass uint16
	ttl     uint32
	rdata   []byte
}

// darwinScopedDNSExchange resolves a DNS query through Apple's mDNSResponder scoped strictly
// to the active physical outbound interface (DefaultOutboundInterface, e.g. en0 or pdp_ip0).
// On iOS, this bypasses the active PacketTunnel utun DNS completely while honoring per-interface
// DHCP/LAN/intranet/captive-portal/carrier DNS across Wi-Fi and cellular transitions.
func darwinScopedDNSExchange(ctx context.Context, name string, qtype uint16) (*D.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	iface := DefaultOutboundInterface()
	if iface == "" {
		return nil, V2D.ErrSystemExchangeFallback
	}
	cIface := C.CString(iface)
	ifIndex := C.if_nametoindex(cIface)
	C.free(unsafe.Pointer(cIface))
	if ifIndex == 0 {
		return nil, V2D.ErrSystemExchangeFallback
	}

	select {
	case dnssdSem <- struct{}{}:
		defer func() { <-dnssdSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	timeoutMs := dnssdDefaultMillis
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		timeoutMs = int(rem.Milliseconds())
		if timeoutMs < 1 {
			timeoutMs = 1
		}
	}

	cancelR := -1
	if ctx.Done() != nil {
		var fds [2]int
		if err := syscall.Pipe(fds[:]); err == nil {
			syscall.CloseOnExec(fds[0])
			syscall.CloseOnExec(fds[1])
			cancelR = fds[0]
			cancelW := fds[1]
			doneCh := make(chan struct{})
			exitedCh := make(chan struct{})
			go func() {
				defer close(exitedCh)
				select {
				case <-ctx.Done():
					var b [1]byte
					_, _ = syscall.Write(cancelW, b[:])
				case <-doneCh:
				}
			}()
			defer func() {
				close(doneCh)
				<-exitedCh
				_ = syscall.Close(cancelR)
				_ = syscall.Close(cancelW)
			}()
		}
	}

	fqdn := D.Fqdn(name)
	cName := C.CString(fqdn)
	defer C.free(unsafe.Pointer(cName))

	var res C.approute_dnssd_result_t
	_ = C.approute_dnssd_query(ifIndex, cName, C.uint16_t(qtype), C.int(cancelR), C.int(timeoutMs), &res)
	defer C.approute_dnssd_result_free(&res)

	var records []dnssdRawRR
	if res.count > 0 && res.items != nil {
		items := unsafe.Slice(res.items, int(res.count))
		records = make([]dnssdRawRR, 0, len(items))
		for _, it := range items {
			if it.rdlen == 0 || it.rdata == nil {
				continue
			}
			cp := C.GoBytes(unsafe.Pointer(it.rdata), C.int(it.rdlen))
			records = append(records, dnssdRawRR{
				rrtype:  uint16(it.rrtype),
				rrclass: uint16(it.rrclass),
				ttl:     uint32(it.ttl),
				rdata:   cp,
			})
		}
	}

	if len(records) > 0 || res.got_negative > 0 {
		return buildDNSSDMsg(fqdn, qtype, records, int(res.got_negative)), nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch res.err {
	case C.kDNSServiceErr_Timeout:
		return nil, context.DeadlineExceeded
	case C.kDNSServiceErr_ServiceNotRunning, C.kDNSServiceErr_NoAuth, C.kDNSServiceErr_BadParam:
		return nil, V2D.ErrSystemExchangeFallback
	default:
		return nil, fmt.Errorf("dnssd query %s (%s) on %s: code %d", fqdn, D.TypeToString[qtype], iface, int(res.err))
	}
}

func buildDNSSDMsg(fqdn string, qtype uint16, records []dnssdRawRR, gotNegative int) *D.Msg {
	m := new(D.Msg)
	m.Response = true
	m.RecursionAvailable = true
	m.Question = []D.Question{{Name: fqdn, Qtype: qtype, Qclass: D.ClassINET}}

	if len(records) > 0 {
		m.Rcode = D.RcodeSuccess
		nameBuf := make([]byte, 256)
		nameLen, err := D.PackDomainName(fqdn, nameBuf, 0, nil, false)
		if err == nil {
			prefix := nameBuf[:nameLen]
			for _, rec := range records {
				wire := make([]byte, nameLen+10+len(rec.rdata))
				copy(wire, prefix)
				off := nameLen
				binary.BigEndian.PutUint16(wire[off:off+2], rec.rrtype)
				binary.BigEndian.PutUint16(wire[off+2:off+4], rec.rrclass)
				binary.BigEndian.PutUint32(wire[off+4:off+8], rec.ttl)
				binary.BigEndian.PutUint16(wire[off+8:off+10], uint16(len(rec.rdata)))
				copy(wire[off+10:], rec.rdata)
				if rr, _, uerr := D.UnpackRR(wire, 0); uerr == nil && rr != nil {
					m.Answer = append(m.Answer, rr)
				}
			}
		}
		return m
	}

	if gotNegative == 2 {
		m.Rcode = D.RcodeNameError
	} else {
		m.Rcode = D.RcodeSuccess
	}
	return m
}
