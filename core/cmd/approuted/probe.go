package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	D "github.com/miekg/dns"
)

// Probe the actual UDP listener, including nonstandard ports on BusyBox.
// localhost and a successful DNS rcode alone do not establish readiness.
func probeDNS(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid DNS port %d", port)
	}
	return probeDNSAddress(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

func probeDNSAddress(server string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client := D.Client{Timeout: time.Second}
	for _, name := range []string{"baidu.com.", "example.com."} {
		req := new(D.Msg).SetQuestion(name, D.TypeA)
		resp, _, err := client.ExchangeContext(ctx, req, server)
		if err != nil || resp.Rcode != D.RcodeSuccess || resp.Truncated {
			continue
		}
		for _, rr := range resp.Answer {
			if a, ok := rr.(*D.A); ok && a.A.To4() != nil && !a.A.IsUnspecified() && !a.A.IsLoopback() {
				return nil
			}
		}
	}
	return fmt.Errorf("no usable DNS A reply from %s", server)
}
