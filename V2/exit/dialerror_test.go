package exit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestClassifyKeepsTheFailureVocabulary(t *testing.T) {
	op := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", err)} }
	cases := []struct {
		name  string
		err   error
		k     Kind
		kind  string
		final bool
		why   string
	}{
		{"strict refusal", ErrStrictDirect, KindDirect, FailStrictDirect, true, ""},
		{"wrapped strict refusal", fmt.Errorf("x: %w", &PolicyRefusal{Err: ErrStrictDirect}), KindGroup, FailStrictDirect, true, ""},
		{"link-local through a proxy", ErrLinkLocalViaProxy, KindProxy, FailRefused, true, ReasonLinkLocalViaProxy},
		{"loopback", fmt.Errorf("%w to: x", ErrLoopback), KindDirect, FailRejected, true, ""},
		{"any error at REJECT", errors.New("x"), KindReject, FailRejected, false, ""},
		{"closed exit", ErrClosed, KindProxy, FailUnknown, true, ""},
		{"network unreachable", op(syscall.ENETUNREACH), KindDirect, FailOffline, false, ""},
		{"host unreachable", op(syscall.EHOSTUNREACH), KindProxy, FailOffline, false, ""},
		{"network down", op(syscall.ENETDOWN), KindProxy, FailOffline, false, ""},
		{"offline by text", errors.New("dial tcp: no route to host"), KindProxy, FailOffline, false, ""},
		{"no address", ErrNoAddress, KindDirect, FailDNS, true, ""},
		{"dns error", &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}, KindDirect, FailDNS, false, ""},
		{"dns timeout is still dns", &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}, KindDirect, FailDNS, false, ""},
		{"deadline", context.DeadlineExceeded, KindProxy, FailTimeout, false, ""},
		{"os deadline", os.ErrDeadlineExceeded, KindProxy, FailTimeout, false, ""},
		{"timeout text", errors.New("i/o timeout"), KindProxy, FailTimeout, false, ""},
		{"refused", op(syscall.ECONNREFUSED), KindDirect, FailRefused, false, ""},
		{"refused by text", errors.New("connect: connection refused"), KindProxy, FailRefused, false, ""},
		{"joined: one refusal", errors.Join(op(syscall.ECONNREFUSED), op(syscall.ECONNREFUSED)), KindDirect, FailRefused, false, ""},
		{"tls", errors.New("tls: bad certificate"), KindProxy, FailAuth, false, ""},
		{"x509", errors.New("x509: certificate signed by unknown authority"), KindProxy, FailAuth, false, ""},
		{"eof", io.EOF, KindProxy, FailAuth, false, ""},
		{"reset", op(syscall.ECONNRESET), KindProxy, FailAuth, false, ""},
		{"something else", errors.New("boom"), KindProxy, FailUnknown, false, ""},
	}
	for _, c := range cases {
		de := Classify(c.err, c.k)
		if de.Kind != c.kind || de.Final != c.final || de.Reason != c.why {
			t.Errorf("%s: kind %q final %v reason %q; want %q %v %q", c.name, de.Kind, de.Final, de.Reason, c.kind, c.final, c.why)
		}
		if !errors.Is(de, c.err) {
			t.Errorf("%s: the typed error lost its cause", c.name)
		}
		if de.Error() != c.err.Error() {
			t.Errorf("%s: the message changed to %q", c.name, de.Error())
		}
	}
}

func TestClassifyPassesATypedErrorThroughAndMarkFinalOnlyAddsFinal(t *testing.T) {
	typed := &DialError{Kind: FailDNS, Reason: "r", Err: errors.New("x")}
	if got := Classify(fmt.Errorf("wrapped: %w", typed), KindProxy); got != typed {
		t.Error("an already typed error is the exit's own answer")
	}
	fin := MarkFinal(typed, KindProxy)
	if !fin.Final || fin.Kind != FailDNS || fin.Reason != "r" || typed.Final {
		t.Errorf("MarkFinal %+v (the original is %+v)", fin, typed)
	}
	if again := MarkFinal(fin, KindProxy); again != fin {
		t.Error("a final error stays the same value")
	}
	if Classify(nil, KindProxy).Kind != FailUnknown {
		t.Error("nil")
	}
}
