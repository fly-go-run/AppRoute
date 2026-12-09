package dispatch

import (
	"errors"
	"github.com/fly-go-run/AppRoute/V2/exit"
)

// These observations carry no destinations, policies, packet contents or error text.
type UDPDiagnosticEvent uint8

const (
	UDPAssociationOpened UDPDiagnosticEvent = iota
	UDPAssociationFailed
	UDPSent
	UDPReceived
	UDPWriteError
	UDPAssociationClosed
)

type UDPDiagnosticExit uint8

const (
	UDPExitUnknown UDPDiagnosticExit = iota
	UDPExitDirect
	UDPExitProxy
)

type UDPDiagnosticClose uint8

const (
	UDPExternalClose UDPDiagnosticClose = iota
	UDPIdle
	UDPNetworkChange
	UDPFlowEnd
	UDPReadError
)

type UDPDiagnostic struct {
	Event    UDPDiagnosticEvent
	Exit     UDPDiagnosticExit
	Bytes    uint64
	Close    UDPDiagnosticClose
	HadReply bool
}

func (s *UDPSession) diagnostic(value UDPDiagnostic) {
	if s.o.Diagnostic != nil {
		s.o.Diagnostic(value)
	}
}

// A group's prediction can change during its dial, so failures there are unknown.
func udpDiagnosticExit(kind exit.Kind) UDPDiagnosticExit {
	switch kind {
	case exit.KindDirect:
		return UDPExitDirect
	case exit.KindProxy:
		return UDPExitProxy
	default:
		return UDPExitUnknown
	}
}

func udpDiagnosticPolicyFailure(err error) bool {
	var failure *DialError
	if errors.As(err, &failure) {
		return failure.Kind == KindRejected || failure.Kind == KindStrictDirect || failure.Kind == KindUDPUnsupported
	}
	return false
}
