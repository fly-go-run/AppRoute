package engine

import (
	"sync/atomic"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

type UDPExitDiagnosticCounters struct {
	AssociationsOpened  uint64 `json:"associationsOpened,omitempty"`
	AssociationFailures uint64 `json:"associationFailures,omitempty"`
	ActiveAssociations  uint64 `json:"activeAssociations,omitempty"`
	SentPackets         uint64 `json:"sentPackets,omitempty"`
	ReceivedPackets     uint64 `json:"receivedPackets,omitempty"`
	SentBytes           uint64 `json:"sentBytes,omitempty"`
	ReceivedBytes       uint64 `json:"receivedBytes,omitempty"`
	WriteErrors         uint64 `json:"writeErrors,omitempty"`
	ClosedWithReply     uint64 `json:"closedWithReply,omitempty"`
	ClosedWithoutReply  uint64 `json:"closedWithoutReply,omitempty"`
	IdleCloses          uint64 `json:"idleCloses,omitempty"`
	NetworkChangeCloses uint64 `json:"networkChangeCloses,omitempty"`
	ExternalCloses      uint64 `json:"externalCloses,omitempty"`
	FlowEndCloses       uint64 `json:"flowEndCloses,omitempty"`
	ReadErrorCloses     uint64 `json:"readErrorCloses,omitempty"`
}

type UDPDiagnosticCounters struct {
	Direct         UDPExitDiagnosticCounters `json:"direct,omitempty"`
	Proxy          UDPExitDiagnosticCounters `json:"proxy,omitempty"`
	Unknown        UDPExitDiagnosticCounters `json:"unknown,omitempty"`
	QueueDrops     uint64                    `json:"queueDrops,omitempty"`
	OversizeDrops  uint64                    `json:"oversizeDrops,omitempty"`
	NoRouteDrops   uint64                    `json:"noRouteDrops,omitempty"`
	PolicyDrops    uint64                    `json:"policyDrops,omitempty"`
	QUICDrops      uint64                    `json:"quicDrops,omitempty"`
	DeliveryErrors uint64                    `json:"deliveryErrors,omitempty"`
}

// udpExitAtomicCounters holds per-packet hot counters updated lock-free from UDP data paths.
type udpExitAtomicCounters struct {
	sentPackets     atomic.Uint64
	sentBytes       atomic.Uint64
	receivedPackets atomic.Uint64
	receivedBytes   atomic.Uint64
	writeErrors     atomic.Uint64
}

type udpAtomicCounters struct {
	exits          [3]udpExitAtomicCounters // indexed by V2D.UDPDiagnosticExit (Unknown=0, Direct=1, Proxy=2)
	queueDrops     atomic.Uint64
	oversizeDrops  atomic.Uint64
	noRouteDrops   atomic.Uint64
	policyDrops    atomic.Uint64
	quicDrops      atomic.Uint64
	deliveryErrors atomic.Uint64
}

func (v *UDPDiagnosticCounters) exit(class V2D.UDPDiagnosticExit) *UDPExitDiagnosticCounters {
	switch class {
	case V2D.UDPExitDirect:
		return &v.Direct
	case V2D.UDPExitProxy:
		return &v.Proxy
	default:
		return &v.Unknown
	}
}

func (d *networkDiagnosticRun) udpObservation(v V2D.UDPDiagnostic) {
	if d == nil {
		return
	}
	class := v.Exit
	if class > V2D.UDPExitProxy {
		class = V2D.UDPExitUnknown
	}
	switch v.Event {
	case V2D.UDPSent:
		if d.stopped.Load() {
			return
		}
		ex := &d.udpAtomic.exits[class]
		ex.sentPackets.Add(1)
		ex.sentBytes.Add(v.Bytes)
		return
	case V2D.UDPReceived:
		if d.stopped.Load() {
			return
		}
		ex := &d.udpAtomic.exits[class]
		ex.receivedPackets.Add(1)
		ex.receivedBytes.Add(v.Bytes)
		return
	case V2D.UDPWriteError:
		if d.stopped.Load() {
			return
		}
		d.udpAtomic.exits[class].writeErrors.Add(1)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return
	}
	c := d.udp.exit(class)
	switch v.Event {
	case V2D.UDPAssociationOpened:
		c.AssociationsOpened++
		d.udpActive[class]++
	case V2D.UDPAssociationFailed:
		c.AssociationFailures++
	case V2D.UDPAssociationClosed:
		if d.udpActive[class] > 0 {
			d.udpActive[class]--
		}
		if v.HadReply {
			c.ClosedWithReply++
		} else {
			c.ClosedWithoutReply++
		}
		switch v.Close {
		case V2D.UDPIdle:
			c.IdleCloses++
		case V2D.UDPNetworkChange:
			c.NetworkChangeCloses++
		case V2D.UDPFlowEnd:
			c.FlowEndCloses++
		case V2D.UDPReadError:
			c.ReadErrorCloses++
		default:
			c.ExternalCloses++
		}
	}
}

func (d *networkDiagnosticRun) udpDrop(kind V2D.DropKind, n int64) {
	if d == nil || n <= 0 || d.stopped.Load() {
		return
	}
	switch kind {
	case V2D.DropRejected:
		d.udpAtomic.policyDrops.Add(uint64(n))
	case V2D.DropNoRoute:
		d.udpAtomic.noRouteDrops.Add(uint64(n))
	case V2D.DropOversize:
		d.udpAtomic.oversizeDrops.Add(uint64(n))
	case V2D.DropQueueFull:
		d.udpAtomic.queueDrops.Add(uint64(n))
	case V2D.DropQUIC:
		d.udpAtomic.quicDrops.Add(uint64(n))
		// A write error is attributed to its association by the precise observer hook.
	}
}

func (d *networkDiagnosticRun) udpDeliveryError() {
	if d == nil || d.stopped.Load() {
		return
	}
	d.udpAtomic.deliveryErrors.Add(1)
}

func (d *networkDiagnosticRun) flushUDPLocked(now time.Time, windowMs int64) {
	v := d.udp
	for class := range d.udpActive {
		ex := v.exit(V2D.UDPDiagnosticExit(class))
		ac := &d.udpAtomic.exits[class]
		ex.SentPackets += ac.sentPackets.Swap(0)
		ex.SentBytes += ac.sentBytes.Swap(0)
		ex.ReceivedPackets += ac.receivedPackets.Swap(0)
		ex.ReceivedBytes += ac.receivedBytes.Swap(0)
		ex.WriteErrors += ac.writeErrors.Swap(0)
		ex.ActiveAssociations = d.udpActive[class]
	}
	v.QueueDrops += d.udpAtomic.queueDrops.Swap(0)
	v.OversizeDrops += d.udpAtomic.oversizeDrops.Swap(0)
	v.NoRouteDrops += d.udpAtomic.noRouteDrops.Swap(0)
	v.PolicyDrops += d.udpAtomic.policyDrops.Swap(0)
	v.QUICDrops += d.udpAtomic.quicDrops.Swap(0)
	v.DeliveryErrors += d.udpAtomic.deliveryErrors.Swap(0)
	if v != (UDPDiagnosticCounters{}) {
		d.enqueueLocked(NetworkDiagnostic{Event: "udp-window", Generation: d.generation, Connectivity: d.connectivity,
			WindowMs: windowMs, UDP: &v}, now)
	}
	d.udp = UDPDiagnosticCounters{}
}
