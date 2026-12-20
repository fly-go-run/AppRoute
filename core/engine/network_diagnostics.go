package engine

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"
)

// NetworkDiagnostic contains only bounded enums and counters. In particular it must never
// grow flow, rule, node, URL, address, error-message or process fields. Established means
// that a business TCP dial completed, not that its application request succeeded.
type NetworkDiagnostic struct {
	Schema                 int                    `json:"schema"`
	RunID                  uint64                 `json:"runID"`
	Sequence               uint64                 `json:"sequence"`
	Generation             uint64                 `json:"generation"`
	Event                  string                 `json:"event"`
	Source                 string                 `json:"source,omitempty"`
	DNSRole                string                 `json:"dnsRole,omitempty"`
	DNS                    *DNSDiagnosticCounters `json:"dns,omitempty"`
	UDP                    *UDPDiagnosticCounters `json:"udp,omitempty"`
	Trigger                string                 `json:"trigger,omitempty"`
	Result                 string                 `json:"result,omitempty"`
	Connectivity           string                 `json:"connectivity,omitempty"`
	Change                 string                 `json:"change,omitempty"`
	ElapsedMs              int64                  `json:"elapsedMs,omitempty"`
	WindowMs               int64                  `json:"windowMs,omitempty"`
	Suppressed             uint64                 `json:"suppressed,omitempty"`
	Established            uint64                 `json:"established,omitempty"`
	Failed                 uint64                 `json:"failed,omitempty"`
	DirectEstablished      uint64                 `json:"directEstablished,omitempty"`
	ProxyEstablished       uint64                 `json:"proxyEstablished,omitempty"`
	DirectFailed           uint64                 `json:"directFailed,omitempty"`
	ProxyFailed            uint64                 `json:"proxyFailed,omitempty"`
	TimeoutFailures        uint64                 `json:"timeoutFailures,omitempty"`
	DNSFailures            uint64                 `json:"dnsFailures,omitempty"`
	RefusedFailures        uint64                 `json:"refusedFailures,omitempty"`
	OtherFailures          uint64                 `json:"otherFailures,omitempty"`
	RejectedFailures       uint64                 `json:"rejectedFailures,omitempty"`
	ActiveConnections      uint64                 `json:"activeConnections,omitempty"`
	PendingTCPFlows        uint64                 `json:"pendingTCPFlows,omitempty"`
	OldestPendingTCPMs     uint64                 `json:"oldestPendingTCPMs,omitempty"`
	ConsecutiveFailures    uint64                 `json:"consecutiveFailures,omitempty"`
	MaxConsecutiveFailures uint64                 `json:"maxConsecutiveFailures,omitempty"`
	// Counts of TCP flows closed in this window, classified by lifetime received bytes,
	// not window throughput. Receiving data is evidence of progress, not application success.
	ClosedWithData    uint64 `json:"closedWithData,omitempty"`
	ClosedWithoutData uint64 `json:"closedWithoutData,omitempty"`
	DroppedEvents     uint64 `json:"droppedEvents,omitempty"`
}

var diagnosticWindow = 10 * time.Second
const diagnosticRepeat = time.Minute
const diagnosticQueueLimit = 64
const diagnosticStopWait = 250 * time.Millisecond

var diagnosticRunID atomic.Uint64
var diagnosticUndelivered atomic.Uint64 // loss at a previous run's tail, reported by the next delivered record
var activeDiagnostics atomic.Pointer[networkDiagnosticRun]

type networkDiagnosticRun struct {
	mu                       sync.Mutex
	id, sequence, generation uint64
	connectivity             string
	stopped                  atomic.Bool
	began                    time.Time
	counters                 NetworkDiagnostic
	active, consecutive      uint64
	pendingTCP               list.List
	dns                      diagnosticDNSState
	udp                      UDPDiagnosticCounters
	udpAtomic                udpAtomicCounters
	udpActive                [3]uint64
	queue                    chan Event
	dropped                  atomic.Uint64
	delivered                chan struct{}
}

func diagnosticConnectivity(state NetworkState) string {
	switch state {
	case NetOffline:
		return "offline"
	case NetAsleep:
		return "asleep"
	default:
		return "online"
	}
}
func diagnosticChange(change NetworkChange) string {
	switch change {
	case ChangeMinor:
		return "minor"
	case ChangeInterfaces:
		return "interfaces"
	case ChangeMajor:
		return "major"
	default:
		return "same"
	}
}
func diagnosticResult(result probeResult) string {
	switch result {
	case probeOK:
		return "ok"
	case probeRedirect:
		return "redirect"
	default:
		return "failed"
	}
}

func startNetworkDiagnostics() {
	if diagnosticWindow <= 0 {
		return
	}
	// PacketTunnel uses aggregate runtime snapshots. Only start the separate
	// event-window worker if an event consumer was registered before Start.
	if mobileMaintenance {
		eventMu.RLock()
		listening := eventSink != nil
		eventMu.RUnlock()
		if !listening {
			return
		}
	}
	network.mu.Lock()
	gen, state := network.gen, network.state
	network.mu.Unlock()
	d := newNetworkDiagnosticRun(gen, state)
	theRun.Load().diagnostics.Store(d)
	activeDiagnostics.Store(d)
}

func newNetworkDiagnosticRun(gen uint64, state NetworkState) *networkDiagnosticRun {
	d := &networkDiagnosticRun{id: diagnosticRunID.Add(1), generation: gen,
		connectivity: diagnosticConnectivity(state), began: time.Now(),
		queue: make(chan Event, diagnosticQueueLimit), delivered: make(chan struct{})}
	d.enqueueLocked(NetworkDiagnostic{Event: "core-start", Generation: gen, Connectivity: d.connectivity}, d.began)
	go d.run()
	return d
}

// Called from network.mu-protected paths. This only snapshots counters and performs
// a nonblocking send; it never calls emit or a foreign callback under that lock.
func diagnosticNetworkLocked(change NetworkChange) {
	d := activeDiagnostics.Load()
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return
	}
	now := time.Now()
	if d.generation != network.gen {
		d.flushLocked(now)
	}
	d.generation, d.connectivity = network.gen, diagnosticConnectivity(network.state)
	d.enqueueLocked(NetworkDiagnostic{Event: "network-change", Generation: network.gen,
		Connectivity: d.connectivity, Change: diagnosticChange(change)}, now)
}

func (d *networkDiagnosticRun) enqueueLocked(value NetworkDiagnostic, at time.Time) {
	d.sequence++
	value.Schema, value.RunID, value.Sequence = 1, d.id, d.sequence
	value.Source = "core"
	ev := Event{At: at, Diagnostic: &value}
	select {
	case d.queue <- ev:
	default:
		d.dropped.Add(1)
	}
}

func (d *networkDiagnosticRun) record(value NetworkDiagnostic) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return
	}
	d.enqueueLocked(value, time.Now())
}

func (d *networkDiagnosticRun) flushLocked(now time.Time) {
	v := d.counters
	v.Event, v.Generation, v.Connectivity = "tcp-window", d.generation, d.connectivity
	v.WindowMs = max(0, now.Sub(d.began).Milliseconds())
	v.ActiveConnections, v.ConsecutiveFailures = d.active, d.consecutive
	v.PendingTCPFlows = uint64(d.pendingTCP.Len())
	if oldest := d.pendingTCP.Front(); oldest != nil {
		v.OldestPendingTCPMs = uint64(max(0, now.Sub(oldest.Value.(*diagnosticPendingTCP).began).Milliseconds()))
	}
	d.enqueueLocked(v, now)
	d.flushDNSLocked(now, v.WindowMs)
	d.flushUDPLocked(now, v.WindowMs)
	d.counters = NetworkDiagnostic{MaxConsecutiveFailures: d.consecutive}
	d.began = now
}

func (d *networkDiagnosticRun) run() {
	ticker := time.NewTicker(diagnosticWindow)
	defer ticker.Stop()
	for {
		select {
		case ev, ok := <-d.queue:
			if !ok {
				diagnosticUndelivered.Add(d.dropped.Swap(0))
				return
			}
			ev.Diagnostic.DroppedEvents += d.dropped.Swap(0) + diagnosticUndelivered.Swap(0)
			if !emitDiagnostic(ev) {
				d.dropped.Add(1 + ev.Diagnostic.DroppedEvents)
				if ev.diagnosticDelivered != nil {
					close(ev.diagnosticDelivered)
				}
			}
		case now := <-ticker.C:
			d.mu.Lock()
			if !d.stopped.Load() {
				d.flushLocked(now)
			}
			d.mu.Unlock()
		}
	}
}

// Flow state retains its run pointer, so a dial that finishes after a restart can
// never increment the replacement run. Counts are independent of flow-event delivery.
func (d *networkDiagnosticRun) tcpEstablished(chain []string, active bool) {
	if d == nil {
		return
	}
	last := ""
	if len(chain) > 0 {
		last = chain[len(chain)-1]
	}
	if last == "REJECT" || last == "REJECT-DROP" {
		// The local reject exit intentionally returns an EOF connection, so V2 reports
		// Established even though no network dial succeeded.
		d.tcpFailed(chain, "rejected")
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return
	}
	d.counters.Established++
	if last == "DIRECT" {
		d.counters.DirectEstablished++
	} else if last != "" {
		d.counters.ProxyEstablished++
	}
	if active {
		d.active++
	}
	d.consecutive = 0
}

func (d *networkDiagnosticRun) tcpFailed(chain []string, kind string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return
	}
	d.counters.Failed++
	switch kind {
	case "rejected", "strict-direct":
		d.counters.RejectedFailures++
		return // policy refusals are not evidence of a network outage
	case "timeout":
		d.counters.TimeoutFailures++
	case "dns":
		d.counters.DNSFailures++
	case "refused":
		d.counters.RefusedFailures++
	default:
		d.counters.OtherFailures++
	}
	if len(chain) > 0 {
		if chain[len(chain)-1] == "DIRECT" {
			d.counters.DirectFailed++
		} else {
			d.counters.ProxyFailed++
		}
	}
	d.consecutive++
	d.counters.MaxConsecutiveFailures = max(d.counters.MaxConsecutiveFailures, d.consecutive)
}

func (d *networkDiagnosticRun) tcpClosed(download int64, wasActive bool) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return
	}
	if wasActive && d.active > 0 {
		d.active--
	}
	if download > 0 {
		d.counters.ClosedWithData++
	} else {
		d.counters.ClosedWithoutData++
	}
}

func stopNetworkDiagnostics() {
	d := activeDiagnostics.Swap(nil)
	if d == nil {
		return
	}
	d.mu.Lock()
	if !d.stopped.Load() {
		now := time.Now()
		d.flushLocked(now)
		d.stopped.Store(true)
		// A dedicated final slot is admitted by the worker after all queued records.
		d.sequence++
		value := NetworkDiagnostic{Schema: 1, RunID: d.id, Sequence: d.sequence, Source: "core",
			Generation: d.generation, Event: "core-stop", Connectivity: d.connectivity}
		// The queue can be full. Sending the final event is done by another goroutine,
		// never under engine/network/flow locks; all regular producers are stopped now.
		go func() {
			d.queue <- Event{At: now, Diagnostic: &value, diagnosticDelivered: d.delivered}
			close(d.queue)
		}()
	}
	d.mu.Unlock()
}

// Stop calls this only after dropping engine.mu: an older event's Swift handler
// may query the core. A stuck handler cannot make shutdown wait indefinitely.
func (d *networkDiagnosticRun) waitStopped() {
	if d == nil {
		return
	}
	select {
	case <-d.delivered:
	case <-time.After(diagnosticStopWait):
	}
}

type diagnosticProbe struct {
	run           *networkDiagnosticRun
	generation    uint64
	trigger       string
	began, lastAt time.Time
	last          string
	suppressed    uint64
}

func beginDiagnosticProbe(gen uint64, trigger string) *diagnosticProbe {
	p := &diagnosticProbe{run: activeDiagnostics.Load(), generation: gen, trigger: trigger, began: time.Now()}
	p.run.record(NetworkDiagnostic{Event: "probe-start", Generation: gen, Trigger: trigger})
	return p
}

func (p *diagnosticProbe) result(result probeResult, elapsed time.Duration) {
	now, value := time.Now(), diagnosticResult(result)
	if p.last == value && now.Sub(p.lastAt) < diagnosticRepeat {
		p.suppressed++
		return
	}
	p.run.record(NetworkDiagnostic{Event: "probe-result", Generation: p.generation, Trigger: p.trigger,
		Result: value, ElapsedMs: max(0, elapsed.Milliseconds()), Suppressed: p.suppressed})
	p.last, p.lastAt, p.suppressed = value, now, 0
}

func (p *diagnosticProbe) cancel(stale bool) {
	result := "cancelled"
	if stale {
		result = "stale"
	}
	p.run.record(NetworkDiagnostic{Event: "probe-cancel", Generation: p.generation, Trigger: p.trigger,
		Result: result, ElapsedMs: max(0, time.Since(p.began).Milliseconds()), Suppressed: p.suppressed})
}
