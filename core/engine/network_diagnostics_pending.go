package engine

import (
	"container/list"
	"time"
)

// One handle per admitted TCP setup, bounded by the existing admission limit.
// The run mutex protects list membership; ending twice is harmless.
type diagnosticPendingTCP struct {
	run     *networkDiagnosticRun
	began   time.Time
	element *list.Element
}

func (d *networkDiagnosticRun) beginPendingTCP() *diagnosticPendingTCP {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped.Load() {
		return nil
	}
	p := &diagnosticPendingTCP{run: d, began: time.Now()}
	p.element = d.pendingTCP.PushBack(p)
	return p
}

func (p *diagnosticPendingTCP) end() {
	if p == nil {
		return
	}
	d := p.run
	d.mu.Lock()
	defer d.mu.Unlock()
	if p.element != nil {
		d.pendingTCP.Remove(p.element)
		p.element = nil
	}
}
