package engine

import (
	"context"
	"sync/atomic"
)

// The run context (A1): every TCP dial of an app's flow derives from it, and Stop ends it before it closes the
// established connections, so a dial never outlives the core that started it. Stop puts a fresh one in place at once: a
// flow opened before the next Start (tests mark the core running without one) still gets a context that a Stop ends.

type runLife struct {
	ctx         context.Context
	cancel      context.CancelFunc
	diagnostics atomic.Pointer[networkDiagnosticRun]
}

type diagnosticRunKey struct{}
type diagnosticOwnerKey struct{}
type diagnosticContextOwner struct{ run *networkDiagnosticRun }

var theRun atomic.Pointer[runLife]

func init() { theRun.Store(newRunLife()) }

func newRunLife() *runLife {
	ctx, cancel := context.WithCancel(context.Background())
	life := &runLife{cancel: cancel}
	life.ctx = context.WithValue(ctx, diagnosticRunKey{}, life)
	return life
}

// currentRun is the context of the run flows are opened in now.
func currentRun() context.Context { return theRun.Load().ctx }

// withDiagnosticOwner carries observation ownership only: it does not change deadlines
// or cancellation. An explicit nil owner must not fall through to a later run.
func withDiagnosticOwner(ctx context.Context, owner *networkDiagnosticRun) context.Context {
	return context.WithValue(ctx, diagnosticOwnerKey{}, diagnosticContextOwner{owner})
}

func diagnosticOwner(ctx context.Context) *networkDiagnosticRun {
	if owner, ok := ctx.Value(diagnosticOwnerKey{}).(diagnosticContextOwner); ok {
		return owner.run
	}
	if life, ok := ctx.Value(diagnosticRunKey{}).(*runLife); ok {
		return life.diagnostics.Load()
	}
	return activeDiagnostics.Load()
}

// endRun cancels the current run's dials and starts the next run's context. Stop does not wait for the dials to unwind.
func endRun() { theRun.Swap(newRunLife()).cancel() }
