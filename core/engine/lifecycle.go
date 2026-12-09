package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Generations are reserved before a start is queued. A newer reservation, a cancellation or a plain Stop invalidates
// an in-flight start at once, without waiting for its downloads or for the core mutex: when that start finally
// returns it stops itself and reports ErrSupersededStart, so a late or cancelled start can never replace or stop
// the core of a newer one. ownerGeneration (guarded by mu) is the generation that started the current core.
var (
	requestedGeneration atomic.Uint64
	ownerGeneration     uint64

	startCancelMu  sync.Mutex
	startCancelGen uint64
	startCancelFn  context.CancelFunc
)

func setStartCancel(gen uint64, cancel context.CancelFunc) {
	startCancelMu.Lock()
	startCancelGen = gen
	startCancelFn = cancel
	startCancelMu.Unlock()
}

func clearStartCancel(gen uint64) {
	startCancelMu.Lock()
	if startCancelGen == gen {
		startCancelGen = 0
		startCancelFn = nil
	}
	startCancelMu.Unlock()
}

func cancelActiveStart(gen uint64) {
	startCancelMu.Lock()
	var fn context.CancelFunc
	if gen == 0 || startCancelGen == gen {
		fn = startCancelFn
		startCancelGen = 0
		startCancelFn = nil
	}
	startCancelMu.Unlock()
	if fn != nil {
		fn()
	}
}

// ErrSupersededStart is returned by StartOwned when a newer reservation, a cancel or a Stop overtook the start.
// The Swift side matches this text (EmbeddedCore.supersededMessage).
var ErrSupersededStart = errors.New("core start superseded")

// ReserveGeneration returns a fresh token and supersedes every earlier one.
func ReserveGeneration() uint64 {
	gen := requestedGeneration.Add(1)
	cancelActiveStart(0)
	return gen
}

// StartOwned is Start for a reserved generation. If the generation is no longer the latest, before or after the
// (possibly minutes-long) start, nothing keeps running and ErrSupersededStart is returned.
func StartOwned(generation uint64, o Options) (BuildInfo, error) {
	mu.Lock()
	defer mu.Unlock()
	if generation == 0 || requestedGeneration.Load() != generation {
		return BuildInfo{}, ErrSupersededStart
	}
	ctx, cancel := context.WithCancel(context.Background())
	setStartCancel(generation, cancel)
	defer func() {
		clearStartCancel(generation)
		cancel()
	}()
	if requestedGeneration.Load() != generation {
		return BuildInfo{}, ErrSupersededStart
	}
	ownerGeneration = generation
	info, err := startLockedCtx(ctx, o)
	if requestedGeneration.Load() != generation {
		// Still holding mu: a newer start cannot yet have replaced this core, so this stops our own.
		stopLocked()
		ownerGeneration = 0
		return info, ErrSupersededStart
	}
	return info, err
}

// CancelGeneration never blocks and cannot cancel a newer request: it only moves the counter when generation is
// still the latest one, and cancels any in-flight start downloads for that generation.
func CancelGeneration(generation uint64) {
	if generation != 0 {
		requestedGeneration.CompareAndSwap(generation, generation+1)
		cancelActiveStart(generation)
	}
}

// StopOwned stops the core only if generation started it, even when the caller waited on a download for minutes.
func StopOwned(generation uint64) {
	CancelGeneration(generation)
	mu.Lock()
	var diagnosticRun *networkDiagnosticRun
	if generation != 0 && ownerGeneration == generation {
		diagnosticRun = activeDiagnostics.Load()
		stopLocked()
		// Reset network connectivity state so a warm restart in the same extension process
		// does not stay stuck in NetAsleep / NetOffline if stopped while asleep or offline.
		resetNetworkAfterStop()
		ownerGeneration = 0
	}
	mu.Unlock()
	diagnosticRun.waitStopped()
}

// restrictLogFile makes a log file readable by the owner (root) and the admin group only (gid 80, the owner's app runs
// as an admin user); the chown fails harmlessly when not root (tests). Mirrors Shared/LogFileAccess.swift.
func restrictLogFile(path string) {
	_ = os.Chmod(path, 0o640)
	_ = os.Chown(path, -1, 80)
}

// SetupCrashLog sends Go's fatal-error and panic output (stack traces only, no payloads; the core never logs share
// links) to path, which the extension's stderr would otherwise swallow. The file is kept as it is while it holds a
// crash nobody was told about (its mtime is newer than the "seen" marker next to it): that crash time is returned so
// the caller logs one public line. A crash that was already reported is truncated, so the file holds the last crash.
func SetupCrashLog(path string) (unreported time.Time, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return time.Time{}, err
	}
	seen := path + ".seen"
	if st, statErr := os.Stat(path); statErr == nil && st.Size() > 0 {
		var seenAt time.Time
		if m, e := os.Stat(seen); e == nil {
			seenAt = m.ModTime()
		}
		if st.ModTime().After(seenAt) {
			unreported = st.ModTime()
			if f, e := os.OpenFile(seen, os.O_CREATE|os.O_WRONLY, 0o640); e == nil {
				f.Close()
				restrictLogFile(seen)
				_ = os.Chtimes(seen, st.ModTime(), st.ModTime())
			}
		} else {
			_ = os.Truncate(path, 0)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return unreported, err
	}
	defer f.Close() // SetCrashOutput duplicates the descriptor
	restrictLogFile(path)
	return unreported, debug.SetCrashOutput(f, debug.CrashOptions{})
}
