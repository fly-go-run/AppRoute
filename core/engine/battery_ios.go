//go:build ios

package engine

import "time"

// On iOS PacketTunnel, periodic background timers wake the CPU and cellular radio even when the phone is locked.
// Lengthen internal housekeeping intervals so standby battery impact is negligible (macOS and Linux stay unchanged).
func init() {
	recheckPoll = 30 * time.Second
	mobileMaintenance = true // one minute boundary for accounting and periodic saves
	trafficFlushEvery = 5 * time.Minute
	diagnosticWindow = 5 * time.Minute
	fakeStateInterval = 5 * time.Minute
	autoCheckInterval = 1800     // 30 minutes (lazy: only probes when traffic actually uses 自动选择)
	fallbackCheckInterval = 300  // 5 minutes (avoids 30s radio wakeups from built-in fallback groups)
}
