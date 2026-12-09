package engine

import (
	"sync"
)

// UX10: choices made in the app while AppRoute was off (group -> member). The app keeps them in the provider
// configuration until the core serves; the extension hands them over before each Start. Start applies them to the groups
// it publishes (restoreNativeSelections), so the first flow of the new run already goes through the chosen member and the
// choice then persists like any other.
var pending struct {
	mu sync.Mutex
	m  map[string]string
}

// SetPendingSelections sets the choices the next Start applies (nil clears them). They stay until a Start succeeds (which clears
// them) or this is called again, so a start that failed, or was superseded, leaves them for its retry.
func SetPendingSelections(m map[string]string) {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	pending.m = m
}

func pendingSelections() map[string]string {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	return pending.m
}
