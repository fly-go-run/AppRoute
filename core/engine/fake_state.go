package engine

import (
	V2F "github.com/fly-go-run/AppRoute/V2/fakeip"
	log "github.com/fly-go-run/AppRoute/core/internal/corelog"
	"net/netip"
	"path/filepath"
)

const fakeStateFile = "fakeip.v2"

func openFakeState(home string) (*V2F.Pool, error) {
	mode, rng := enhancedSettings()
	if mode == EnhancedOff {
		return nil, nil
	}
	prefix, e := netip.ParsePrefix(rng)
	if e != nil {
		return nil, e
	}
	path := filepath.Join(home, fakeStateFile)
	// Nothing here may keep the core from starting: the fake-IP names are a cache, so a state that cannot be read only
	// means an empty pool.
	pool, e := V2F.Open(V2F.Options{Prefix: prefix, Path: path})
	if e == nil && pool.Info().Reset != "" {
		log.Warnln("[R9] fake-IP state unusable (%s), set aside as %s.bad; the pool starts empty", pool.Info().Reset, fakeStateFile)
	}
	return pool, e
}
