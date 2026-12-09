package tailscale

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// prepareStateDir makes the state directory owner-only before the node starts and leaves nothing from the engine this
// one replaced that the new node does not use.
//
// The directory holds the node identity (tailscaled.state: node key, machine key, profile). The state of the previous
// engine (mihomo's fork of tsnet) has the same layout, so the node that finds it keeps its identity and needs no new
// login; what changes is only permissions (anything looser is tightened) and the logtail configuration, which holds a
// private log ID and which this build never reads (logtail is compiled out).
func prepareStateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow or chmod through a link
		}
		if d.IsDir() {
			return os.Chmod(path, 0o700)
		}
		if strings.HasPrefix(d.Name(), "tailscaled.log") && filepath.Dir(path) == dir {
			return os.Remove(path)
		}
		return os.Chmod(path, 0o600)
	})
}
