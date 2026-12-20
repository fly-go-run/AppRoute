//go:build !linux

package router

import "context"

func probeSystemConflicts(context.Context) ([]string, []string, error) {
	return nil, nil, nil
}
