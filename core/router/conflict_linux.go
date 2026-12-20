//go:build linux

package router

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func probeSystemConflicts(ctx context.Context) (activeTables []string, processes []string, err error) {
	activeTables, err = probeConflictingNFTTables(ctx)
	processes = probeConflictingProcesses()
	return activeTables, processes, err
}

func probeConflictingNFTTables(ctx context.Context) ([]string, error) {
	listCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(listCtx, "nft", "list", "tables").Output()
	if err != nil {
		return nil, err
	}
	candidates := parseConflictingNFTTables(string(out))
	if len(candidates) == 0 {
		return nil, nil
	}
	var active []string
	for _, tbl := range candidates {
		parts := strings.Fields(tbl)
		if len(parts) != 2 {
			continue
		}
		tCtx, tCancel := context.WithTimeout(ctx, 2*time.Second)
		dump, err := exec.CommandContext(tCtx, "nft", "list", "table", parts[0], parts[1]).Output()
		tCancel()
		if err != nil {
			return nil, err
		}
		if nftTableHasActiveProxyRules(string(dump)) {
			active = append(active, tbl)
		}
	}
	return active, nil
}

func probeConflictingProcesses() []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	selfPID := os.Getpid()
	seen := make(map[string]struct{})
	var procs []string
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		label, ok := classifyProxyProcess(string(raw))
		if !ok {
			continue
		}
		if _, dup := seen[label]; dup {
			continue
		}
		seen[label] = struct{}{}
		procs = append(procs, label)
	}
	sort.Strings(procs)
	return procs
}
