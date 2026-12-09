package router

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fly-go-run/AppRoute/core/engine"
)

// NodeBypassManager keeps both the in-process engine anti-loop table and the Linux kernel
// nftables set (`node_bypass_v4`) synchronized with all active proxy node server endpoints
// (manual share links, subscription nodes, literal IPs, and periodically re-resolved domains).
type NodeBypassManager struct {
	table           string
	setName         string
	refreshInterval time.Duration
	logger          *log.Logger

	// Overridable hooks for unit testing.
	listServers func() []string
	resolveHost func(ctx context.Context, host string) ([]netip.Addr, error)
	publish     func(ips []netip.Addr, hosts []string)
	syncKernel  func(ctx context.Context, table, setName string, ips []netip.Addr) error

	mu         sync.Mutex
	cancel     context.CancelFunc
	done       chan struct{}
	triggerCh  chan struct{}
	lastSynced []netip.Addr
	kernelOK   bool
}

// NewNodeBypassManager creates a manager targeting the given nftables table and set name.
func NewNodeBypassManager(table, setName string, refreshInterval time.Duration, logger *log.Logger) *NodeBypassManager {
	if table == "" {
		table = "inet approuted"
	}
	if setName == "" {
		setName = "node_bypass_v4"
	}
	if refreshInterval <= 0 {
		refreshInterval = 5 * time.Minute
	}
	return &NodeBypassManager{
		table:           table,
		setName:         setName,
		refreshInterval: refreshInterval,
		logger:          logger,
		listServers:     engine.ActiveNodeServers,
		resolveHost:     engine.ResolveDirectIPs,
		publish:         engine.SetNodeBypass,
		syncKernel:      syncNFTNodeBypass,
		triggerCh:       make(chan struct{}, 1),
	}
}

// Start performs an initial synchronous sync (so in-process anti-loop is active immediately)
// and launches the background refresh/retry loop.
func (m *NodeBypassManager) Start() {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.cancel = cancel
	m.done = done
	m.mu.Unlock()

	initCtx, initCancel := context.WithTimeout(ctx, 5*time.Second)
	m.SyncOnce(initCtx)
	initCancel()
	go m.loop(ctx, done)
}

// Trigger requests an immediate out-of-band resync (e.g. after POST /reload or SIGHUP).
func (m *NodeBypassManager) Trigger() {
	select {
	case m.triggerCh <- struct{}{}:
	default:
	}
}

// Close stops the background loop and waits for it to exit.
func (m *NodeBypassManager) Close() {
	m.mu.Lock()
	cancel := m.cancel
	done := m.done
	m.cancel = nil
	m.done = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (m *NodeBypassManager) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	refresh := time.NewTicker(m.refreshInterval)
	defer refresh.Stop()

	// Fast retry ticker until the kernel nftables table is mounted by approuted.init
	// (which runs right after /version becomes ready).
	retry := time.NewTicker(2 * time.Second)
	retryActive := true
	defer retry.Stop()

	for {
		var retryCh <-chan time.Time
		if retryActive {
			retryCh = retry.C
		}
		select {
		case <-ctx.Done():
			return
		case <-m.triggerCh:
			if m.sync(ctx, true) && retryActive {
				retry.Stop()
				retryActive = false
			}
		case <-retryCh:
			if m.sync(ctx, false) {
				retry.Stop()
				retryActive = false
			}
		case <-refresh.C:
			m.sync(ctx, true)
		}
	}
}

// SyncOnce collects active node server hosts, resolves any domain names via direct DNS,
// publishes the in-process bypass snapshot, and updates the kernel nftables set when changed.
// It returns true when the kernel sync succeeded (or is not needed on non-Linux).
func (m *NodeBypassManager) SyncOnce(ctx context.Context) bool {
	return m.sync(ctx, false)
}

func (m *NodeBypassManager) sync(ctx context.Context, forceKernel bool) bool {
	servers := m.listServers()
	var (
		ips      []netip.Addr
		hosts    []string
		seenIP   = make(map[netip.Addr]struct{}, len(servers))
		seenHost = make(map[string]struct{}, len(servers))
	)
	for _, raw := range servers {
		srv := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
		if srv == "" {
			continue
		}
		if ip, err := netip.ParseAddr(srv); err == nil {
			u := ip.Unmap()
			if _, dup := seenIP[u]; !dup {
				seenIP[u] = struct{}{}
				ips = append(ips, u)
			}
			continue
		}
		if _, dup := seenHost[srv]; !dup {
			seenHost[srv] = struct{}{}
			hosts = append(hosts, srv)
		}
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		resolved, err := m.resolveHost(resolveCtx, srv)
		cancel()
		if err != nil {
			continue
		}
		for _, ip := range resolved {
			if !ip.IsValid() {
				continue
			}
			u := ip.Unmap()
			if _, dup := seenIP[u]; !dup {
				seenIP[u] = struct{}{}
				ips = append(ips, u)
			}
		}
	}

	slices.SortFunc(ips, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.Sort(hosts)

	m.publish(ips, hosts)

	ipv4s := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.Is4() {
			ipv4s = append(ipv4s, ip)
		}
	}

	m.mu.Lock()
	unchanged := !forceKernel && m.kernelOK && slices.Equal(m.lastSynced, ipv4s)
	m.mu.Unlock()
	if unchanged {
		return true
	}

	syncCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := m.syncKernel(syncCtx, m.table, m.setName, ipv4s)
	cancel()
	if err != nil {
		return false
	}

	m.mu.Lock()
	changed := !m.kernelOK || !slices.Equal(m.lastSynced, ipv4s)
	m.lastSynced = append(m.lastSynced[:0], ipv4s...)
	m.kernelOK = true
	m.mu.Unlock()

	if changed && m.logger != nil {
		m.logger.Printf("node bypass synced: servers=%d domains=%d ipv4=%d (nft=%s.%s)",
			len(servers), len(hosts), len(ipv4s), m.table, m.setName)
	}
	return true
}

// buildNFTNodeBypassScript formats an atomic nftables batch that replaces all elements of setName.
func buildNFTNodeBypassScript(table, setName string, ipv4s []netip.Addr) string {
	var b strings.Builder
	b.WriteString("flush set ")
	b.WriteString(table)
	b.WriteByte(' ')
	b.WriteString(setName)
	b.WriteByte('\n')
	if len(ipv4s) > 0 {
		b.WriteString("add element ")
		b.WriteString(table)
		b.WriteByte(' ')
		b.WriteString(setName)
		b.WriteString(" { ")
		for i, ip := range ipv4s {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(ip.String())
		}
		b.WriteString(" }\n")
	}
	return b.String()
}
