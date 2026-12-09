package engine

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

// The connection registry (V2-R9 S3, docs/specs/V2-R9-S0-interfaces.md §5): the one list of the core's application
// connections (a TCP flow, or a UDP association), their byte counters and the totals since start. It replaces mihomo's
// tunnel/statistic. A row is added by the dispatcher's observer when the destination is connected (Join) and leaves when
// the connection ends, by itself or from outside (Close). The hop to a chained node's entry, the engine's own downloads and
// the DNS the core answers are not application connections and never become rows.

// theConns is the process's registry. It is the ConnSource, ConnControl and ConnSink of the engine; REST and the engine's
// consumers (traffic, network, choices, apply, Stop) all go through it.
var theConns = newConnRegistry()

var (
	_ ConnSource  = (*connRegistry)(nil)
	_ ConnControl = (*connRegistry)(nil)
	_ ConnSink    = (*connRegistry)(nil)
)

const (
	connShards   = 16  // a flow joins and leaves on its own shard; a snapshot visits all of them
	cacheLinePad = 128 // Apple Silicon cache line size (also a multiple of x86 64-byte lines)
)

type connShard struct {
	mu   sync.Mutex
	rows map[string]*connRow
	_    [cacheLinePad]byte
	up   atomic.Int64
	_    [cacheLinePad]byte
	down atomic.Int64
	_    [cacheLinePad]byte
}

type connHooks struct{ added, closed func(*ConnInfo) }

type connRegistry struct {
	shards [connShards]connShard
	seq    atomic.Uint64
	_      [cacheLinePad]byte
	count  atomic.Int64
	_      [cacheLinePad]byte
	hooks  atomic.Pointer[connHooks]
}

func newConnRegistry() *connRegistry {
	r := &connRegistry{}
	for i := range r.shards {
		r.shards[i].rows = map[string]*connRow{}
	}
	return r
}

// connRow is one registered connection. Everything but the counters is fixed at Join.
type connRow struct {
	reg  *connRegistry
	sh   *connShard
	seq  uint64
	info ConnInfo // Upload, Download and LocalIP are filled when a copy is taken

	up, down atomic.Int64
	kill     func()
	once     sync.Once // the close: leave the registry, report the final bytes, end the connection

	localAddr func() net.Addr
	localOnce sync.Once
	localIP   netip.Addr
}

// Join registers a connection and returns its tracker. info.ID and info.Start are filled when empty; info.Upload is the
// bytes already sent (the first packet) and counts in the totals. localAddr is asked at most once, when somebody first needs
// the row's local address; kill ends the connection from outside.
func (r *connRegistry) Join(info ConnInfo, localAddr func() net.Addr, kill func()) V2D.Tracker {
	seq := r.seq.Add(1)
	row := &connRow{reg: r, sh: &r.shards[seq%connShards], seq: seq, info: info, kill: kill, localAddr: localAddr}
	if row.info.ID == "" {
		row.info.ID = newConnID()
	}
	if row.info.Start.IsZero() {
		row.info.Start = time.Now()
	}
	row.up.Store(info.Upload)
	if info.Upload > 0 {
		row.sh.up.Add(info.Upload)
	}
	row.sh.mu.Lock()
	row.sh.rows[row.info.ID] = row
	row.sh.mu.Unlock()
	r.count.Add(1)
	if h := r.hooks.Load(); h != nil && h.added != nil {
		snap := row.snapshot(false)
		h.added(&snap)
	}
	return row
}

// SetHooks sets the functions called when a row joins (after it is listed) and when it closes (after it left the list, with
// its final bytes, before the connection is ended). They run on the goroutine that joins or closes and must not block.
func (r *connRegistry) SetHooks(added, closed func(*ConnInfo)) {
	r.hooks.Store(&connHooks{added: added, closed: closed})
}

func (r *connRegistry) Count() int { return int(r.count.Load()) }

func (r *connRegistry) totals() ConnTotals {
	var up, down int64
	for i := range r.shards {
		up += r.shards[i].up.Load()
		down += r.shards[i].down.Load()
	}
	return ConnTotals{Upload: up, Download: down}
}

// ConnSummary returns the byte totals and active connection count without locking shards or sorting rows.
func (r *connRegistry) ConnSummary() (uploadTotal, downloadTotal int64, count int) {
	t := r.totals()
	return t.Upload, t.Download, int(r.count.Load())
}

// ForEach visits every active row in arbitrary order without sorting or resolving LocalIP.
// The callback receives a pointer to a snapshot valid only for the duration of the call.
func (r *connRegistry) ForEach(fn func(*ConnInfo)) {
	var batch []*connRow
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		batch = batch[:0]
		for _, row := range sh.rows {
			batch = append(batch, row)
		}
		sh.mu.Unlock()
		for _, row := range batch {
			snap := row.snapshot(false)
			fn(&snap)
		}
	}
}

// Connections is a copy of every row in the order they joined, and the totals since start.
func (r *connRegistry) Connections() ([]ConnInfo, ConnTotals) {
	rows := r.rows()
	out := make([]ConnInfo, len(rows))
	for i, row := range rows {
		out[i] = row.snapshot(true)
	}
	return out, r.totals()
}

func (r *connRegistry) CloseWhere(pick func(*ConnInfo) bool) int {
	n := 0
	for _, row := range r.rows() {
		snap := row.snapshot(true)
		if pick(&snap) && row.close() {
			n++
		}
	}
	return n
}

func (r *connRegistry) CloseAll() int {
	n := 0
	for _, row := range r.rows() {
		if row.close() {
			n++
		}
	}
	return n
}

// rows lists the rows in join order. A row that closes meanwhile is still listed; its Close is a no-op.
func (r *connRegistry) rows() []*connRow {
	var out []*connRow
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		for _, row := range sh.rows {
			out = append(out, row)
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// snapshot is a copy of the row now. The slices are shared and must not be modified by readers. The local address is only
// asked for when withLocal is set: the hooks do not need it.
func (c *connRow) snapshot(withLocal bool) ConnInfo {
	info := c.info
	info.Upload, info.Download = c.up.Load(), c.down.Load()
	if withLocal {
		info.LocalIP = c.local()
	}
	return info
}

// local is the local IP of the outgoing socket, asked once; zero when unknown, unspecified, or when asking fails.
func (c *connRow) local() netip.Addr {
	c.localOnce.Do(func() {
		if c.localAddr != nil {
			c.localIP = localIPOf(c.localAddr)
		}
	})
	return c.localIP
}

func (c *connRow) AddUp(n int64) {
	c.sh.up.Add(n)
	c.up.Add(n)
}

func (c *connRow) AddDown(n int64) {
	c.sh.down.Add(n)
	c.down.Add(n)
}

// Close ends the connection. The first call takes the row out of the list and reports its final bytes through the hook;
// every call kills the connection (kill is idempotent, and the connection's own end may call Close from inside it).
func (c *connRow) Close() error {
	c.close()
	return nil
}

func (c *connRow) close() (first bool) {
	c.once.Do(func() {
		first = true
		c.sh.mu.Lock()
		delete(c.sh.rows, c.info.ID)
		c.sh.mu.Unlock()
		c.reg.count.Add(-1)
		if h := c.reg.hooks.Load(); h != nil && h.closed != nil {
			snap := c.snapshot(false)
			h.closed(&snap)
		}
	})
	// Outside the once: the connection's own end calls Close again (the association's close does), and kill is idempotent.
	if c.kill != nil {
		c.kill()
	}
	return first
}

// localIPOf reads the IP of a socket address. A UDP packet connection's address is wrapped in a custom address by the nodes:
// it is unwrapped, never parsed from text. An unspecified address (a Hysteria 2 stream has none) is unknown.
func localIPOf(localAddr func() net.Addr) (ip netip.Addr) {
	defer func() {
		if recover() != nil {
			ip = netip.Addr{}
		}
	}()
	addr := localAddr()
	for i := 0; i < 4 && addr != nil; i++ {
		raw, wrapped := addr.(interface{ RawAddr() net.Addr })
		if !wrapped {
			break
		}
		addr = raw.RawAddr()
	}
	ap, has := addr.(interface{ AddrPort() netip.AddrPort })
	if !has {
		return netip.Addr{}
	}
	v := ap.AddrPort().Addr().Unmap().WithZone("")
	if !v.IsValid() || v.IsUnspecified() {
		return netip.Addr{}
	}
	return v
}

// newConnID is a random version 4 UUID, the id the connection list has always shown.
func newConnID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:], b[10:])
	return string(out[:])
}
