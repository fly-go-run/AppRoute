// Package fakeip is V2's fake-IP pool: names are handed out addresses from a private IPv4 range, and an address seen later
// is turned back into the name it stands for. It knows nothing of DNS messages, rules or flows.
//
// Contract (docs/specs/V2-R6-dns.md, R6b):
//   - one allocator: Lookup is the only way an address is issued, under the pool's lock; a name keeps its address for as long
//     as the pool keeps the mapping (names are compared case-insensitively);
//   - the range keeps mihomo's layout so a state written by either can be read by the other: the first address of the prefix
//     is the base, the next one the gateway, issuing starts at base+3 (198.18.0.4 for 198.18.0.1/16) and stops before the
//     last address (the broadcast); neither the gateway nor the broadcast is a fake IP;
//   - allocation is a cursor that walks the range and wraps to the start (not LRU): after the first wrap every new name
//     takes the next address and evicts the name that held it. Time plays no part: a short TTL on the answer is not a
//     reason to recycle an address;
//   - with a path the pool is persisted: every allocation appends one record, so the cursor is always the last record's
//     address and the mapping and the cursor cannot disagree. A kill or a crash keeps what the operating system had
//     accepted; a torn last record is cut off at the next Open. Sync makes the file durable (the caller does it
//     periodically and at a clean exit);
//   - Flush empties the mapping and puts the cursor back at the start;
//   - a persistence failure never fails a lookup: the pool goes on in memory and counts the error.
package fakeip

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

// Options configures Open.
type Options struct {
	// Prefix is the range, an IPv4 prefix whose first address is the base (198.18.0.1/16 as the product writes it).
	Prefix netip.Prefix
	// Path is the state file. Empty keeps the pool in memory only.
	Path string
}

// Entry is one name and the address that stands for it.
type Entry struct {
	Addr netip.Addr
	Host string
}

// Info says what Open found on disk.
type Info struct {
	Loaded    int    // mappings restored
	Truncated bool   // a torn or damaged tail was cut off
	Reset     string // non-empty: the file was set aside as .bad and not used, and why ("prefix", "version", "header")
}

// ErrPrefix: the range is not an IPv4 prefix with room for issuing.
var ErrPrefix = errors.New("fakeip: the range has no addresses to issue")

// Pool is safe for concurrent use.
type Pool struct {
	prefix   netip.Prefix
	base     uint32
	gateway  uint32
	first    uint32 // the first address issued
	last     uint32 // the broadcast; never issued
	info     Info
	persistE atomic.Uint64
	dirty    atomic.Bool

	// Lock order: persistMu -> mu. persistMu serializes pool mutations with disk I/O (append, rewrite, sync, close)
	// so disk latency never blocks Host/Len/Snapshot/Lookup-hit readers on mu.
	persistMu sync.Mutex
	log       *stateFile // nil: memory only (or closed), guarded by persistMu
	// records drives compaction of the log: it grows by one record per allocation and is rewritten when most of
	// it is superseded. Guarded by persistMu.
	records int

	mu     sync.RWMutex
	offset uint32 // the cursor: the last address issued, first-1 before any
	cycle  bool   // the cursor wrapped at least once
	byHost map[string]uint32
	byAddr map[uint32]*addressPage
}

// Issued addresses are consecutive. Index the low six bits directly instead
// of maintaining a second hash entry per domain. Allocate pages on demand,
// even for very large prefixes. The bitmap distinguishes "" from a free slot.
type addressPage struct {
	used  uint64
	names [64]string
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
func u32ToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// layout is the range's addresses; ok is false for a prefix that cannot issue.
func layout(prefix netip.Prefix) (base, gateway, first, last uint32, ok bool) {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() > 29 {
		return 0, 0, 0, 0, false
	}
	m := prefix.Masked()
	base = addrToU32(m.Addr())
	last = base | (^uint32(0) >> uint(m.Bits()))
	gateway = base + 1
	first = gateway + 3
	return base, gateway, first, last, first < last
}

// Open builds the pool and, with a path, restores the state found there. A missing file starts empty; a file that is
// empty, damaged in its header, of another version or of another range moves to Path+".bad" (Info.Reset says why) and the
// pool starts empty. A torn record tail keeps its valid prefix.
func Open(o Options) (*Pool, error) {
	base, gateway, first, last, ok := layout(o.Prefix)
	if !ok {
		return nil, ErrPrefix
	}
	p := &Pool{
		prefix: o.Prefix.Masked(), base: base, gateway: gateway, first: first, last: last,
		offset: first - 1, byHost: map[string]uint32{}, byAddr: map[uint32]*addressPage{},
	}
	if o.Path == "" {
		return p, nil
	}
	st, info, err := p.openStateFile(o.Path)
	if err != nil {
		return nil, err
	}
	p.info = info
	if st.cursorSet && st.cursor >= p.first && st.cursor < p.last {
		p.offset = st.cursor
	}
	p.cycle = st.cycle
	p.log = st.file
	p.records = st.records
	p.compactIfNeededLocked(len(p.byHost))
	return p, nil
}

// Prefix is the range as Open was given it, masked.
func (p *Pool) Prefix() netip.Prefix { return p.prefix }

// Info is what Open found on disk.
func (p *Pool) Info() Info { return p.info }

// Gateway is the address after the base; it is never issued.
func (p *Pool) Gateway() netip.Addr { return u32ToAddr(p.gateway) }

// Broadcast is the last address of the range; it is never issued.
func (p *Pool) Broadcast() netip.Addr { return u32ToAddr(p.last) }

// PersistErrors counts the writes to the state file that failed.
func (p *Pool) PersistErrors() uint64 { return p.persistE.Load() }

// IsFake guards addresses that can outlive their mapping. Keep the historical guard on the network address.
// The gateway and the two service addresses before first are never allocated or restored from disk.
func (p *Pool) IsFake(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	v := addrToU32(ip)
	return v == p.base || (v >= p.first && v < p.last)
}

// Exists says a name is mapped to ip.
func (p *Pool) Exists(ip netip.Addr) bool {
	_, ok := p.Host(ip)
	return ok
}

// Host is the name ip stands for.
func (p *Pool) Host(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return "", false
	}
	v := addrToU32(ip)
	if v < p.first || v >= p.last {
		return "", false
	}
	p.mu.RLock()
	h, ok := p.hostLocked(v)
	p.mu.RUnlock()
	return h, ok
}

// Lookup is the address of host, issuing the next one if the pool has none for it.
func (p *Pool) Lookup(host string) netip.Addr {
	host = strings.ToLower(host)
	p.mu.RLock()
	if v, ok := p.byHost[host]; ok {
		p.mu.RUnlock()
		return u32ToAddr(v)
	}
	p.mu.RUnlock()

	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	p.mu.RLock()
	if v, ok := p.byHost[host]; ok {
		p.mu.RUnlock()
		return u32ToAddr(v)
	}
	nextOffset := p.offset + 1
	nextCycle := p.cycle
	wrapped := false
	if nextOffset >= p.last {
		if !nextCycle {
			nextCycle = true
			wrapped = true
		}
		nextOffset = p.first
	}
	v := nextOffset
	var brokenSnap fileState
	needBrokenRewrite := p.log != nil && p.log.broken
	if needBrokenRewrite {
		brokenSnap = p.snapshotLocked()
		brokenSnap.cursor, brokenSnap.cursorSet, brokenSnap.cycle = v, true, nextCycle
		brokenSnap.pending = &host
	}
	p.mu.RUnlock()

	// Persist BEFORE publishing to byHost/byAddr so no concurrent Lookup can observe and hand out
	// an address before the OS has accepted its state-file write.
	if p.log != nil {
		p.dirty.Store(true)
		if needBrokenRewrite {
			if err := p.log.rewrite(brokenSnap); err != nil {
				p.persistE.Add(1)
			}
		} else {
			if wrapped {
				p.writeAppendLocked(recWrap, 0, "")
			}
			if !p.log.broken {
				p.writeAppendLocked(recAssign, v, host)
			}
		}
	}

	p.mu.Lock()
	p.offset = v
	p.cycle = nextCycle
	p.set(v, host)
	live := len(p.byHost)
	p.mu.Unlock()

	if p.log != nil {
		if needBrokenRewrite && !p.log.broken {
			p.records = live
		}
		p.compactIfNeededLocked(live)
	}
	return u32ToAddr(v)
}

func (p *Pool) hostLocked(v uint32) (string, bool) {
	page := p.byAddr[v>>6]
	if page == nil || page.used&(1<<(v&63)) == 0 {
		return "", false
	}
	return page.names[v&63], true
}

// set maps v to host, evicting the name that held v. Replay can move
// an existing name to another page or repeat the same record.
func (p *Pool) set(v uint32, host string) {
	if old, ok := p.hostLocked(v); ok {
		delete(p.byHost, old)
	}
	if prev, ok := p.byHost[host]; ok {
		page := p.byAddr[prev>>6]
		page.names[prev&63] = ""
		page.used &^= 1 << (prev & 63)
		if page.used == 0 {
			delete(p.byAddr, prev>>6)
		}
	}
	page := p.byAddr[v>>6]
	if page == nil {
		page = new(addressPage)
		p.byAddr[v>>6] = page
	}
	page.names[v&63] = host
	page.used |= 1 << (v & 63)
	p.byHost[host] = v
}

// Flush empties the mapping and starts the cursor over.
func (p *Pool) Flush() error {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	var err error
	if p.log != nil {
		st := fileState{prefix: p.prefix, cursor: p.first - 1}
		if err = p.log.rewrite(st); err != nil {
			p.persistE.Add(1)
		} else {
			p.records = 0
		}
	}
	p.mu.Lock()
	p.byHost, p.byAddr = map[string]uint32{}, map[uint32]*addressPage{}
	p.offset, p.cycle = p.first-1, false
	p.mu.Unlock()
	return err
}

// Snapshot is the pool's whole state: the mappings (in no particular order), the cursor and whether it ever wrapped.
func (p *Pool) Snapshot() (entries []Entry, cursor netip.Addr, cycle bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	entries = make([]Entry, 0, len(p.byHost))
	for h, v := range p.byHost {
		entries = append(entries, Entry{Addr: u32ToAddr(v), Host: h})
	}
	return entries, u32ToAddr(p.offset), p.cycle
}

// Len is the number of mappings.
func (p *Pool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.byHost)
}

// NeedsSync reports whether an assignment has been written since the last
// successful Sync. It stays set on failure so the next save can retry.
func (p *Pool) NeedsSync() bool { return p.dirty.Load() }

// Sync makes what was written durable. A file marked broken (an append failed, so the changes since are only in memory) is
// rewritten whole first: fsyncing it would succeed and still leave those mappings out of the file.
func (p *Pool) Sync() error {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	if p.log == nil {
		return nil
	}
	if p.log.broken {
		p.mu.RLock()
		st := p.snapshotLocked()
		live := len(p.byHost)
		p.mu.RUnlock()
		if err := p.log.rewrite(st); err != nil {
			p.persistE.Add(1)
			return err
		}
		p.records = live
	}
	if err := p.log.f.Sync(); err != nil {
		p.persistE.Add(1)
		p.dirty.Store(true)
		return err
	}
	p.dirty.Store(false)
	return nil
}

// Close makes the state durable and closes the file. The pool keeps answering from memory (a lookup after Close is not
// persisted); nothing in it needs the file to be open.
func (p *Pool) Close() error {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	if p.log == nil {
		return nil
	}
	err := p.log.f.Sync()
	if cerr := p.log.f.Close(); err == nil {
		err = cerr
	}
	p.log = nil
	return err
}

// writeAppendLocked appends one record to the state file. Caller holds persistMu (and does not hold mu).
func (p *Pool) writeAppendLocked(kind byte, v uint32, host string) {
	if p.log == nil {
		return
	}
	if err := p.log.append(kind, v, host); err != nil {
		p.persistE.Add(1)
		return
	}
	if kind == recAssign {
		p.records++
	}
}

// compactIfNeededLocked rewrites the log when the records it holds are mostly superseded (after the cursor wrapped, every new
// name replaces an old one). Caller holds persistMu (or is Open, before the pool is shared) and does not hold mu.
func (p *Pool) compactIfNeededLocked(live int) {
	if p.log == nil || p.records <= 2*live+4096 {
		return
	}
	p.mu.RLock()
	st := p.snapshotLocked()
	live = len(p.byHost)
	p.mu.RUnlock()
	if err := p.log.rewrite(st); err != nil {
		p.persistE.Add(1)
		return
	}
	p.records = live
}

// The caller holds persistMu until rewrite completes (or the pool has not
// yet been published). No writer can modify the map, so the file encoder
// can walk it directly without copying every entry or blocking readers.
func (p *Pool) snapshotLocked() fileState {
	return fileState{
		prefix: p.prefix, assignments: p.byHost, cycle: p.cycle,
		cursor: p.offset, cursorSet: p.offset != p.first-1,
	}
}
