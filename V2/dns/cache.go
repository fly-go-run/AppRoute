package dns

import (
	"container/list"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// cacheKey is one question as the cache and the in-flight table know it. The DNSSEC bits are part of it: an answer to a
// DO query carries signatures a plain one must not be handed, and a CD answer may be one a validating resolver refused.
type cacheKey struct {
	name  string // lower case, fully qualified
	qtype uint16
	class uint16
	do    bool
	cd    bool
}

func keyOf(q *dns.Msg) cacheKey {
	qu := q.Question[0]
	k := cacheKey{name: strings.ToLower(qu.Name), qtype: qu.Qtype, class: qu.Qclass, cd: q.CheckingDisabled}
	if o := q.IsEdns0(); o != nil {
		k.do = o.Do()
	}
	return k
}

// maxTTL bounds how long any answer is kept, whatever its records say: a changed network clears the cache anyway, but a
// very long TTL would also outlive a record that was moved.
const maxTTL = time.Hour

// cache is a bounded LRU of answers. Positive answers live for the smallest TTL of their answer section; NXDOMAIN and
// NODATA for the SOA's negative TTL (RFC 2308: the smaller of the SOA record's own TTL and its MINIMUM field). Failures
// are never stored.
type cache struct {
	mu   sync.Mutex
	max  int
	ll   *list.List // front = most recently used; values are *entry
	byID map[cacheKey]*list.Element
}

type entry struct {
	key     cacheKey
	msg     *dns.Msg // ID 0, no OPT
	stored  time.Time
	expires time.Time
}

func newCache(max int) *cache {
	if max <= 0 {
		max = 4096
	}
	return &cache{max: max, ll: list.New(), byID: map[cacheKey]*list.Element{}}
}

// getRaw returns the immutable cached message and its age in seconds without copying, or nil on miss/expiry.
// Callers must never mutate the returned message.
func (c *cache) getRaw(k cacheKey, now time.Time) (*dns.Msg, uint32) {
	c.mu.Lock()
	el := c.byID[k]
	if el == nil {
		c.mu.Unlock()
		return nil, 0
	}
	e := el.Value.(*entry)
	if !now.Before(e.expires) {
		c.ll.Remove(el)
		delete(c.byID, k)
		c.mu.Unlock()
		return nil, 0
	}
	c.ll.MoveToFront(el)
	msg, age := e.msg, uint32(now.Sub(e.stored)/time.Second)
	c.mu.Unlock()
	return msg, age
}

// get returns a private copy of the answer with every TTL reduced by its age, or nil.
func (c *cache) get(k cacheKey, now time.Time) *dns.Msg {
	msg, age := c.getRaw(k, now)
	if msg == nil {
		return nil
	}
	// The stored message is never modified after it was stored, so the copy can be made outside the lock.
	out := msg.Copy()
	ageTTL(out, age)
	return out
}

func ageTTL(out *dns.Msg, age uint32) {
	if age == 0 {
		return
	}
	for _, section := range [][]dns.RR{out.Answer, out.Ns, out.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Ttl > age {
				h.Ttl -= age
			} else {
				h.Ttl = 1
			}
		}
	}
}

// put stores a private copy of msg when its answer is worth keeping.
func (c *cache) put(k cacheKey, msg *dns.Msg, now time.Time) {
	ttl := cacheTTL(msg)
	if ttl <= 0 {
		return
	}
	e := &entry{key: k, msg: msg.Copy(), stored: now, expires: now.Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.byID[k]; el != nil {
		el.Value = e
		c.ll.MoveToFront(el)
		return
	}
	c.byID[k] = c.ll.PushFront(e)
	for c.ll.Len() > c.max {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.byID, last.Value.(*entry).key)
	}
}

func (c *cache) clear() {
	c.mu.Lock()
	c.ll.Init()
	c.byID = map[cacheKey]*list.Element{}
	c.mu.Unlock()
}

func (c *cache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// cacheTTL is how long an answer may be kept; zero or less means not at all.
func cacheTTL(m *dns.Msg) time.Duration {
	var secs uint32
	switch {
	case m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0:
		secs = minTTL(m.Answer)
	case m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError:
		// No data or no such name: kept only when the server said for how long (the SOA of the zone).
		found := false
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				secs = min(soa.Hdr.Ttl, soa.Minttl)
				found = true
				break
			}
		}
		if !found {
			return 0
		}
	default:
		return 0
	}
	return min(time.Duration(secs)*time.Second, maxTTL)
}

func minTTL(rrs []dns.RR) uint32 {
	t := rrs[0].Header().Ttl
	for _, rr := range rrs[1:] {
		t = min(t, rr.Header().Ttl)
	}
	return t
}
