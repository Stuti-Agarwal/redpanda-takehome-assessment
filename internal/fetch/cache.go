// Small in-memory TTL cache keyed by URL, safe for concurrent use.
// Avoids refetching an advisory when a CVE is re-triaged minutes later.
// shortcut: per-instance and bounded by entry count; move to a shared cache when running many workers.

package fetch

import (
	"sync"
	"time"

	"cvetriage/internal/cve"
)

// maxEntries bounds memory: each entry holds at most FETCH_MAX_CHARS of text,
// so about 3.7 million characters at the default 7,300. shortcut: the count
// is not measured against the hit rate.
const maxEntries = 512

type entry struct {
	doc     cve.Document
	expires time.Time
}

// ttlCache is shared by every partition's goroutine; mu guards m.
//
// Two goroutines that miss on the same URL at the same moment both fetch it
// and both store it. That is allowed on purpose: the pages are identical, the
// second put overwrites the first, and the cost is one extra GET. Making the
// second caller wait for the first would need per-key locking for no gain in
// correctness.
type ttlCache struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[string]entry
}

func newCache(ttl time.Duration) *ttlCache {
	return &ttlCache{ttl: ttl, m: map[string]entry{}}
}

func (c *ttlCache) get(key string) (cve.Document, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || time.Now().After(e.expires) {
		delete(c.m, key)
		return cve.Document{}, false
	}
	return e.doc, true
}

func (c *ttlCache) put(key string, doc cve.Document) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= maxEntries {
		// Full: drop what has expired, and if nothing has, start over.
		// Losing the cache only costs refetches.
		now := time.Now()
		for k, e := range c.m {
			if now.After(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= maxEntries {
			clear(c.m)
		}
	}
	c.m[key] = entry{doc: doc, expires: time.Now().Add(c.ttl)}
}
