// Package negcache remembers, for a short while, keys whose lookup found
// nothing, so a caller repeating a key that does not exist (a made-up project
// id, a wrong credential) is answered from memory instead of reaching the
// store each time. It is bounded, so a caller sending many distinct keys
// cannot grow it without limit, and it is kept apart from any cache of keys
// that do exist, so those keys cannot push real entries out.
package negcache

import (
	"sync"
	"time"
)

// Cache is a bounded set of missing keys, each remembered for a fixed TTL. The
// caller passes the current time, so it keeps one clock for both its positive
// and negative entries. A Cache is safe for concurrent use.
type Cache struct {
	ttl time.Duration
	max int

	mu      sync.Mutex
	entries map[string]time.Time
}

// New returns a Cache that remembers a key for ttl and holds at most max keys.
func New(ttl time.Duration, maxKeys int) *Cache {
	return &Cache{ttl: ttl, max: maxKeys, entries: map[string]time.Time{}}
}

// Has reports whether key was recorded missing within the TTL before now.
func (c *Cache) Has(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.entries[key]
	if !ok {
		return false
	}
	if now.Sub(at) > c.ttl {
		delete(c.entries, key)
		return false
	}
	return true
}

// Add records key as missing at now. When the cache is full it first drops
// expired keys, then arbitrary ones, to stay within its bound.
func (c *Cache) Add(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.max {
		c.evictLocked(now)
	}
	c.entries[key] = now
}

// Forget drops key, for when it has just come into existence.
func (c *Cache) Forget(key string) {
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// Len returns the number of keys held, expired or not.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *Cache) evictLocked(now time.Time) {
	for k, at := range c.entries {
		if now.Sub(at) > c.ttl {
			delete(c.entries, k)
		}
	}
	for k := range c.entries {
		if len(c.entries) < c.max {
			return
		}
		delete(c.entries, k)
	}
}
