package negcache

import (
	"strconv"
	"testing"
	"time"
)

func TestCacheRemembersForTTL(t *testing.T) {
	const ttl = time.Minute
	c := New(ttl, 4)
	start := time.Unix(0, 0)
	if c.Has("ghost", start) {
		t.Fatal("an unrecorded key is reported missing")
	}
	c.Add("ghost", start)
	if !c.Has("ghost", start.Add(ttl)) {
		t.Fatal("a key recorded within the TTL is not remembered")
	}
	if c.Has("ghost", start.Add(ttl+time.Second)) {
		t.Fatal("a key past its TTL is still remembered")
	}
	if c.Len() != 0 {
		t.Fatalf("an expired key is kept after Has: %d keys", c.Len())
	}
}

func TestCacheForget(t *testing.T) {
	c := New(time.Minute, 4)
	now := time.Unix(0, 0)
	c.Add("acme", now)
	c.Forget("acme")
	if c.Has("acme", now) {
		t.Fatal("a forgotten key is still reported missing")
	}
}

// TestCacheIsBounded: however many distinct keys a caller sends, the cache
// holds at most its bound, preferring to drop expired keys.
func TestCacheIsBounded(t *testing.T) {
	const maxKeys = 8
	c := New(time.Minute, maxKeys)
	now := time.Unix(0, 0)
	for i := range 1000 {
		c.Add("k"+strconv.Itoa(i), now)
	}
	if n := c.Len(); n > maxKeys {
		t.Fatalf("cache grew to %d keys, want <= %d", n, maxKeys)
	}

	later := now.Add(2 * time.Minute)
	c.Add("fresh", later)
	if n := c.Len(); n != 1 {
		t.Fatalf("adding to a full cache of expired keys left %d keys, want 1", n)
	}
}
