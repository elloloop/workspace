// Package ratelimit holds the per-key token-bucket limiter and the client
// keying every rate limit in this service uses.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a goroutine-safe, per-key token-bucket limiter. Each key gets
// a bucket of `capacity` tokens that refills at `refill` tokens/second; one
// token is consumed per allowed request. A nil *Limiter allows everything
// (the limiter is disabled).
type Limiter struct {
	capacity float64
	refill   float64 // tokens per second
	now      func() time.Time

	mu        sync.Mutex
	buckets   map[string]*tokenBucket
	lastPrune time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// New builds a limiter allowing up to perMinute requests per key
// (burst = perMinute). A non-positive perMinute returns nil (disabled). now is
// injectable for deterministic tests; nil uses time.Now.
func New(perMinute int, now func() time.Time) *Limiter {
	if perMinute <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		capacity: float64(perMinute),
		refill:   float64(perMinute) / 60.0,
		now:      now,
		buckets:  map[string]*tokenBucket{},
	}
}

// Allow consumes a token for key, returning false when the bucket is empty. A
// nil limiter always allows.
func (r *Limiter) Allow(key string) bool {
	if r == nil {
		return true
	}
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)

	b := r.buckets[key]
	if b == nil {
		b = &tokenBucket{tokens: r.capacity, last: now}
		r.buckets[key] = b
	}
	r.refillLocked(b, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Available reports whether key has a token left, without spending it or
// creating a bucket. A nil limiter always has one.
func (r *Limiter) Available(key string) bool {
	if r == nil {
		return true
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.buckets[key]
	if b == nil {
		return true
	}
	r.refillLocked(b, now)
	return b.tokens >= 1
}

// refillLocked adds the tokens b earned since it was last touched. The caller
// holds mu.
func (r *Limiter) refillLocked(b *tokenBucket, now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(r.capacity, b.tokens+elapsed*r.refill)
		b.last = now
	}
}

// pruneLocked drops buckets idle long enough to have fully refilled (which are
// indistinguishable from a fresh bucket), bounding memory. The caller holds mu.
func (r *Limiter) pruneLocked(now time.Time) {
	if now.Sub(r.lastPrune) < time.Minute {
		return
	}
	r.lastPrune = now
	for k, b := range r.buckets {
		if now.Sub(b.last) > 2*time.Minute {
			delete(r.buckets, k)
		}
	}
}

// Len reports how many keys hold a bucket.
func (r *Limiter) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buckets)
}
