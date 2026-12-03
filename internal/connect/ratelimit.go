package connect

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/workspace/internal/middleware"
)

// rateLimiter is a goroutine-safe, per-key token-bucket limiter. Each key gets
// a bucket of `capacity` tokens that refills at `refill` tokens/second; one
// token is consumed per allowed request. It is used to throttle online
// brute-force against the admin secret. A nil *rateLimiter allows everything
// (the limiter is disabled).
type rateLimiter struct {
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

// newRateLimiter builds a limiter allowing up to perMinute requests per key
// (burst = perMinute). A non-positive perMinute returns nil (disabled). now is
// injectable for deterministic tests; nil uses time.Now.
func newRateLimiter(perMinute int, now func() time.Time) *rateLimiter {
	if perMinute <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{
		capacity: float64(perMinute),
		refill:   float64(perMinute) / 60.0,
		now:      now,
		buckets:  map[string]*tokenBucket{},
	}
}

// allow consumes a token for key, returning false when the bucket is empty. A
// nil limiter always allows.
func (r *rateLimiter) allow(key string) bool {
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

// available reports whether key has a token left, without spending it or
// creating a bucket. A nil limiter always has one.
func (r *rateLimiter) available(key string) bool {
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
func (r *rateLimiter) refillLocked(b *tokenBucket, now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(r.capacity, b.tokens+elapsed*r.refill)
		b.last = now
	}
}

// pruneLocked drops buckets idle long enough to have fully refilled (which are
// indistinguishable from a fresh bucket), bounding memory. The caller holds mu.
func (r *rateLimiter) pruneLocked(now time.Time) {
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

// forwardedForHeader carries the client address chain a proxy appends to.
const forwardedForHeader = "X-Forwarded-For"

// callerKey identifies the request source for rate limiting. It is the peer
// address unless the peer is a trusted proxy; then it is the nearest
// X-Forwarded-For hop, read from the right, that is not itself a trusted
// proxy. Hops a client wrote sit to the left of the ones the trusted proxies
// appended, so a client cannot choose its own key by sending the header. An
// unparseable hop stops the walk at the last trusted address.
func callerKey(req connect.AnyRequest, trusted []netip.Prefix) string {
	return clientKey(req.Peer().Addr, req.Header().Values(forwardedForHeader), trusted)
}

// clientKey is callerKey over the raw peer address and X-Forwarded-For lines.
func clientKey(peerAddress string, forwarded []string, trusted []netip.Prefix) string {
	peer := peerAddr(peerAddress)
	if !peer.IsValid() {
		return peerAddress
	}
	key := peer
	if !isTrustedProxy(key, trusted) {
		return middleware.AddrKey(key)
	}
	hops := forwardedHops(forwarded)
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(hops[i])
		if err != nil {
			break
		}
		key = hop.Unmap()
		if !isTrustedProxy(key, trusted) {
			break
		}
	}
	return middleware.AddrKey(key)
}

// peerAddr parses the connection's remote address, with or without a port.
func peerAddr(addr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

func isTrustedProxy(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedHops flattens every X-Forwarded-For header line into one ordered,
// trimmed list of hops, leftmost first.
func forwardedHops(values []string) []string {
	var hops []string
	for _, v := range values {
		for _, h := range strings.Split(v, ",") {
			hops = append(hops, strings.TrimSpace(h))
		}
	}
	return hops
}
