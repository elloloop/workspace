package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"

	"github.com/elloloop/workspace/internal/ratelimit"
)

// callerKeyDigestBytes is how much of a credential's SHA-256 a caller key
// keeps: enough that two credentials never share a budget.
const callerKeyDigestBytes = 16

// Caller key prefixes keep a credential key and an address key disjoint.
const (
	credentialKeyPrefix = "credential:" //nolint:gosec // a key prefix, not a credential
	addressKeyPrefix    = "address:"
)

// callerKey identifies who sent a request, for per-caller budgets: a digest of
// the credential presented, or, with none (no-auth mode), the client address.
// It never holds a token, and is never logged or audited.
func callerKey(token, remoteAddr string) string {
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		return credentialKeyPrefix + hex.EncodeToString(sum[:callerKeyDigestBytes])
	}
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return addressKeyPrefix + ratelimit.AddrKey(ap.Addr())
	}
	return addressKeyPrefix + remoteAddr
}

type callerKeyCtxKey struct{}

// WithCallerKey attaches the per-caller budget key to ctx.
func WithCallerKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, callerKeyCtxKey{}, key)
}

// CallerKeyFrom returns the per-caller budget key ServiceAuth attached, or ""
// for a request that did not come through it.
func CallerKeyFrom(ctx context.Context) string {
	k, _ := ctx.Value(callerKeyCtxKey{}).(string)
	return k
}
