package app

import (
	"context"
	"strings"
	"testing"

	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
)

// TestStoredCredentialLookupReportsStoreReads: the lookup reports a store read
// only when it made one, so the per-address budget is spent only on real
// store work: never on a token too short to be a credential, nor on one the
// cache already knows. Asked for the cache alone, it never reads the store.
func TestStoredCredentialLookupReportsStoreReads(t *testing.T) {
	ctx := context.Background()
	lookup := storedCredentialLookup(service.New(memory.New(), nil, nil))
	unknown := strings.Repeat("u", service.MinCredentialTokenLen)
	cases := []struct {
		name      string
		token     string
		cacheOnly bool
		status    middleware.CredentialStatus
		readStore bool
	}{
		{"too short to be a credential", "short", false, middleware.CredentialUnknown, false},
		{"too short, cache only", "short", true, middleware.CredentialUnknown, false},
		{"new to the cache, cache only", unknown, true, middleware.CredentialUnresolved, false},
		{"new to the cache", unknown, false, middleware.CredentialUnknown, true},
		{"now known to be unknown", unknown, false, middleware.CredentialUnknown, false},
	}
	for _, tc := range cases {
		got, err := lookup(ctx, tc.token, tc.cacheOnly)
		if err != nil || got.Status != tc.status || got.ReadStore != tc.readStore {
			t.Fatalf("%s: %+v, %v; want status %v, read store %v", tc.name, got, err, tc.status, tc.readStore)
		}
	}
}
