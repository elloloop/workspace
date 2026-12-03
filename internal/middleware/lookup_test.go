package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	storedToken   = "stored-token"
	uncachedToken = "uncached-stored-token" //nolint:gosec // test-only credential
	endedToken    = "ended-token"
	flatToken     = "flat-token"
	hostToken     = "host-credential-token" //nolint:gosec // test-only credential
)

var storedCaller = CallerIdentity{Name: "acme-backend", ProjectID: "acme"}

// minFakeTokenLen is the shortest token fakeLookup reads the store for, as
// the real lookup does for a project credential.
const minFakeTokenLen = 8

// fakeLookup knows storedToken (active, cached), uncachedToken (active, in
// the store only) and endedToken (revoked, cached), fails on "unreadable",
// answers a token shorter than minFakeTokenLen, or one it already found
// unknown (its negative cache), as unknown without a store read, and counts
// its store reads.
type fakeLookup struct {
	calls   int
	unknown map[string]bool
}

func (f *fakeLookup) lookup(_ context.Context, token string, cacheOnly bool) (CredentialLookupResult, error) {
	switch {
	case f.unknown[token]:
		return CredentialLookupResult{Status: CredentialUnknown}, nil
	case token == storedToken:
		return CredentialLookupResult{Caller: storedCaller, Status: CredentialActive}, nil
	case token == endedToken:
		return CredentialLookupResult{Status: CredentialEnded}, nil
	case len(token) < minFakeTokenLen:
		return CredentialLookupResult{Status: CredentialUnknown}, nil
	case cacheOnly:
		return CredentialLookupResult{Status: CredentialUnresolved}, nil
	}
	f.calls++
	switch token {
	case uncachedToken:
		return CredentialLookupResult{Caller: storedCaller, Status: CredentialActive, ReadStore: true}, nil
	case "unreadable":
		return CredentialLookupResult{ReadStore: true}, errors.New("store down")
	default:
		if f.unknown == nil {
			f.unknown = map[string]bool{}
		}
		f.unknown[token] = true
		return CredentialLookupResult{Status: CredentialUnknown, ReadStore: true}, nil
	}
}

// TestServiceAuthStoredCredentialLookup: a stored credential carries its
// identity, the host's tokens still work when the store does not know them,
// an unknown token is refused, and a lookup that cannot tell fails closed.
func TestServiceAuthStoredCredentialLookup(t *testing.T) {
	f := &fakeLookup{}
	mw := ServiceAuth(AuthPolicy{Tokens: []string{flatToken}, Lookup: f.lookup}, nil)
	if code, c := captureCaller(t, mw, storedToken); code != http.StatusOK || c != storedCaller {
		t.Fatalf("stored credential: code=%d caller=%+v", code, c)
	}
	if code, c := captureCaller(t, mw, flatToken); code != http.StatusOK || c != (CallerIdentity{}) {
		t.Fatalf("flat token: code=%d caller=%+v", code, c)
	}
	if code, _ := captureCaller(t, mw, "unknown"); code != http.StatusUnauthorized {
		t.Fatalf("unknown token: code=%d, want 401", code)
	}
	if code, _ := captureCaller(t, mw, "unreadable"); code != http.StatusServiceUnavailable {
		t.Fatalf("unreadable store: code=%d, want 503", code)
	}
	calls := f.calls
	if code, _ := captureCaller(t, mw, ""); code != http.StatusUnauthorized || f.calls != calls {
		t.Fatalf("no token: code=%d, lookups=%d; want 401 with no lookup", code, f.calls-calls)
	}
}

// TestStoredCredentialWinsOverHostTokens is the regression for a project's
// token that is also listed as a host token: the host token used to be
// checked first, so the project's caller became a host caller and revoking
// its credential changed nothing. The stored credential now decides, and an
// ended one is refused even though configuration also lists the token.
func TestStoredCredentialWinsOverHostTokens(t *testing.T) {
	f := &fakeLookup{}
	mw := ServiceAuth(AuthPolicy{
		Tokens:      []string{storedToken, endedToken},
		Credentials: []ServiceCredential{{Token: storedToken, Name: "ops"}, {Token: endedToken, Name: "ops-old"}},
		Lookup:      f.lookup,
	}, nil)
	if code, c := captureCaller(t, mw, storedToken); code != http.StatusOK || c != storedCaller {
		t.Fatalf("a stored token also listed as a host token: code=%d caller=%+v; want the project's caller", code, c)
	}
	if code, _ := captureCaller(t, mw, endedToken); code != http.StatusUnauthorized {
		t.Fatalf("a revoked token also listed as a host token: code=%d, want 401", code)
	}
}

// TestServiceAuthSetsCallerKey: every request let through carries a budget
// key that tells callers apart without holding a token, and in no-auth mode
// one keyed by the client address.
func TestServiceAuthSetsCallerKey(t *testing.T) {
	keyFor := func(mw func(http.Handler) http.Handler, token, peer, host string) string {
		var key string
		h := mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { key = CallerKeyFrom(r.Context()) }))
		r := httptest.NewRequest(http.MethodPost, checkPath, nil)
		r.RemoteAddr, r.Host = peer, host
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		return key
	}
	authed := ServiceAuth(AuthPolicy{Tokens: []string{flatToken, hostToken}}, nil)
	a := keyFor(authed, flatToken, "192.0.2.1:1", "example.com")
	b := keyFor(authed, hostToken, "192.0.2.1:1", "example.com")
	if a == "" || b == "" || a == b {
		t.Fatalf("credential keys %q and %q: want two distinct keys", a, b)
	}
	if a != keyFor(authed, flatToken, "198.51.100.9:2", "example.com") {
		t.Fatal("one credential got a different key from another address")
	}
	for _, k := range []string{a, b} {
		if strings.Contains(k, flatToken) || strings.Contains(k, hostToken) {
			t.Fatalf("caller key %q holds a token", k)
		}
	}
	noAuth := ServiceAuth(AuthPolicy{InsecureNoAuth: true}, nil)
	if got := keyFor(noAuth, "", "[::1]:5000", "localhost"); got != "address:::/64" {
		t.Fatalf("no-auth key = %q, want the /64 of the loopback peer", got)
	}
}

// TestLogSamplerHoldsBackBursts: a burst of failures within one interval logs
// once, and the next line reports how many were held back.
func TestLogSamplerHoldsBackBursts(t *testing.T) {
	s := &logSampler{interval: time.Second}
	start := time.Unix(0, 0)
	if ok, held := s.allow(start); !ok || held != 0 {
		t.Fatalf("first failure: allow=%v held=%d", ok, held)
	}
	for i := range 5 {
		if ok, _ := s.allow(start.Add(time.Duration(i+1) * time.Millisecond)); ok {
			t.Fatalf("failure %d within the interval was logged", i)
		}
	}
	if ok, held := s.allow(start.Add(time.Second)); !ok || held != 5 {
		t.Fatalf("after the interval: allow=%v held=%d, want true and 5", ok, held)
	}
}

// TestUnknownTokensHaveAPerClientLookupBudget is the regression for random
// bearer tokens: each one of 32 or more characters cost a store lookup,
// without limit. A client's unknown tokens now spend a budget; past it a
// token the cache cannot resolve gets 429 with Retry-After (it may be a valid
// credential not cached here) and a token known to be unknown or revoked gets
// 401, both without a store lookup. The budget never refuses a token that
// authenticates from the configuration or the cache: an earlier version
// refused every request from an exhausted address before reading its token,
// so one client's failures locked out every valid caller sharing its address
// (all of them, behind a proxy with no trusted CIDRs).
func TestUnknownTokensHaveAPerClientLookupBudget(t *testing.T) {
	const budget = 3
	f := &fakeLookup{}
	mw := ServiceAuth(AuthPolicy{
		Tokens: []string{flatToken}, Credentials: []ServiceCredential{{Token: hostToken, Name: "ops"}},
		Lookup: f.lookup, RefusedPerMinute: budget,
	}, nil)
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	send := func(peer, token string) int {
		r := httptest.NewRequest(http.MethodPost, checkPath, nil)
		r.RemoteAddr = peer
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const shared, other = "203.0.113.7:1000", "198.51.100.2:1000"
	for i := range 2 * budget {
		if code := send(shared, flatToken); code != http.StatusOK {
			t.Fatalf("authenticated request %d = %d; it must not spend the budget", i, code)
		}
	}
	for i := range budget {
		calls := f.calls
		if code := send(shared, strings.Repeat("r", 40)+string(rune('a'+i))); code != http.StatusUnauthorized || f.calls != calls+1 {
			t.Fatalf("unknown token %d: code=%d lookups=%d; want 401 after one lookup", i, code, f.calls-calls)
		}
	}
	calls := f.calls
	if code := send(shared, strings.Repeat("r", 40)+"a"); code != http.StatusUnauthorized || f.calls != calls {
		t.Fatalf("a known-unknown token past the budget: code=%d lookups=%d; want 401 with no lookup", code, f.calls-calls)
	}
	if code := send(shared, strings.Repeat("z", 40)); code != http.StatusTooManyRequests || f.calls != calls {
		t.Fatalf("a new token past the budget: code=%d lookups=%d; want 429 with no lookup", code, f.calls-calls)
	}
	// Valid tokens from the exhausted address still pass.
	for name, token := range map[string]string{"flat token": flatToken, "host credential": hostToken, "cached project credential": storedToken} {
		if code := send(shared, token); code != http.StatusOK {
			t.Fatalf("%s from an exhausted address = %d, want 200", name, code)
		}
	}
	if code := send(shared, endedToken); code != http.StatusUnauthorized {
		t.Fatalf("revoked token from an exhausted address = %d, want 401", code)
	}
	// A project credential this replica has not cached waits for the budget,
	// told to retry rather than that it is invalid.
	calls = f.calls
	r := httptest.NewRequest(http.MethodPost, checkPath, nil)
	r.RemoteAddr = shared
	r.Header.Set("Authorization", "Bearer "+uncachedToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "20" || f.calls != calls {
		t.Fatalf("uncached project credential from an exhausted address: code=%d Retry-After=%q lookups=%d; want 429, 20, no lookup",
			w.Code, w.Header().Get("Retry-After"), f.calls-calls)
	}
	if code := send(other, uncachedToken); code != http.StatusOK {
		t.Fatalf("the same credential from another address = %d, want 200", code)
	}
}

// TestRefusedTokensReadTheSame: a missing, unknown, revoked or expired token
// gets the same 401 body, so a caller cannot tell which tokens a project held.
func TestRefusedTokensReadTheSame(t *testing.T) {
	f := &fakeLookup{}
	h := ServiceAuth(AuthPolicy{Tokens: []string{flatToken}, Lookup: f.lookup}, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	bodies := map[string]bool{}
	for _, token := range []string{"", "unknown-token", endedToken} {
		r := httptest.NewRequest(http.MethodPost, checkPath, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("token %q = %d, want 401", token, w.Code)
		}
		bodies[w.Body.String()] = true
	}
	if len(bodies) != 1 {
		t.Fatalf("refused tokens got %d different bodies, want one: %v", len(bodies), bodies)
	}
}

// TestOnlyStoreReadsSpendTheBudget: a token the lookup answers without
// reading the store (too short to be a credential, or cached) costs nothing,
// so it never spends the address's budget.
func TestOnlyStoreReadsSpendTheBudget(t *testing.T) {
	const budget = 2
	f := &fakeLookup{}
	h := ServiceAuth(AuthPolicy{Lookup: f.lookup, RefusedPerMinute: budget}, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	send := func(token string) int {
		r := httptest.NewRequest(http.MethodPost, checkPath, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := range 10 * budget {
		if code := send("short"); code != http.StatusUnauthorized {
			t.Fatalf("short token %d = %d, want 401", i, code)
		}
		if code := send(endedToken); code != http.StatusUnauthorized {
			t.Fatalf("cached revoked token %d = %d, want 401", i, code)
		}
	}
	for i := range budget {
		calls := f.calls
		if code := send(strings.Repeat("u", 40) + string(rune('a'+i))); code != http.StatusUnauthorized || f.calls != calls+1 {
			t.Fatalf("unknown token %d after free refusals: code=%d lookups=%d; want 401 after a lookup (budget unspent)", i, code, f.calls-calls)
		}
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	for perMinute, want := range map[int]string{60: "1", 3: "20", 7: "9", 120: "1", 0: "1"} {
		if got := retryAfterSeconds(perMinute); got != want {
			t.Fatalf("retryAfterSeconds(%d) = %q, want %q", perMinute, got, want)
		}
	}
}
