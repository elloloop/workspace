package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const checkPath = "/workspace.v1.AuthzService/Check"

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
}

func do(t *testing.T, h http.Handler, method, path, authz string) int {
	t.Helper()
	return doFrom(t, h, method, path, authz, "")
}

// doFrom sends a request from peer (empty keeps httptest's default, a
// non-loopback documentation address).
func doFrom(t *testing.T, h http.Handler, method, path, authz, peer string) int {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	if authz != "" {
		r.Header.Set("Authorization", authz)
	}
	if peer != "" {
		r.RemoteAddr = peer
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestServiceAuthEnforced(t *testing.T) {
	h := ServiceAuth(AuthPolicy{Tokens: []string{"secret-a", "secret-b"}}, nil)(okHandler())

	if code := do(t, h, http.MethodPost, checkPath, "Bearer secret-a"); code != http.StatusOK {
		t.Fatalf("valid token a: got %d", code)
	}
	if code := do(t, h, http.MethodPost, checkPath, "Bearer secret-b"); code != http.StatusOK {
		t.Fatalf("valid token b: got %d", code)
	}
	if code := do(t, h, http.MethodPost, checkPath, "Bearer wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", code)
	}
	if code := do(t, h, http.MethodPost, checkPath, ""); code != http.StatusUnauthorized {
		t.Fatalf("no token: got %d, want 401", code)
	}
}

// TestServiceAuthBypassesOnlyInfra: health and metrics bypass the check. A
// preflight does not: there is no CORS, so an OPTIONS request is an
// unauthenticated request like any other.
func TestServiceAuthBypassesOnlyInfra(t *testing.T) {
	h := ServiceAuth(AuthPolicy{Tokens: []string{"secret"}}, nil)(okHandler())

	for _, p := range []string{"/healthz", "/readyz", "/metrics"} {
		if code := do(t, h, http.MethodGet, p, ""); code != http.StatusOK {
			t.Fatalf("infra path %s should bypass auth: got %d", p, code)
		}
	}
	if code := do(t, h, http.MethodOptions, checkPath, ""); code != http.StatusUnauthorized {
		t.Fatalf("an unauthenticated OPTIONS request must be refused: got %d", code)
	}
}

// TestServiceAuthRefusesAllWithNoCredentials is the regression for the
// accidental open service: with no credential configured, auth used to be off
// and every caller trusted. Without the explicit no-auth mode, every RPC is now
// refused.
func TestServiceAuthRefusesAllWithNoCredentials(t *testing.T) {
	h := ServiceAuth(AuthPolicy{}, nil)(okHandler())
	for _, peer := range []string{"", "127.0.0.1:5000"} {
		if code := doFrom(t, h, http.MethodPost, checkPath, "", peer); code != http.StatusUnauthorized {
			t.Fatalf("no credentials configured, peer %q: got %d, want 401", peer, code)
		}
	}
	if code := do(t, h, http.MethodGet, "/healthz", ""); code != http.StatusOK {
		t.Fatalf("health must still answer: got %d", code)
	}
}

// TestInsecureNoAuthServesLoopbackOnly: the local-development mode trusts a
// loopback caller and refuses any other, even when the embedder's listener is
// not loopback.
func TestInsecureNoAuthServesLoopbackOnly(t *testing.T) {
	h := ServiceAuth(AuthPolicy{InsecureNoAuth: true}, nil)(okHandler())
	for peer, want := range map[string]int{
		"127.0.0.1:5000":        http.StatusOK,
		"[::1]:5000":            http.StatusOK,
		"[::ffff:127.0.0.1]:80": http.StatusOK,
		"192.0.2.10:5000":       http.StatusUnauthorized,
		"[2001:db8::1]:5000":    http.StatusUnauthorized,
		"not-an-address":        http.StatusUnauthorized,
	} {
		if code := doFrom(t, h, http.MethodPost, checkPath, "", peer); code != want {
			t.Fatalf("peer %q: got %d, want %d", peer, code, want)
		}
	}
}
