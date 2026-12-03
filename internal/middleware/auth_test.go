package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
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

// noAuthCode sends a request in no-auth mode from peer, addressed to host,
// with the given extra headers, and returns the status.
func noAuthCode(t *testing.T, peer, host string, headers map[string]string) int {
	t.Helper()
	h := ServiceAuth(AuthPolicy{InsecureNoAuth: true}, nil)(okHandler())
	r := httptest.NewRequest(http.MethodPost, checkPath, nil)
	r.RemoteAddr, r.Host = peer, host
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// TestInsecureNoAuthServesLoopbackOnly: the local-development mode trusts a
// loopback caller and refuses any other, even when the embedder's listener is
// not loopback.
func TestInsecureNoAuthServesLoopbackOnly(t *testing.T) {
	for peer, want := range map[string]int{
		"127.0.0.1:5000":        http.StatusOK,
		"[::1]:5000":            http.StatusOK,
		"[::ffff:127.0.0.1]:80": http.StatusOK,
		"192.0.2.10:5000":       http.StatusUnauthorized,
		"[2001:db8::1]:5000":    http.StatusUnauthorized,
		"not-an-address":        http.StatusUnauthorized,
	} {
		if code := noAuthCode(t, peer, "127.0.0.1:8080", nil); code != want {
			t.Fatalf("peer %q: got %d, want %d", peer, code, want)
		}
	}
}

// TestInsecureNoAuthRefusesForeignHost is the regression for DNS rebinding: a
// page in the developer's browser can point its own name at 127.0.0.1 and
// reach the loopback listener, but its requests still carry its own name as
// Host, so they are refused.
func TestInsecureNoAuthRefusesForeignHost(t *testing.T) {
	for host, want := range map[string]int{
		"localhost:8080":            http.StatusOK,
		"LOCALHOST":                 http.StatusOK,
		"127.0.0.1:8080":            http.StatusOK,
		"[::1]:8080":                http.StatusOK,
		"127.0.0.2":                 http.StatusOK,
		"attacker.example.com":      http.StatusUnauthorized,
		"attacker.example.com:8080": http.StatusUnauthorized,
		"localhost.example.com":     http.StatusUnauthorized,
		"":                          http.StatusUnauthorized,
	} {
		if code := noAuthCode(t, "127.0.0.1:5000", host, nil); code != want {
			t.Fatalf("Host %q: got %d, want %d", host, code, want)
		}
	}
}

// TestInsecureNoAuthRefusesForwardedRequests: behind a proxy on the same
// machine every caller's peer is loopback, so a request a proxy relayed is
// refused, whichever forwarding header it carries.
func TestInsecureNoAuthRefusesForwardedRequests(t *testing.T) {
	for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP"} {
		code := noAuthCode(t, "127.0.0.1:5000", "localhost:8080", map[string]string{header: "for=192.0.2.10"})
		if code != http.StatusUnauthorized {
			t.Fatalf("request with %s: got %d, want %d", header, code, http.StatusUnauthorized)
		}
	}
}

// TestServiceAuthLogsCredentialCounts: startup logs how many flat tokens and
// mapped credentials are configured, and never a token.
func TestServiceAuthLogsCredentialCounts(t *testing.T) {
	const flat, mapped = "flat-token-0123456789abcdef0123", "mapped-token-0123456789abcdef01"
	core, logs := observer.New(zap.InfoLevel)
	ServiceAuth(AuthPolicy{
		Tokens:      []string{flat, "second-flat-token-0123456789abcd"},
		Credentials: []ServiceCredential{{Token: mapped, Name: "acme-backend", ProjectID: "acme"}},
	}, zap.New(core))
	entries := logs.FilterMessage("service_auth_configured").All()
	if len(entries) != 1 {
		t.Fatalf("service_auth_configured logged %d times, want once", len(entries))
	}
	fields := entries[0].ContextMap()
	if fields["flat_service_tokens"] != int64(2) || fields["service_credentials"] != int64(1) {
		t.Fatalf("counts = %v, want 2 flat tokens and 1 credential", fields)
	}
	for _, e := range logs.All() {
		for _, v := range e.ContextMap() {
			if s, ok := v.(string); ok && (strings.Contains(s, flat) || strings.Contains(s, mapped)) {
				t.Fatalf("a token reached the log: %v", e.ContextMap())
			}
		}
	}
}
