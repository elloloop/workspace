package middleware

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	"github.com/elloloop/workspace/internal/ratelimit"
)

// AuthPolicy is what ServiceAuth accepts.
type AuthPolicy struct {
	// Tokens are the host's flat service tokens. A caller presenting one is a
	// host caller with no name.
	Tokens []string
	// Credentials map a token to a named caller, optionally pinned to a project.
	Credentials []ServiceCredential
	// InsecureNoAuth trusts every loopback caller as the host, with no
	// credential. Local development only: a caller from any other address, a
	// request whose Host is not loopback (a browser page rebinding its own
	// name to 127.0.0.1), and a request carrying forwarding headers (a proxy
	// on the same machine, which would make every caller look like loopback)
	// are refused. The configuration layer refuses the mode unless the
	// listener is loopback and no credential is configured.
	InsecureNoAuth bool
	// Lookup resolves a presented token against the projects' stored
	// credentials. It runs before Tokens and Credentials: a token a project
	// holds, active or ended, is that project's and never a host token. Nil
	// means only Tokens and Credentials authenticate.
	Lookup CredentialLookup
	// RefusedPerMinute caps, per client address (ratelimit.ClientKey), the
	// store lookups for tokens that turn out unknown. Past it, a token from
	// that address that the configuration and the cache cannot resolve is
	// refused without a store lookup, so random tokens cannot reach the store
	// without limit. It never refuses a token that authenticates from the
	// configuration or the cache, so a flood from one address does not lock
	// out the host's tokens or a recently seen project credential there.
	// Non-positive disables it.
	RefusedPerMinute int
	// TrustedProxies are the proxies whose X-Forwarded-For names the client
	// for RefusedPerMinute. With none, every caller behind a proxy shares the
	// proxy's budget.
	TrustedProxies []netip.Prefix
	// TracerProvider builds per-request spans when non-nil.
	TracerProvider trace.TracerProvider
	// TrustedTraceCallers names verified service credentials allowed to join traces.
	TrustedTraceCallers []string
	// TrustAllTraceCallers joins every caller's valid inbound traceparent when true.
	TrustAllTraceCallers bool
}

// CredentialStatus is what Lookup found for a presented token.
type CredentialStatus int

const (
	// CredentialUnknown: no stored credential has the token, so the host's
	// Tokens and Credentials are tried next.
	CredentialUnknown CredentialStatus = iota
	// CredentialActive: the token authenticates as the returned caller.
	CredentialActive
	// CredentialEnded: a stored credential has the token but was revoked or
	// has expired. The request is refused.
	CredentialEnded
	// CredentialUnresolved: asked to answer from its cache alone, the lookup
	// could not tell. The token may be valid, so the request is refused as
	// over budget (429), not as unauthenticated.
	CredentialUnresolved
)

// CredentialLookupResult is what a CredentialLookup found.
type CredentialLookupResult struct {
	// Caller is the identity of an active credential.
	Caller CallerIdentity
	Status CredentialStatus
	// ReadStore reports whether the lookup read the store, the cost the
	// per-address budget bounds. A cache answer, or a token too short to be
	// a credential, reads nothing.
	ReadStore bool
}

// CredentialLookup resolves a presented token to a caller. With cacheOnly it
// must not read the store, and answers CredentialUnresolved when its cache
// cannot tell. err means it could not tell, and the request is refused.
type CredentialLookup func(ctx context.Context, token string, cacheOnly bool) (CredentialLookupResult, error)

// invalidCredentials is the one 401 body: a missing, unknown, revoked or
// expired token all read the same, so a caller cannot tell which tokens a
// project ever held.
const invalidCredentials = "invalid service credentials"

// lookupFailureLogInterval bounds how often a failing credential store is
// logged: one line per interval, with the count held back.
const lookupFailureLogInterval = 10 * time.Second

// ServiceAuth authenticates the CALLING SERVICE, not an end user. This is an
// internal service: trusted product backends present a service credential as
// `Authorization: Bearer <token>`; the end user is passed as data in the
// request body (acting_user_id / subject_user_id), Zanzibar style. End-user
// authentication happens at the product edge, before this service is called.
//
// Authentication is always required, except in the explicit local-development
// mode (AuthPolicy.InsecureNoAuth). With no credential configured every RPC is
// refused, and a warning is logged at construction. Infrastructure routes
// (health, metrics) bypass the check. There is no CORS: browsers do not call
// this service, so a preflight is an unauthenticated request like any other.
//
// A presented token is looked up in this order, and the first that knows it
// decides: the projects' stored credentials (Lookup), where an ended one is
// refused outright; then a Credentials entry, which carries a named
// CallerIdentity (with an optional project pin); then a flat token, which
// authenticates with an anonymous identity. Configuration may not list one
// token in more than one place (config.ValidateAuth refuses it). Every request
// let through also carries its per-caller budget key (CallerKeyFrom).
func ServiceAuth(p AuthPolicy, logger *zap.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = zap.NewNop()
	}
	tokens := nonEmpty(p.Tokens)
	creds := p.Credentials
	switch {
	case p.InsecureNoAuth:
		logger.Warn("service_auth_disabled",
			zap.String("reason", "GATEWAY_INSECURE_NO_AUTH is set"),
			zap.String("impact", "every loopback caller is trusted as the host; other callers are refused"),
			zap.String("never", "put a proxy in front of this mode: forwarded requests are refused"))
	case len(tokens) == 0 && len(creds) == 0 && p.Lookup == nil:
		logger.Warn("service_auth_no_credentials",
			zap.String("impact", "every RPC is refused until a service credential is configured"))
	default:
		// Counts only, never a token: an operator can see at a glance whether
		// flat host tokens are still configured.
		logger.Info("service_auth_configured",
			zap.Int("flat_service_tokens", len(tokens)),
			zap.Int("service_credentials", len(creds)),
			zap.Bool("stored_project_credentials", p.Lookup != nil))
	}
	failures := &logSampler{interval: lookupFailureLogInterval}
	refused := ratelimit.New(p.RefusedPerMinute, nil)
	retryAfter := retryAfterSeconds(p.RefusedPerMinute)
	trustedSet := TrustedCallerSet(p.TrustedTraceCallers)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsInfraPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			start := time.Now()
			requestID := ExtractOrNewRequestID(r)
			outcome := &RequestOutcome{}
			sw := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}

			var (
				reqCtx        = withRequestOutcome(r.Context(), outcome)
				reqSpan       trace.Span
				caller        CallerIdentity
				callerTraceID string
			)
			defer func() {
				if rec := recover(); rec != nil {
					SetFault(reqCtx, "internal", errPanicRecovered(rec))
					if sw.statusCode == http.StatusOK {
						http.Error(sw, "internal error", http.StatusInternalServerError)
					}
				}
				emitRequestTelemetry(reqCtx, logger, reqSpan, r, outcome, caller, requestID, callerTraceID, sw.statusCode, time.Since(start))
			}()

			serve := func(c CallerIdentity, token string) {
				caller = c
				reqCtx, reqSpan, callerTraceID = startRequestSpan(reqCtx, p.TracerProvider, r, c, trustedSet, p.TrustAllTraceCallers, requestID)
				reqCtx = WithCallerKey(WithCaller(reqCtx, c), callerKey(token, r.RemoteAddr))
				next.ServeHTTP(sw, r.WithContext(reqCtx))
			}
			refuse := func(httpStatus int, resultCode, reasonCode, body string) {
				reqCtx, reqSpan, callerTraceID = startRequestSpan(reqCtx, p.TracerProvider, r, CallerIdentity{}, trustedSet, p.TrustAllTraceCallers, requestID)
				SetRefusal(reqCtx, resultCode, reasonCode)
				http.Error(sw, body, httpStatus)
			}
			if p.InsecureNoAuth {
				if reason := refuseNoAuth(r); reason != "" {
					refuse(http.StatusUnauthorized, "unauthenticated", "no_auth_policy_refused", reason)
					return
				}
				serve(CallerIdentity{}, "")
				return
			}
			// Bare 401: Connect maps it to CodeUnauthenticated for the client.
			unauthorized := func(reasonCode string) {
				refuse(http.StatusUnauthorized, "unauthenticated", reasonCode, invalidCredentials)
			}
			presented := bearerToken(r.Header.Get("Authorization"))
			if presented == "" {
				unauthorized("missing_credentials")
				return
			}
			configured, isConfigured := configuredCaller(presented, creds, tokens)
			if p.Lookup == nil {
				if isConfigured {
					serve(configured, presented)
					return
				}
				unauthorized("invalid_credentials")
				return
			}
			// A configured token is still looked up (a project's stored
			// credential wins over it), but never spends or waits on the
			// budget: the host's few tokens cost one store read per TTL.
			client := ratelimit.ClientKey(r.RemoteAddr, r.Header.Values(ratelimit.ForwardedForHeader), p.TrustedProxies)
			cacheOnly := !isConfigured && !refused.Available(client)
			found, err := p.Lookup(reqCtx, presented, cacheOnly)
			if err != nil {
				// Fail closed: an unreadable store authenticates no one.
				if ok, held := failures.allow(time.Now()); ok {
					logger.Error("service_auth_lookup_failed", zap.Error(err), zap.Int("suppressed", held))
				}
				reqCtx, reqSpan, callerTraceID = startRequestSpan(reqCtx, p.TracerProvider, r, CallerIdentity{}, trustedSet, p.TrustAllTraceCallers, requestID)
				SetFault(reqCtx, "unavailable", err)
				http.Error(sw, "credential store unavailable", http.StatusServiceUnavailable)
				return
			}
			switch {
			case found.Status == CredentialActive:
				serve(found.Caller, presented)
			case found.Status == CredentialEnded:
				unauthorized("credential_ended")
			case found.Status == CredentialUnresolved:
				// Possibly a valid credential this replica has not cached:
				// over budget, not unauthenticated, so the caller retries.
				sw.Header().Set("Retry-After", retryAfter)
				refuse(http.StatusTooManyRequests, "resource_exhausted", "credential_refusal_budget", "too many unknown service credentials from this address")
			case isConfigured:
				serve(configured, presented)
			default:
				if found.ReadStore {
					// The token cost a store lookup and was unknown.
					refused.Allow(client)
				}
				unauthorized("invalid_credentials")
			}
		})
	}
}

func errPanicRecovered(v any) error {
	return panicRecoveredError{v: v}
}

type panicRecoveredError struct{ v any }

func (e panicRecoveredError) Error() string {
	return sanitizeLogValue(strconv.Quote(strings.TrimSpace(
		strings.ReplaceAll(strings.TrimSpace(strings.TrimPrefix(
			// Avoid printing arbitrary raw objects on stdout/logs cleanly.
			func() string {
				if err, ok := e.v.(error); ok {
					return err.Error()
				}
				return "panic recovered"
			}(), "")), "\n", " "))))
}

// forwardingHeaders mark a request relayed by a proxy. Behind one, the peer
// address is the proxy's, so in no-auth mode every caller would look like a
// loopback caller.
var forwardingHeaders = []string{"Forwarded", "X-Real-Ip"}

// forwardedHeaderPrefix covers the X-Forwarded-For/-Host/-Proto family.
const forwardedHeaderPrefix = "X-Forwarded-"

// localhostName is the one host name accepted as loopback.
const localhostName = "localhost"

// refuseNoAuth reports why insecure no-auth mode must refuse r, or "" to
// serve it: the peer is not loopback, a proxy relayed it, or its Host names
// something other than this machine's loopback.
func refuseNoAuth(r *http.Request) string {
	switch {
	case !isLoopbackPeer(r.RemoteAddr):
		return "insecure no-auth mode serves loopback callers only"
	case isForwarded(r.Header):
		return "insecure no-auth mode refuses forwarded requests; never put a proxy in front of it"
	case !isLoopbackHost(r.Host):
		return "insecure no-auth mode serves requests for localhost or a loopback address only"
	}
	return ""
}

func isForwarded(h http.Header) bool {
	for _, name := range forwardingHeaders {
		if _, ok := h[name]; ok {
			return true
		}
	}
	for name := range h {
		if strings.HasPrefix(name, forwardedHeaderPrefix) {
			return true
		}
	}
	return false
}

// isLoopbackHost reports whether a Host header, with or without a port, names
// localhost or a loopback address.
func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, localhostName) {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// isLoopbackPeer reports whether a request's peer address is a loopback
// address. An address that does not parse is not loopback.
func isLoopbackPeer(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

// retryAfterSeconds is the Retry-After for an address over its budget: the
// whole seconds one unit of a perMinute budget takes to refill, at least one.
func retryAfterSeconds(perMinute int) string {
	const secondsPerMinute = 60
	if perMinute <= 0 {
		return "1"
	}
	return strconv.Itoa(max(1, (secondsPerMinute+perMinute-1)/perMinute))
}

// configuredCaller resolves a presented token against the configuration: a
// Credentials entry, which carries a named CallerIdentity, then a flat token,
// which carries an anonymous one.
func configuredCaller(presented string, creds []ServiceCredential, tokens []string) (CallerIdentity, bool) {
	if c, ok := matchCredential(presented, creds); ok {
		return c, true
	}
	return CallerIdentity{}, tokenMatches(presented, tokens)
}

// matchCredential returns the CallerIdentity for a presented credential, using a
// constant-time compare against every entry so a timing side-channel can't leak
// a token. An empty presented value never matches.
func matchCredential(presented string, creds []ServiceCredential) (CallerIdentity, bool) {
	if presented == "" {
		return CallerIdentity{}, false
	}
	match := CallerIdentity{}
	found := false
	for _, c := range creds {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(c.Token)) == 1 {
			match = CallerIdentity{Name: c.Name, ProjectID: c.ProjectID}
			found = true
		}
	}
	return match, found
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) > len(prefix) && strings.EqualFold(header[:len(prefix)], prefix) {
		return strings.TrimSpace(header[len(prefix):])
	}
	return ""
}

// tokenMatches reports whether presented equals any configured token, using a
// constant-time comparison so a timing side-channel can't leak the secret.
func tokenMatches(presented string, tokens []string) bool {
	if presented == "" {
		return false
	}
	ok := false
	for _, t := range tokens {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(t)) == 1 {
			ok = true
		}
	}
	return ok
}

func nonEmpty(in []string) []string {
	out := in[:0:0]
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}
