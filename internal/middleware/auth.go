package middleware

import (
	"crypto/subtle"
	"net/http"
	"net/netip"
	"strings"

	"go.uber.org/zap"
)

// AuthPolicy is what ServiceAuth accepts.
type AuthPolicy struct {
	// Tokens are the host's flat service tokens. A caller presenting one is a
	// host caller with no name.
	Tokens []string
	// Credentials map a token to a named caller, optionally pinned to a project.
	Credentials []ServiceCredential
	// InsecureNoAuth trusts every loopback caller as the host, with no
	// credential. Local development only: a caller from any other address is
	// refused, and the configuration layer refuses the mode unless the listener
	// is loopback and no credential is configured.
	InsecureNoAuth bool
}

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
// A matching Credentials entry authenticates AND carries a named
// CallerIdentity (with an optional project pin) into the request context. A
// flat token authenticates with an anonymous identity. A credential's token is
// also accepted if listed as a flat token; the credential wins (it carries
// identity).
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
			zap.String("impact", "every loopback caller is trusted as the host; other callers are refused"))
	case len(tokens) == 0 && len(creds) == 0:
		logger.Warn("service_auth_no_credentials",
			zap.String("impact", "every RPC is refused until a service credential is configured"))
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsInfraPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			if p.InsecureNoAuth {
				if !isLoopbackPeer(r.RemoteAddr) {
					http.Error(w, "insecure no-auth mode serves loopback callers only", http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			presented := bearerToken(r.Header.Get("Authorization"))
			if c, ok := matchCredential(presented, creds); ok {
				next.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), c)))
				return
			}
			if tokenMatches(presented, tokens) {
				next.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), CallerIdentity{})))
				return
			}
			// Bare 401: Connect maps it to CodeUnauthenticated for the client.
			http.Error(w, "invalid service credentials", http.StatusUnauthorized)
		})
	}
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
