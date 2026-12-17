package middleware

import "context"

// CallerIdentity is the resolved identity of the CALLING SERVICE (not the end
// user, who is always request data). It is empty/anonymous for a legacy flat
// service token and populated for a credential mapped via ServiceCredentials or
// stored project credentials.
type CallerIdentity struct {
	// CredentialID is the stored credential's unique identifier when verified
	// against project credentials; empty for static config entries or flat tokens.
	CredentialID string
	// Name is the verified calling-service principal name, for attribution and
	// auditing. Empty for an anonymous (flat-token) caller.
	Name string
	// ProjectID, when non-empty, pins the caller to a project: every request it
	// makes is forced into this project regardless of the request's project_id,
	// so an integration cannot operate outside its assigned project.
	ProjectID string
}

// IsVerifiedNamedCredential reports whether this caller authenticated with a
// verified named service credential (never an anonymous flat token or no-auth).
func (c CallerIdentity) IsVerifiedNamedCredential() bool {
	return c.Name != "" || c.CredentialID != ""
}

// IsTrustedTraceCaller reports whether this caller's inbound traceparent header
// may be joined as a parent span.
func (c CallerIdentity) IsTrustedTraceCaller(trusted map[string]bool, trustAll bool) bool {
	if trustAll {
		return true
	}
	if !c.IsVerifiedNamedCredential() || len(trusted) == 0 {
		return false
	}
	return (c.Name != "" && trusted[c.Name]) || (c.CredentialID != "" && trusted[c.CredentialID])
}

// VerifiedIDs returns the sorted-order verified non-secret identifiers known for
// this caller (never bearer tokens, emails, or IP addresses).
func (c CallerIdentity) VerifiedIDs() []string {
	var ids []string
	if c.Name != "" {
		ids = append(ids, "service:"+c.Name)
	}
	if c.CredentialID != "" {
		ids = append(ids, "credential:"+c.CredentialID)
	}
	if c.ProjectID != "" {
		ids = append(ids, "project:"+c.ProjectID)
	}
	return ids
}

// ServiceCredential maps one accepted service credential to a calling-service
// identity (and optional project pin). It is the typed form of an entry in
// GATEWAY_SERVICE_CREDENTIALS.
type ServiceCredential struct {
	Token     string `json:"token"`
	Name      string `json:"name"`
	ProjectID string `json:"project,omitempty"`
}

type callerCtxKey struct{}

// WithCaller returns a context carrying the resolved calling-service identity.
func WithCaller(ctx context.Context, c CallerIdentity) context.Context {
	return context.WithValue(ctx, callerCtxKey{}, c)
}

// CallerFrom returns the calling-service identity resolved by ServiceAuth, or a
// zero CallerIdentity for an anonymous/unauthenticated-but-trusted caller.
func CallerFrom(ctx context.Context) CallerIdentity {
	if c, ok := ctx.Value(callerCtxKey{}).(CallerIdentity); ok {
		return c
	}
	return CallerIdentity{}
}
