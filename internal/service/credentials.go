package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/workspace/internal/negcache"
)

// ProjectCredential is a project's own credential for a backend that calls
// this service. A caller presenting its token acts as Name, pinned to
// ProjectID. Only a digest of the token is stored: the token is shown once,
// when the credential is created or rotated, and can never be read back.
type ProjectCredential struct {
	ID        string
	ProjectID string
	Name      string
	// Digest is the hex SHA-256 of the token.
	Digest    string
	CreatedAt time.Time
	// ExpiresAt, when set, is when the credential stops authenticating. A
	// rotation sets it on the credential it replaces, to end the overlap.
	ExpiresAt time.Time
}

// CredentialState is what a presented token is, as far as the stored
// project credentials go.
type CredentialState int

const (
	// CredentialUnknown: no stored credential has this token.
	CredentialUnknown CredentialState = iota
	// CredentialActive: a stored credential has this token and authenticates.
	CredentialActive
	// CredentialEnded: a stored credential has this token but was revoked or
	// has expired. The token must be refused, never tried as anything else.
	CredentialEnded
)

// activeAt reports whether the credential authenticates at now.
func (c *ProjectCredential) activeAt(now time.Time) bool {
	return c.ExpiresAt.IsZero() || now.Before(c.ExpiresAt)
}

// CredentialImport is one credential a deployment configured before
// credentials were stored: a token pinned to a project.
type CredentialImport struct {
	ProjectID string
	Name      string
	Token     string
}

// CredentialsImportMarker names the one-time import of the credentials
// pinned to a project in GATEWAY_SERVICE_CREDENTIALS.
const CredentialsImportMarker = "service_credentials_import"

const (
	// credentialTokenBytes is the entropy of a generated token: 256 bits.
	credentialTokenBytes = 32
	// credentialIDBytes sizes a credential's public id.
	credentialIDBytes = 8
	// MinCredentialTokenLen is the shortest token this service accepts for a
	// project credential (an imported one; generated ones are longer). A
	// presented token shorter than this is refused without a store lookup.
	MinCredentialTokenLen = 32
	// maxCredentialNameLen bounds a credential's name.
	maxCredentialNameLen = 128
	// MaxCredentialOverlap bounds how long a rotated credential keeps working
	// beside its replacement.
	MaxCredentialOverlap = 7 * 24 * time.Hour
	// credentialCacheTTL bounds how long an authenticated credential is
	// trusted from memory. A revocation or rotation made on another replica
	// reaches this one within it; on the replica that made it, at once.
	credentialCacheTTL = resolverTTL
	// maxCachedCredentials bounds the credential cache; when full it is
	// emptied rather than grown.
	maxCachedCredentials = 10000
	// maxUnknownCredentials bounds the negative cache of digests no stored
	// credential has.
	maxUnknownCredentials = 10000
)

// newUnknownCredentials remembers, for credentialCacheTTL, the digests no
// stored credential has, so a token presented again (a host's flat token, or
// a caller retrying a wrong one) does not reach the store each time. A
// generated token is random, so no digest is remembered as unknown before its
// credential exists; an imported one is forgotten when it is imported.
func newUnknownCredentials() *negcache.Cache {
	return negcache.New(credentialCacheTTL, maxUnknownCredentials)
}

// credentialCache keeps recently authenticated credentials by digest. Only
// hits are cached, so presenting unknown tokens cannot grow it.
type credentialCache struct {
	mu      sync.Mutex
	entries map[string]cachedCredential
}

type cachedCredential struct {
	cred     ProjectCredential
	cachedAt time.Time
}

func newCredentialCache() *credentialCache {
	return &credentialCache{entries: map[string]cachedCredential{}}
}

func (c *credentialCache) get(digest string, now time.Time) (ProjectCredential, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[digest]
	if !ok || now.Sub(e.cachedAt) >= credentialCacheTTL {
		return ProjectCredential{}, false
	}
	return e.cred, true
}

func (c *credentialCache) put(cred ProjectCredential, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCachedCredentials {
		c.entries = map[string]cachedCredential{}
	}
	c.entries[cred.Digest] = cachedCredential{cred: cred, cachedAt: now}
}

func (c *credentialCache) forget(digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, digest)
}

// AuthenticateCredential resolves a presented token to the project credential
// it belongs to, and says whether it is unknown, active, or ended (revoked or
// expired). A token too short to be a project credential is unknown without a
// store lookup. err is set only when the store could not be read, and the
// caller must then fail closed.
func (s *Service) AuthenticateCredential(ctx context.Context, token string) (ProjectCredential, CredentialState, error) {
	if len(token) < MinCredentialTokenLen {
		return ProjectCredential{}, CredentialUnknown, nil
	}
	digest := hashToken(token)
	now := s.now()
	if c, hit := s.credentials.get(digest, now); hit {
		return c, stateAt(c, now), nil
	}
	if s.unknownCredentials.Has(digest, now) {
		return ProjectCredential{}, CredentialUnknown, nil
	}
	stored, err := s.repo.GetProjectCredentialByDigest(ctx, digest)
	if errors.Is(err, ErrNotFound) {
		s.unknownCredentials.Add(digest, now)
		return ProjectCredential{}, CredentialUnknown, nil
	}
	if err != nil {
		return ProjectCredential{}, CredentialUnknown, fmt.Errorf("authenticate credential: %w", err)
	}
	s.credentials.put(*stored, now)
	return *stored, stateAt(*stored, now), nil
}

func stateAt(c ProjectCredential, now time.Time) CredentialState {
	if c.activeAt(now) {
		return CredentialActive
	}
	return CredentialEnded
}

// CreateProjectCredential issues a new credential pinned to a registered
// project and returns it with its token. The token is returned only here.
func (s *Service) CreateProjectCredential(ctx context.Context, projectID, name string) (*ProjectCredential, string, error) {
	if err := validateCredentialName(name); err != nil {
		return nil, "", err
	}
	if _, err := s.repo.GetProject(ctx, projectID); err != nil {
		return nil, "", err
	}
	cred, token := s.newCredential(projectID, name)
	if err := s.repo.CreateProjectCredential(ctx, cred); err != nil {
		return nil, "", err
	}
	s.auditCredential(ctx, AdminAuditRecord{Action: AdminActionCreateCredential}, cred)
	return cred, token, nil
}

// ListProjectCredentials returns a project's credentials, oldest first,
// without their tokens.
func (s *Service) ListProjectCredentials(ctx context.Context, projectID string) ([]*ProjectCredential, error) {
	return s.repo.ListProjectCredentials(ctx, projectID)
}

// RotateProjectCredential issues a replacement for a project's credential, with
// the same name, and lets the old one keep working for overlap so its callers
// can switch over. An overlap of zero ends the old credential at once. It
// returns the replacement with its token, and the old credential as it now is.
func (s *Service) RotateProjectCredential(ctx context.Context, projectID, id string, overlap time.Duration) (next, previous *ProjectCredential, token string, err error) {
	if overlap < 0 || overlap > MaxCredentialOverlap {
		return nil, nil, "", fmt.Errorf("%w: overlap must be between 0 and %s", ErrInvalidArgument, MaxCredentialOverlap)
	}
	old, err := s.projectCredential(ctx, projectID, id)
	if err != nil {
		return nil, nil, "", err
	}
	now := s.now()
	if !old.activeAt(now) {
		return nil, nil, "", fmt.Errorf("%w: credential %s has expired", ErrFailedPrecondition, id)
	}
	next, token = s.newCredential(projectID, old.Name)
	expiresAt := now.Add(overlap)
	if !old.ExpiresAt.IsZero() && old.ExpiresAt.Before(expiresAt) {
		expiresAt = old.ExpiresAt
	}
	if err := s.repo.RotateProjectCredential(ctx, projectID, id, expiresAt, next); err != nil {
		return nil, nil, "", err
	}
	s.credentials.forget(old.Digest)
	old.ExpiresAt = expiresAt
	s.auditCredential(ctx, AdminAuditRecord{
		Action: AdminActionRotateCredential, ReplacesCredentialID: old.ID, ReplacedCredentialExpiresAt: expiresAt,
	}, next)
	return next, old, token, nil
}

// RevokeProjectCredential ends a project's credential now. It stops
// authenticating at once on this replica, and on every other within
// credentialCacheTTL. The credential is kept, ended, so its token stays
// recognised as revoked and is refused, never tried as a host token.
func (s *Service) RevokeProjectCredential(ctx context.Context, projectID, id string) error {
	old, err := s.projectCredential(ctx, projectID, id)
	if err != nil {
		return err
	}
	now := s.now()
	if !old.activeAt(now) {
		return fmt.Errorf("%w: credential %s has already ended", ErrFailedPrecondition, id)
	}
	if err := s.repo.ExpireProjectCredential(ctx, projectID, id, now); err != nil {
		return err
	}
	s.credentials.forget(old.Digest)
	s.auditCredential(ctx, AdminAuditRecord{Action: AdminActionRevokeCredential}, old)
	return nil
}

// ImportCredentials stores, once per database, the credentials a deployment
// pinned to a project in its configuration before credentials were stored.
// After that, configuration is not read for project credentials again: the
// stored ones are managed with the admin API. A token already stored is
// skipped. Every credential imported gets one audit record.
func (s *Service) ImportCredentials(ctx context.Context, imports []CredentialImport) error {
	creds := make([]*ProjectCredential, 0, len(imports))
	now := s.now()
	for _, in := range imports {
		if err := validateCredentialName(in.Name); err != nil {
			return fmt.Errorf("import credential for project %q: %w", in.ProjectID, err)
		}
		if len(in.Token) < MinCredentialTokenLen {
			return fmt.Errorf("%w: import credential %q: token shorter than %d characters", ErrInvalidArgument, in.Name, MinCredentialTokenLen)
		}
		creds = append(creds, &ProjectCredential{
			ID: randHex(credentialIDBytes), ProjectID: in.ProjectID, Name: in.Name,
			Digest: hashToken(in.Token), CreatedAt: now,
		})
	}
	imported, ran, err := s.repo.ImportProjectCredentials(ctx, CredentialsImportMarker, creds, now)
	if err != nil {
		return fmt.Errorf("upgrade %s: %w", CredentialsImportMarker, err)
	}
	if !ran {
		return nil
	}
	for _, c := range imported {
		s.unknownCredentials.Forget(c.Digest)
		s.auditCredential(ctx, AdminAuditRecord{Action: AdminActionImportCredential}, c)
	}
	s.log.Info("service_credentials_imported",
		zap.String("upgrade", CredentialsImportMarker), zap.Int("credentials", len(imported)))
	return nil
}

func (s *Service) newCredential(projectID, name string) (*ProjectCredential, string) {
	token := randHex(credentialTokenBytes)
	return &ProjectCredential{
		ID: randHex(credentialIDBytes), ProjectID: projectID, Name: name,
		Digest: hashToken(token), CreatedAt: s.now(),
	}, token
}

// projectCredential finds one of a project's credentials by id. A credential
// of another project is not found, so an id never reaches across projects.
func (s *Service) projectCredential(ctx context.Context, projectID, id string) (*ProjectCredential, error) {
	creds, err := s.repo.ListProjectCredentials(ctx, projectID)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		if c.ID == id {
			return c, nil
		}
	}
	return nil, ErrNotFound
}

// auditCredential records a change to credential c, filling rec's credential
// fields. It never records the token or its digest.
func (s *Service) auditCredential(ctx context.Context, rec AdminAuditRecord, c *ProjectCredential) {
	if s.auditLog == nil {
		return
	}
	rec.ProjectID, rec.CredentialID, rec.CredentialName, rec.At = c.ProjectID, c.ID, c.Name, s.now()
	s.auditLog.LogAdminMutation(ctx, rec)
}

func validateCredentialName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: credential name is required", ErrInvalidArgument)
	case len(name) > maxCredentialNameLen:
		return fmt.Errorf("%w: credential name must be at most %d characters", ErrInvalidArgument, maxCredentialNameLen)
	case HasControlChar(name):
		return fmt.Errorf("%w: credential name must not contain control characters", ErrInvalidArgument)
	}
	return nil
}
