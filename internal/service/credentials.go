package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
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
	// maxCredentialGenerations bounds the per-digest change counters; when
	// full they are reset under a new epoch rather than grown.
	maxCredentialGenerations = 10000
)

// credentialCache keeps, per replica, what the store last said about a
// digest: the credential it authenticated (for credentialCacheTTL), or that
// no stored credential has it (a negative entry, for the same TTL, so a token
// presented again, a host's flat token or a caller retrying a wrong one, does
// not reach the store each time).
//
// A change on this replica (a revocation, rotation or import) forgets the
// digest and bumps its generation. A lookup takes a ticket before it reads
// the store and caches what it read only if the digest's generation has not
// moved since, so a read that raced a revocation can never put the revoked
// credential back as active.
type credentialCache struct {
	mu      sync.Mutex
	entries map[string]cachedCredential
	unknown *negcache.Cache
	gens    map[string]uint64
	epoch   uint64
}

type cachedCredential struct {
	cred     ProjectCredential
	cachedAt time.Time
}

// cacheTicket is a digest's generation when a lookup began.
type cacheTicket struct{ epoch, gen uint64 }

func newCredentialCache() *credentialCache {
	return &credentialCache{
		entries: map[string]cachedCredential{},
		unknown: negcache.New(credentialCacheTTL, maxUnknownCredentials),
		gens:    map[string]uint64{},
	}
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

// knownUnknown reports whether the store recently had no credential for
// digest.
func (c *credentialCache) knownUnknown(digest string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unknown.Has(digest, now)
}

// ticket is taken before a store read of digest.
func (c *credentialCache) ticket(digest string) cacheTicket {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cacheTicket{epoch: c.epoch, gen: c.gens[digest]}
}

// currentLocked reports whether digest is unchanged since t. The caller
// holds mu.
func (c *credentialCache) currentLocked(digest string, t cacheTicket) bool {
	return t.epoch == c.epoch && t.gen == c.gens[digest]
}

// put caches a credential the store returned, unless it changed on this
// replica after the read began (t).
func (c *credentialCache) put(cred ProjectCredential, now time.Time, t cacheTicket) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentLocked(cred.Digest, t) {
		return
	}
	if len(c.entries) >= maxCachedCredentials {
		c.entries = map[string]cachedCredential{}
	}
	c.entries[cred.Digest] = cachedCredential{cred: cred, cachedAt: now}
}

// putUnknown remembers that the store has no credential for digest, unless
// one was stored on this replica after the read began (t).
func (c *credentialCache) putUnknown(digest string, now time.Time, t cacheTicket) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.currentLocked(digest, t) {
		c.unknown.Add(digest, now)
	}
}

// forget drops what is cached for digest and moves its generation, so a
// lookup already reading the store cannot cache what it read.
func (c *credentialCache) forget(digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, digest)
	c.unknown.Forget(digest)
	if len(c.gens) >= maxCredentialGenerations {
		// A new epoch invalidates every ticket outstanding, so resetting
		// the counters cannot let a stale read through.
		c.gens = map[string]uint64{}
		c.epoch++
	}
	c.gens[digest]++
}

// AuthenticateCredential resolves a presented token to the project credential
// it belongs to, and says whether it is unknown, active, or ended (revoked or
// expired). A token too short to be a project credential is unknown without a
// store lookup. err is set only when the store could not be read, and the
// caller must then fail closed.
func (s *Service) AuthenticateCredential(ctx context.Context, token string) (ProjectCredential, CredentialState, error) {
	if c, state, ok := s.CachedCredentialCtx(ctx, token); ok {
		return c, state, nil
	}
	digest := hashToken(token)
	now := s.now()
	ticket := s.credentials.ticket(digest)
	stored, err := s.repo.GetProjectCredentialByDigest(ctx, digest)
	if errors.Is(err, ErrNotFound) {
		s.credentials.putUnknown(digest, now, ticket)
		return ProjectCredential{}, CredentialUnknown, nil
	}
	if err != nil {
		return ProjectCredential{}, CredentialUnknown, fmt.Errorf("authenticate credential: %w", err)
	}
	if stored.ProjectID == "" {
		// The store refuses such a row; never let one through as a host caller.
		return ProjectCredential{}, CredentialUnknown, fmt.Errorf("authenticate credential: stored credential %s has no project", stored.ID)
	}
	s.credentials.put(*stored, now, ticket)
	return *stored, stateAt(*stored, now), nil
}

// CachedCredential is AuthenticateCredential answered from this replica's
// cache alone, with no store read: ok is false when the cache cannot tell. A
// token too short to be a project credential is always unknown.
func (s *Service) CachedCredential(token string) (cred ProjectCredential, state CredentialState, ok bool) {
	return s.CachedCredentialCtx(context.Background(), token)
}

// CachedCredentialCtx resolves a presented token from the in-memory credential
// cache while recording a cache lookup span under ctx.
func (s *Service) CachedCredentialCtx(ctx context.Context, token string) (cred ProjectCredential, state CredentialState, ok bool) {
	var span trace.Span
	if s.tracer != nil {
		_, span = s.tracer.Start(ctx, "cache.lookup",
			trace.WithSpanKind(trace.SpanKindInternal),
			trace.WithAttributes(attribute.String("cache.name", "credential_cache")),
		)
	}
	defer func() {
		if span != nil {
			span.End()
		}
	}()
	if len(token) < MinCredentialTokenLen {
		if span != nil {
			span.SetAttributes(attribute.Bool("cache.hit", true), attribute.Bool("cache.negative", true))
		}
		return ProjectCredential{}, CredentialUnknown, true
	}
	digest := hashToken(token)
	now := s.now()
	if c, hit := s.credentials.get(digest, now); hit {
		if span != nil {
			span.SetAttributes(attribute.Bool("cache.hit", true), attribute.Bool("cache.negative", false))
		}
		return c, stateAt(c, now), true
	}
	if s.credentials.knownUnknown(digest, now) {
		if span != nil {
			span.SetAttributes(attribute.Bool("cache.hit", true), attribute.Bool("cache.negative", true))
		}
		return ProjectCredential{}, CredentialUnknown, true
	}
	if span != nil {
		span.SetAttributes(attribute.Bool("cache.hit", false), attribute.Bool("cache.negative", false))
	}
	return ProjectCredential{}, CredentialUnknown, false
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
	if err := requireCredentialProject(projectID); err != nil {
		return nil, "", err
	}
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
	if err := requireCredentialProject(projectID); err != nil {
		return nil, err
	}
	return s.repo.ListProjectCredentials(ctx, projectID)
}

// RotateProjectCredential issues a replacement for a project's credential, with
// the same name, and lets the old one keep working for overlap so its callers
// can switch over. An overlap of zero ends the old credential at once; an
// overlap never extends an end already set. It returns the replacement with
// its token, and the old credential as it now is. A credential that has ended
// (revoked or expired), even one that ends while the rotation runs, is
// FailedPrecondition and nothing changes: the store checks and updates it in
// one step.
func (s *Service) RotateProjectCredential(ctx context.Context, projectID, id string, overlap time.Duration) (next, previous *ProjectCredential, token string, err error) {
	if err := requireCredentialProject(projectID); err != nil {
		return nil, nil, "", err
	}
	if overlap < 0 || overlap > MaxCredentialOverlap {
		return nil, nil, "", fmt.Errorf("%w: overlap must be between 0 and %s", ErrInvalidArgument, MaxCredentialOverlap)
	}
	// The name is read first only to name the replacement; a credential's
	// name never changes, so this read cannot go stale.
	old, err := s.projectCredential(ctx, projectID, id)
	if err != nil {
		return nil, nil, "", err
	}
	now := s.now()
	next, token = s.newCredential(projectID, old.Name)
	previous, err = s.repo.RotateProjectCredential(ctx, projectID, id, now, now.Add(overlap), next)
	if err != nil {
		return nil, nil, "", err
	}
	s.credentials.forget(previous.Digest)
	s.auditCredential(ctx, AdminAuditRecord{
		Action: AdminActionRotateCredential, ReplacesCredentialID: previous.ID, ReplacedCredentialExpiresAt: previous.ExpiresAt,
	}, next)
	return next, previous, token, nil
}

// RevokeProjectCredential ends a project's credential now. It stops
// authenticating at once on this replica, and on every other within
// credentialCacheTTL. The credential is kept, ended, so its token stays
// recognised as revoked and is refused, never tried as a host token. One that
// has already ended is FailedPrecondition.
func (s *Service) RevokeProjectCredential(ctx context.Context, projectID, id string) error {
	if err := requireCredentialProject(projectID); err != nil {
		return err
	}
	ended, err := s.repo.ExpireProjectCredential(ctx, projectID, id, s.now())
	if err != nil {
		return err
	}
	s.credentials.forget(ended.Digest)
	s.auditCredential(ctx, AdminAuditRecord{Action: AdminActionRevokeCredential}, ended)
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
		if err := requireCredentialProject(in.ProjectID); err != nil {
			return fmt.Errorf("import credential %q: %w", in.Name, err)
		}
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
		s.credentials.forget(c.Digest)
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

// requireCredentialProject refuses a credential with no project: a caller
// presenting it would carry no project pin, which is a host caller.
func requireCredentialProject(projectID string) error {
	if projectID == "" {
		return fmt.Errorf("%w: project_id is required", ErrInvalidArgument)
	}
	return nil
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
