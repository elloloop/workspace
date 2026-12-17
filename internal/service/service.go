package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"

	"github.com/elloloop/workspace/pkg/authz"
)

// Principal is the resolved subject of an authorization decision: the end user
// every decision is made against — passed as request DATA (acting_user_id /
// subject_user_id), never a token this service verifies — plus the project
// (configuration/model shard) and the tenant (data-isolation shard within the
// project) the request operates in. An empty TenantID is the default tenant.
type Principal struct {
	UserID    string
	ProjectID string
	TenantID  string
	// Caller is the resolved CALLING-SERVICE identity (e.g. "slack"), for audit
	// attribution. Empty for an anonymous (flat-token) caller. It is never the
	// end user (who is UserID / a request field).
	Caller string
	// HostCaller is true when the request came in on one of the host's own
	// credentials rather than one pinned to the project: such a caller may act
	// only in a project that opted in to host credentials.
	HostCaller bool
}

// Service implements the product surface (workspaces, groups, invitations)
// on top of the Repository and the authz Engine. It is transport-agnostic;
// the Connect handlers translate to/from proto and map errors to codes.
// DefaultMaxListObjects bounds a ListObjects candidate set when not overridden.
const DefaultMaxListObjects = 1000

// DefaultMaxExpandNodes bounds an Expand result tree when not overridden.
const DefaultMaxExpandNodes = 10000

// DefaultMaxCheckReads bounds the store reads one engine evaluation
// (Check/CheckSet/Expand/ListObjects) may perform when not overridden. Generous
// so legitimate deep hierarchies never trip it; only a pathological
// cyclic/branching graph hits it.
const DefaultMaxCheckReads = 5000

type Service struct {
	repo     Repository
	engine   *authz.Engine
	resolver *modelResolver
	// credentials caches what the store last said about presented tokens:
	// the project credentials it authenticated and the digests it did not
	// know.
	credentials    *credentialCache
	now            func() time.Time
	newID          func() string
	maxListObjects int
	maxExpandNodes int
	maxCheckReads  int
	// decisionLog, when non-nil, receives an audit record for every
	// Check/CheckSet decision. Nil disables it with zero hot-path overhead.
	decisionLog DecisionLogger
	// auditLog, when non-nil, receives an append-only audit record for every
	// relation-tuple change and admin mutation. Nil disables it.
	auditLog AuditLogger
	// dataRegion, when set, is the region this instance serves; it refuses to
	// operate on a project pinned to a different region (fail closed). Empty =
	// region-agnostic (serves all) — today's behavior.
	dataRegion string
	// hostDefaultTenant is the host's GATEWAY_DEFAULT_TENANT_ID: the default
	// tenant of a project that opted in to it.
	hostDefaultTenant string
	// log is the structured logger for operability breadcrumbs (e.g. a
	// residency refusal); never nil after New (defaults to a no-op).
	log *zap.Logger
	// tracer traces cache lookups and internal operations; never nil.
	tracer trace.Tracer
}

// Option configures a Service at construction.
type Option func(*Service)

// WithMaxListObjects caps the candidate set a ListObjects call will scan; a
// non-positive value keeps the default.
func WithMaxListObjects(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.maxListObjects = n
		}
	}
}

// WithDataRegion sets the region this instance serves; it then refuses to
// operate on a project pinned to a different data region (fail closed). Empty
// keeps the instance region-agnostic (serves all projects).
func WithDataRegion(region string) Option {
	return func(s *Service) { s.dataRegion = region }
}

// WithHostDefaultTenant sets the host's default tenant, used only by projects
// whose default_tenant is host_default.
func WithHostDefaultTenant(tenantID string) Option {
	return func(s *Service) { s.hostDefaultTenant = tenantID }
}

// WithMaxExpandNodes caps the size of an Expand result tree; a non-positive
// value keeps the default.
func WithMaxExpandNodes(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.maxExpandNodes = n
		}
	}
}

// WithMaxCheckReads caps the store reads one engine evaluation may perform; a
// non-positive value keeps the default.
func WithMaxCheckReads(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.maxCheckReads = n
		}
	}
}

// New builds a Service. clock and idgen are injectable for deterministic
// tests; nil falls back to time.Now and a random hex id. The engine resolves
// each project's authorization model from the repository, falling back to the
// built-in default for unconfigured projects.
func New(repo Repository, clock func() time.Time, idgen func() string, opts ...Option) *Service {
	if clock == nil {
		clock = time.Now
	}
	if idgen == nil {
		idgen = func() string { return randHex(16) }
	}
	resolver := newModelResolver(repo)
	s := &Service{
		repo:           repo,
		engine:         authz.NewEngine(resolver, repo),
		resolver:       resolver,
		credentials:    newCredentialCache(),
		now:            clock,
		newID:          idgen,
		maxListObjects: DefaultMaxListObjects,
		maxExpandNodes: DefaultMaxExpandNodes,
		maxCheckReads:  DefaultMaxCheckReads,
		log:            zap.NewNop(),
		tracer:         tracenoop.NewTracerProvider().Tracer("github.com/elloloop/workspace"),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.resolver.setTracer(s.tracer)
	// Apply the read budget AFTER options so an override is honored. The engine
	// is shared across all RPCs; the budget is per-operation (each Check builds
	// its own evalState seeded from this ceiling).
	s.engine.WithMaxReads(s.maxCheckReads)
	// CheckSet has no explicit member cap, so it sizes its fan-out budget off the
	// configured ListObjects candidate cap; thread it to the engine so raising
	// GATEWAY_MAX_LIST_OBJECTS lifts CheckSet's budget as the contract states.
	s.engine.WithMaxListObjects(s.maxListObjects)
	return s
}

// WithLogger sets the service's structured logger for operability breadcrumbs
// (residency refusals, risky repins). A nil logger keeps the no-op default.
func WithLogger(l *zap.Logger) Option {
	return func(s *Service) {
		if l != nil {
			s.log = l
		}
	}
}

// WithTracerProvider configures OpenTelemetry tracing for service cache lookups.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(s *Service) {
		if tp != nil {
			s.tracer = tp.Tracer("github.com/elloloop/workspace")
		}
	}
}

// allowed is a thin wrapper over the engine for the common workspace check.
func (s *Service) allowed(ctx context.Context, p Principal, workspaceID string, rel Role) (bool, error) {
	ok, err := s.engine.Check(ctx, p.ProjectID, p.TenantID, "workspace", workspaceID, string(rel), p.UserID, nil)
	// Route through mapBudgetErr so a budget trip on a product-surface check
	// (CreateWorkspace/AddMember/…) surfaces as ResourceExhausted consistently with
	// the data-plane Check/CheckSet/Expand/ListObjects surfaces, not CodeInternal.
	return ok, mapBudgetErr(err)
}

// requireWorkspace loads a workspace and confirms the caller holds at least
// the given relation on it, returning a wire-mappable error otherwise.
func (s *Service) requireWorkspace(ctx context.Context, p Principal, workspaceID string, rel Role) (*Workspace, error) {
	w, err := s.repo.GetWorkspace(ctx, p.ProjectID, p.TenantID, workspaceID)
	if err != nil {
		return nil, err
	}
	ok, err := s.allowed(ctx, p, workspaceID, rel)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: requires %s on workspace", ErrPermissionDenied, rel)
	}
	return w, nil
}

// ── helpers ──────────────────────────────────────────────────────────────

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

var slugInvalid = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugInvalid.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = "ws"
	}
	if len(s) > 48 {
		s = strings.Trim(s[:48], "-")
	}
	return s
}

// userTuple builds a concrete-user relation tuple.
func userTuple(ns, obj, rel, userID string) authz.Tuple {
	return authz.Tuple{Namespace: ns, ObjectID: obj, Relation: rel, Subject: authz.Subject{UserID: userID}}
}
