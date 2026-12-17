// Package connect adapts the transport-agnostic service.Service to the
// generated Connect-RPC handler interfaces: it reads the acting user and
// project from the request body (the calling service is already
// authenticated by the ServiceAuth middleware), translates proto ⇄ domain
// types, and maps service sentinel errors to wire status codes.
//
//go:generate go run ./gen
package connect

import (
	"context"
	"errors"
	"net/netip"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/protobuf/types/known/timestamppb"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/internal/config"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/ratelimit"
	"github.com/elloloop/workspace/internal/service"
)

// Handler implements WorkspaceServiceHandler, GroupServiceHandler, and
// AuthzServiceHandler over a single Service. The calling service is already
// authenticated by the ServiceAuth middleware; these handlers read the
// acting user and project from the request body (Zanzibar-style, user as
// data) rather than from a caller token.
type Handler struct {
	svc              *service.Service
	defaultProjectID string
	// adminSecret gates the AdminService (project configuration). Empty
	// disables the admin RPCs entirely, mirroring identity.
	adminSecret string
	// maxBatchCheckItems caps a single BatchCheck request.
	maxBatchCheckItems int
	// adminLimiter throttles the AdminService per caller; nil disables it.
	adminLimiter *ratelimit.Limiter
	// tenantLimiter throttles authz data-plane RPCs per (project, tenant); nil
	// disables it (the default).
	tenantLimiter *ratelimit.Limiter
	// refusalLimiter budgets the requests projects refuse to admit, per
	// caller (middleware.CallerKeyFrom) and project, so one project refusing a
	// host caller never throttles that caller elsewhere; project ids never
	// registered share one budget per caller. A caller with no budget left is
	// refused before its request resolves the project, so made-up project ids
	// cannot reach the store without limit. nil disables it.
	refusalLimiter *ratelimit.Limiter
	// projectLimiter throttles authz data-plane RPCs per project across all of
	// its tenants; nil disables it (the default).
	projectLimiter *ratelimit.Limiter
	// trustedProxies are the peers whose X-Forwarded-For the admin limiter
	// believes; empty keys every caller by its peer address.
	trustedProxies []netip.Prefix
	// metrics records authorization decision counters/histograms exposed at
	// /metrics; nil-safe, so it never affects a decision.
	metrics *metrics
}

// NewHandler builds the Connect handler for svc from cfg using the global
// OpenTelemetry MeterProvider.
func NewHandler(svc *service.Service, cfg *config.Config) (*Handler, error) {
	return NewHandlerWithMeter(svc, cfg, nil)
}

// NewHandlerWithMeter builds the Connect handler for svc from cfg and binds
// OpenTelemetry metric push instruments to mp (nil uses the global provider).
func NewHandlerWithMeter(svc *service.Service, cfg *config.Config, mp metric.MeterProvider) (*Handler, error) {
	proxies, err := config.ParseTrustedProxies(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	defaultProjectID := cfg.DefaultProjectID
	if defaultProjectID == "" {
		defaultProjectID = config.DefaultProjectIDFallback
	}
	maxBatchCheckItems := cfg.MaxBatchCheckItems
	if maxBatchCheckItems <= 0 {
		maxBatchCheckItems = config.DefaultMaxBatchCheckItems
	}
	return &Handler{
		svc:                svc,
		defaultProjectID:   defaultProjectID,
		adminSecret:        cfg.AdminAPISecret,
		maxBatchCheckItems: maxBatchCheckItems,
		adminLimiter:       ratelimit.New(cfg.AdminRateLimitPerMinute, nil),
		tenantLimiter:      ratelimit.New(cfg.TenantRateLimitPerMinute, nil),
		projectLimiter:     ratelimit.New(cfg.ProjectRateLimitPerMinute, nil),
		refusalLimiter:     ratelimit.New(cfg.RefusedRequestLimitPerMinute, nil),
		trustedProxies:     proxies,
		metrics:            defaultMetricsFor(mp),
	}, nil
}

// validateScopeIDs enforces the storage-key invariant that project_id/tenant_id
// contain no ASCII control character (< 0x20, which includes NUL). The keys that
// shard data and rate-limit buckets join these ids with a NUL separator, so a
// NUL inside an id could forge the separator and alias scopes/buckets; other
// control chars are never legitimate in an id either. It is enforced at the
// handler chokepoint (acting/scope) on the raw request ids, so every downstream
// key derivation — the memory driver's scope key included — can rely on it.
func validateScopeIDs(ids ...string) error {
	for _, id := range ids {
		if service.HasControlChar(id) {
			return connect.NewError(connect.CodeInvalidArgument,
				errors.New("project_id/tenant_id must not contain control characters"))
		}
	}
	return nil
}

// requireTenantRate throttles an admitted authz data-plane request, first per
// project across all of its tenants, then per (project, tenant). It runs only
// after scope or acting has accepted p, so a caller refused admission (a host
// credential in a project that did not opt in, say) never spends or creates
// that project's buckets, and a project id nobody can reach never gets one. A
// nil limiter (disabled) always allows; over-limit is ResourceExhausted. A
// request the project limit refuses never creates a tenant bucket, so minting
// tenant ids grows neither a project's rate nor the limiter's memory beyond
// the project limit.
func (h *Handler) requireTenantRate(p service.Principal) error {
	if !h.projectLimiter.Allow(p.ProjectID) {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("project rate limit exceeded"))
	}
	if h.tenantLimiter.Allow(p.ProjectID + "\x00" + p.TenantID) {
		return nil
	}
	return connect.NewError(connect.CodeResourceExhausted, errors.New("tenant rate limit exceeded"))
}

// requireRPCRate throttles an admitted project-scoped RPC (no real tenant —
// e.g. the project-wide DeprovisionUser/ExportSubjectGrants) on its OWN
// keyspace, so an export/erase storm cannot starve the per-tenant Check hot
// path. It uses the per-tenant limiter's rate, or, when only the per-project
// limit is on, the per-project rate, so these RPCs are never unlimited while
// either limit is. Like requireTenantRate it runs only after admission. The
// "\x00\x00" + rpc sentinel can never be produced by the per-tenant key
// (project + single \x00 + a NUL-free tenant) or the per-project key (a
// NUL-free project), keeping the buckets disjoint.
func (h *Handler) requireRPCRate(p service.Principal, rpc string) error {
	limiter := h.tenantLimiter
	if limiter == nil {
		limiter = h.projectLimiter
	}
	if limiter.Allow(p.ProjectID + "\x00\x00" + rpc) {
		return nil
	}
	return connect.NewError(connect.CodeResourceExhausted, errors.New("rate limit exceeded"))
}

// acting builds the Principal a management RPC acts as. acting_user_id is
// required (the action must be authorized against a known user); project_id
// falls back to the deployment default when empty; tenant_id is the
// data-isolation shard (empty = default tenant).
func (h *Handler) acting(ctx context.Context, actingUserID, projectID, tenantID string) (service.Principal, error) {
	if actingUserID == "" {
		return service.Principal{}, connect.NewError(connect.CodeInvalidArgument, errors.New("acting_user_id is required"))
	}
	if err := validateScopeIDs(projectID, tenantID); err != nil {
		return service.Principal{}, err
	}
	project := h.callerProject(ctx, projectID)
	if err := h.requireAdmissionBudget(ctx, project); err != nil {
		return service.Principal{}, err
	}
	tenant, err := h.tenantOr(ctx, project, tenantID)
	if err != nil {
		return service.Principal{}, err
	}
	p := service.Principal{
		UserID: actingUserID, ProjectID: project, TenantID: tenant,
		Caller: middleware.CallerFrom(ctx).Name, HostCaller: isHostCaller(ctx),
	}
	if err := h.ensureServable(ctx, p); err != nil {
		return service.Principal{}, err
	}
	return p, nil
}

// ensureServable runs the data-residency guard and, on a residency refusal,
// records the alertable authz_region_refused_total metric before mapping the
// error to its wire code. A non-residency error maps straight through.
func (h *Handler) ensureServable(ctx context.Context, p service.Principal) error {
	if err := h.svc.EnsureServable(ctx, p); err != nil {
		if errors.Is(err, service.ErrRegionNotServable) {
			h.metrics.recordRegionRefused()
		}
		// Only a refusal spends the budget: a store or resolver error says
		// nothing about the caller, and must not cut it off.
		switch {
		case service.IsUnregisteredProject(err):
			h.refusalLimiter.Allow(unregisteredRefusalKey(ctx))
		case errors.Is(err, service.ErrPermissionDenied):
			h.refusalLimiter.Allow(refusalKey(ctx, p.ProjectID))
		}
		return errToConnect(err)
	}
	return nil
}

// refusalKey is a caller's refusal budget in one project. A project id has no
// control characters (validateScopeIDs) and is never empty here (projectOr),
// so it can never produce unregisteredRefusalKey.
func refusalKey(ctx context.Context, project string) string {
	return middleware.CallerKeyFrom(ctx) + "\x00" + project
}

// unregisteredRefusalKey is a caller's one refusal budget for every project
// id that was never registered, so naming new ids never buys new budgets.
func unregisteredRefusalKey(ctx context.Context) string {
	return middleware.CallerKeyFrom(ctx) + "\x00\x00"
}

// requireAdmissionBudget refuses a request whose caller has spent its
// refusal budget in project, or for project ids that were never registered.
// It runs before the request resolves the project, so a refused caller costs
// no store lookup. Spending the unregistered budget cuts off only the caller
// that named the made-up ids.
func (h *Handler) requireAdmissionBudget(ctx context.Context, project string) error {
	if h.refusalLimiter.Available(refusalKey(ctx, project)) && h.refusalLimiter.Available(unregisteredRefusalKey(ctx)) {
		return nil
	}
	return connect.NewError(connect.CodeResourceExhausted, errors.New("too many refused requests from this caller"))
}

// scope is the Principal for an authz/seat RPC: only the project/tenant matter;
// the subject is a request argument, not the caller. Caller carries the calling
// service's identity for audit attribution. Like acting, it enforces the
// data-residency guard at the boundary, so EVERY project-scoped RPC fails closed
// on a mis-routed instance by construction.
func (h *Handler) scope(ctx context.Context, projectID, tenantID string) (service.Principal, error) {
	if err := validateScopeIDs(projectID, tenantID); err != nil {
		return service.Principal{}, err
	}
	project := h.callerProject(ctx, projectID)
	if err := h.requireAdmissionBudget(ctx, project); err != nil {
		return service.Principal{}, err
	}
	tenant, err := h.tenantOr(ctx, project, tenantID)
	if err != nil {
		return service.Principal{}, err
	}
	p := service.Principal{
		ProjectID: project, TenantID: tenant,
		Caller: middleware.CallerFrom(ctx).Name, HostCaller: isHostCaller(ctx),
	}
	if err := h.ensureServable(ctx, p); err != nil {
		return service.Principal{}, err
	}
	return p, nil
}

// callerProject resolves the project a request operates in. A credential pinned
// to a project (via ServiceCredentials) FORCES that project — so an integration
// cannot operate outside its assigned project regardless of the request's
// project_id. Otherwise the request's project_id is used, falling back to the
// deployment default.
func (h *Handler) callerProject(ctx context.Context, projectID string) string {
	if pinned := middleware.CallerFrom(ctx).ProjectID; pinned != "" {
		return pinned
	}
	return h.projectOr(projectID)
}

// isHostCaller reports whether the request came in on one of the host's own
// credentials: a flat service token, a credential not pinned to a project, or
// (in the local-development no-auth mode) any loopback caller. Only a
// credential pinned to a project is the project's own.
func isHostCaller(ctx context.Context) bool {
	return middleware.CallerFrom(ctx).ProjectID == ""
}

func (h *Handler) projectOr(projectID string) string {
	if projectID == "" {
		return h.defaultProjectID
	}
	return projectID
}

// tenantOr resolves the tenant a request in project acts in: the request's
// tenant_id, or, when it omits one, the project's own default tenant setting.
// One project's default never decides where another project's requests land.
func (h *Handler) tenantOr(ctx context.Context, project, tenantID string) (string, error) {
	if tenantID != "" {
		return tenantID, nil
	}
	tenant, err := h.svc.DefaultTenant(ctx, project)
	if err != nil {
		return "", errToConnect(err)
	}
	return tenant, nil
}

// errToConnect maps service sentinel errors to Connect status codes.
func errToConnect(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, service.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, service.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, service.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, service.ErrPermissionDenied):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, service.ErrFailedPrecondition):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, service.ErrResourceExhausted):
		return connect.NewError(connect.CodeResourceExhausted, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

// ── proto ⇄ domain converters ─────────────────────────────────────────────

func roleToProto(r service.Role) workspacev1.Role {
	switch r {
	case service.RoleOwner:
		return workspacev1.Role_ROLE_OWNER
	case service.RoleAdmin:
		return workspacev1.Role_ROLE_ADMIN
	case service.RoleMember:
		return workspacev1.Role_ROLE_MEMBER
	case service.RoleGuest:
		return workspacev1.Role_ROLE_GUEST
	default:
		return workspacev1.Role_ROLE_UNSPECIFIED
	}
}

func roleFromProto(r workspacev1.Role) service.Role {
	switch r {
	case workspacev1.Role_ROLE_OWNER:
		return service.RoleOwner
	case workspacev1.Role_ROLE_ADMIN:
		return service.RoleAdmin
	case workspacev1.Role_ROLE_MEMBER:
		return service.RoleMember
	case workspacev1.Role_ROLE_GUEST:
		return service.RoleGuest
	default:
		return ""
	}
}

func wsTypeToProto(t service.WorkspaceType) workspacev1.WorkspaceType {
	if t == service.TypePersonal {
		return workspacev1.WorkspaceType_WORKSPACE_TYPE_PERSONAL
	}
	return workspacev1.WorkspaceType_WORKSPACE_TYPE_TEAM
}

func membershipStatusToProto(s service.MembershipStatus) workspacev1.MembershipStatus {
	switch s {
	case service.StatusActive:
		return workspacev1.MembershipStatus_MEMBERSHIP_STATUS_ACTIVE
	case service.StatusInvited:
		return workspacev1.MembershipStatus_MEMBERSHIP_STATUS_INVITED
	case service.StatusSuspended:
		return workspacev1.MembershipStatus_MEMBERSHIP_STATUS_SUSPENDED
	default:
		return workspacev1.MembershipStatus_MEMBERSHIP_STATUS_UNSPECIFIED
	}
}

func inviteStatusToProto(s service.InvitationStatus) workspacev1.InvitationStatus {
	switch s {
	case service.InvitePending:
		return workspacev1.InvitationStatus_INVITATION_STATUS_PENDING
	case service.InviteAccepted:
		return workspacev1.InvitationStatus_INVITATION_STATUS_ACCEPTED
	case service.InviteRevoked:
		return workspacev1.InvitationStatus_INVITATION_STATUS_REVOKED
	case service.InviteExpired:
		return workspacev1.InvitationStatus_INVITATION_STATUS_EXPIRED
	default:
		return workspacev1.InvitationStatus_INVITATION_STATUS_UNSPECIFIED
	}
}

func workspaceToProto(w *service.Workspace) *workspacev1.Workspace {
	return &workspacev1.Workspace{
		Id:          w.ID,
		ProjectId:   w.ProjectID,
		TenantId:    w.TenantID,
		Slug:        w.Slug,
		DisplayName: w.DisplayName,
		Type:        wsTypeToProto(w.Type),
		OwnerUserId: w.OwnerUserID,
		CreatedAt:   timestamppb.New(w.CreatedAt),
		UpdatedAt:   timestamppb.New(w.UpdatedAt),
	}
}

func membershipToProto(m *service.Membership) *workspacev1.Membership {
	return &workspacev1.Membership{
		WorkspaceId: m.WorkspaceID,
		UserId:      m.UserID,
		TenantId:    m.TenantID,
		Role:        roleToProto(m.Role),
		Status:      membershipStatusToProto(m.Status),
		CreatedAt:   timestamppb.New(m.CreatedAt),
		UpdatedAt:   timestamppb.New(m.UpdatedAt),
	}
}

func invitationToProto(inv *service.Invitation, token string) *workspacev1.Invitation {
	return &workspacev1.Invitation{
		Id:              inv.ID,
		WorkspaceId:     inv.WorkspaceID,
		TenantId:        inv.TenantID,
		Email:           inv.Email,
		Role:            roleToProto(inv.Role),
		Status:          inviteStatusToProto(inv.Status),
		InvitedByUserId: inv.InvitedBy,
		CreatedAt:       timestamppb.New(inv.CreatedAt),
		ExpiresAt:       timestamppb.New(inv.ExpiresAt),
		Token:           token,
	}
}

func groupToProto(g *service.Group) *workspacev1.Group {
	return &workspacev1.Group{
		Id:              g.ID,
		ProjectId:       g.ProjectID,
		TenantId:        g.TenantID,
		WorkspaceId:     g.WorkspaceID,
		Slug:            g.Slug,
		DisplayName:     g.DisplayName,
		CreatedByUserId: g.CreatedBy,
		CreatedAt:       timestamppb.New(g.CreatedAt),
		UpdatedAt:       timestamppb.New(g.UpdatedAt),
	}
}
