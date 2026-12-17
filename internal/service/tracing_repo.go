package service

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/elloloop/workspace/pkg/authz"
)

type tracingRepo struct {
	inner    Repository
	tracer   trace.Tracer
	dbSystem string
}

// NewTracingRepository wraps repo so every persistence call creates a client
// span attributed with db.system.name and db.operation.name.
func NewTracingRepository(repo Repository, dbSystem string, tp trace.TracerProvider) Repository {
	if repo == nil {
		return nil
	}
	if _, already := repo.(*tracingRepo); already {
		return repo
	}
	if tp == nil {
		tp = tracenoop.NewTracerProvider()
	}
	if dbSystem == "" {
		dbSystem = "memory"
	}
	return &tracingRepo{
		inner:    repo,
		tracer:   tp.Tracer("github.com/elloloop/workspace"),
		dbSystem: dbSystem,
	}
}

func (t *tracingRepo) traceOp(ctx context.Context, op string) (context.Context, func(error)) {
	ctx, span := t.tracer.Start(
		ctx,
		"db."+op,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("db.system.name", t.dbSystem),
			attribute.String("db.operation.name", op),
		),
	)
	return ctx, func(err error) {
		if err != nil && !isNotFound(err) {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}
}

func (t *tracingRepo) ListSubjects(ctx context.Context, projectID, tenantID, namespace, objectID, relation string) (res []authz.Subject, err error) {
	ctx, end := t.traceOp(ctx, "ListSubjects")
	defer func() { end(err) }()
	return t.inner.ListSubjects(ctx, projectID, tenantID, namespace, objectID, relation)
}

func (t *tracingRepo) ListObjectIDs(ctx context.Context, projectID, tenantID, namespace string) (res []string, err error) {
	ctx, end := t.traceOp(ctx, "ListObjectIDs")
	defer func() { end(err) }()
	return t.inner.ListObjectIDs(ctx, projectID, tenantID, namespace)
}

func (t *tracingRepo) WriteTuples(ctx context.Context, projectID, tenantID string, inserts, deletes []authz.Tuple) (err error) {
	ctx, end := t.traceOp(ctx, "WriteTuples")
	defer func() { end(err) }()
	return t.inner.WriteTuples(ctx, projectID, tenantID, inserts, deletes)
}

func (t *tracingRepo) ReadTuples(ctx context.Context, projectID, tenantID string, f TupleFilter) (res []authz.Tuple, err error) {
	ctx, end := t.traceOp(ctx, "ReadTuples")
	defer func() { end(err) }()
	return t.inner.ReadTuples(ctx, projectID, tenantID, f)
}

func (t *tracingRepo) ConsistencyToken(ctx context.Context, projectID, tenantID string) (seq int64, err error) {
	ctx, end := t.traceOp(ctx, "ConsistencyToken")
	defer func() { end(err) }()
	return t.inner.ConsistencyToken(ctx, projectID, tenantID)
}

func (t *tracingRepo) DeleteAllSubjectTuplesInProject(ctx context.Context, projectID, userID string) (n int, err error) {
	ctx, end := t.traceOp(ctx, "DeleteAllSubjectTuplesInProject")
	defer func() { end(err) }()
	return t.inner.DeleteAllSubjectTuplesInProject(ctx, projectID, userID)
}

func (t *tracingRepo) ListSubjectTuplesInProject(ctx context.Context, projectID, userID string) (res []TupleAt, err error) {
	ctx, end := t.traceOp(ctx, "ListSubjectTuplesInProject")
	defer func() { end(err) }()
	return t.inner.ListSubjectTuplesInProject(ctx, projectID, userID)
}

func (t *tracingRepo) ListTuplesForSubjectSetsInProject(ctx context.Context, projectID string, sets []authz.SubjectSet) (res []TupleAt, err error) {
	ctx, end := t.traceOp(ctx, "ListTuplesForSubjectSetsInProject")
	defer func() { end(err) }()
	return t.inner.ListTuplesForSubjectSetsInProject(ctx, projectID, sets)
}

func (t *tracingRepo) CreateProject(ctx context.Context, p *Project) (err error) {
	ctx, end := t.traceOp(ctx, "CreateProject")
	defer func() { end(err) }()
	return t.inner.CreateProject(ctx, p)
}

func (t *tracingRepo) GetProject(ctx context.Context, id string) (p *Project, err error) {
	ctx, end := t.traceOp(ctx, "GetProject")
	defer func() { end(err) }()
	return t.inner.GetProject(ctx, id)
}

func (t *tracingRepo) UpdateProject(ctx context.Context, p *Project) (err error) {
	ctx, end := t.traceOp(ctx, "UpdateProject")
	defer func() { end(err) }()
	return t.inner.UpdateProject(ctx, p)
}

func (t *tracingRepo) ListProjects(ctx context.Context) (ps []*Project, err error) {
	ctx, end := t.traceOp(ctx, "ListProjects")
	defer func() { end(err) }()
	return t.inner.ListProjects(ctx)
}

func (t *tracingRepo) ApplyProjectUpgrade(ctx context.Context, u ProjectUpgrade, now time.Time) (changed []string, ran bool, err error) {
	ctx, end := t.traceOp(ctx, "ApplyProjectUpgrade")
	defer func() { end(err) }()
	return t.inner.ApplyProjectUpgrade(ctx, u, now)
}

func (t *tracingRepo) CreateProjectCredential(ctx context.Context, c *ProjectCredential) (err error) {
	ctx, end := t.traceOp(ctx, "CreateProjectCredential")
	defer func() { end(err) }()
	return t.inner.CreateProjectCredential(ctx, c)
}

func (t *tracingRepo) GetProjectCredentialByDigest(ctx context.Context, digest string) (c *ProjectCredential, err error) {
	ctx, end := t.traceOp(ctx, "GetProjectCredentialByDigest")
	defer func() { end(err) }()
	return t.inner.GetProjectCredentialByDigest(ctx, digest)
}

func (t *tracingRepo) ListProjectCredentials(ctx context.Context, projectID string) (cs []*ProjectCredential, err error) {
	ctx, end := t.traceOp(ctx, "ListProjectCredentials")
	defer func() { end(err) }()
	return t.inner.ListProjectCredentials(ctx, projectID)
}

func (t *tracingRepo) RotateProjectCredential(ctx context.Context, projectID, id string, now, expiresAt time.Time, next *ProjectCredential) (c *ProjectCredential, err error) {
	ctx, end := t.traceOp(ctx, "RotateProjectCredential")
	defer func() { end(err) }()
	return t.inner.RotateProjectCredential(ctx, projectID, id, now, expiresAt, next)
}

func (t *tracingRepo) ExpireProjectCredential(ctx context.Context, projectID, id string, at time.Time) (c *ProjectCredential, err error) {
	ctx, end := t.traceOp(ctx, "ExpireProjectCredential")
	defer func() { end(err) }()
	return t.inner.ExpireProjectCredential(ctx, projectID, id, at)
}

func (t *tracingRepo) ImportProjectCredentials(ctx context.Context, marker string, creds []*ProjectCredential, now time.Time) (imported []*ProjectCredential, ran bool, err error) {
	ctx, end := t.traceOp(ctx, "ImportProjectCredentials")
	defer func() { end(err) }()
	return t.inner.ImportProjectCredentials(ctx, marker, creds, now)
}

func (t *tracingRepo) CreateWorkspace(ctx context.Context, w *Workspace) (err error) {
	ctx, end := t.traceOp(ctx, "CreateWorkspace")
	defer func() { end(err) }()
	return t.inner.CreateWorkspace(ctx, w)
}

func (t *tracingRepo) GetWorkspace(ctx context.Context, projectID, tenantID, id string) (w *Workspace, err error) {
	ctx, end := t.traceOp(ctx, "GetWorkspace")
	defer func() { end(err) }()
	return t.inner.GetWorkspace(ctx, projectID, tenantID, id)
}

func (t *tracingRepo) UpdateWorkspace(ctx context.Context, w *Workspace) (err error) {
	ctx, end := t.traceOp(ctx, "UpdateWorkspace")
	defer func() { end(err) }()
	return t.inner.UpdateWorkspace(ctx, w)
}

func (t *tracingRepo) DeleteWorkspace(ctx context.Context, projectID, tenantID, id string) (err error) {
	ctx, end := t.traceOp(ctx, "DeleteWorkspace")
	defer func() { end(err) }()
	return t.inner.DeleteWorkspace(ctx, projectID, tenantID, id)
}

func (t *tracingRepo) PersonalWorkspace(ctx context.Context, projectID, tenantID, userID string) (w *Workspace, err error) {
	ctx, end := t.traceOp(ctx, "PersonalWorkspace")
	defer func() { end(err) }()
	return t.inner.PersonalWorkspace(ctx, projectID, tenantID, userID)
}

func (t *tracingRepo) WorkspacesForUser(ctx context.Context, projectID, tenantID, userID string) (ws []*Workspace, err error) {
	ctx, end := t.traceOp(ctx, "WorkspacesForUser")
	defer func() { end(err) }()
	return t.inner.WorkspacesForUser(ctx, projectID, tenantID, userID)
}

func (t *tracingRepo) PutMembership(ctx context.Context, m *Membership) (err error) {
	ctx, end := t.traceOp(ctx, "PutMembership")
	defer func() { end(err) }()
	return t.inner.PutMembership(ctx, m)
}

func (t *tracingRepo) GetMembership(ctx context.Context, projectID, tenantID, workspaceID, userID string) (m *Membership, err error) {
	ctx, end := t.traceOp(ctx, "GetMembership")
	defer func() { end(err) }()
	return t.inner.GetMembership(ctx, projectID, tenantID, workspaceID, userID)
}

func (t *tracingRepo) ListMembers(ctx context.Context, projectID, tenantID, workspaceID string) (ms []*Membership, err error) {
	ctx, end := t.traceOp(ctx, "ListMembers")
	defer func() { end(err) }()
	return t.inner.ListMembers(ctx, projectID, tenantID, workspaceID)
}

func (t *tracingRepo) DeleteMembership(ctx context.Context, projectID, tenantID, workspaceID, userID string) (err error) {
	ctx, end := t.traceOp(ctx, "DeleteMembership")
	defer func() { end(err) }()
	return t.inner.DeleteMembership(ctx, projectID, tenantID, workspaceID, userID)
}

func (t *tracingRepo) PutMembershipAndTuples(ctx context.Context, m *Membership, inserts, deletes []authz.Tuple) (err error) {
	ctx, end := t.traceOp(ctx, "PutMembershipAndTuples")
	defer func() { end(err) }()
	return t.inner.PutMembershipAndTuples(ctx, m, inserts, deletes)
}

func (t *tracingRepo) DeleteMembershipAndTuples(ctx context.Context, projectID, tenantID, workspaceID, userID string, deletes []authz.Tuple) (err error) {
	ctx, end := t.traceOp(ctx, "DeleteMembershipAndTuples")
	defer func() { end(err) }()
	return t.inner.DeleteMembershipAndTuples(ctx, projectID, tenantID, workspaceID, userID, deletes)
}

func (t *tracingRepo) CreateInvitation(ctx context.Context, inv *Invitation) (err error) {
	ctx, end := t.traceOp(ctx, "CreateInvitation")
	defer func() { end(err) }()
	return t.inner.CreateInvitation(ctx, inv)
}

func (t *tracingRepo) GetInvitation(ctx context.Context, projectID, tenantID, id string) (inv *Invitation, err error) {
	ctx, end := t.traceOp(ctx, "GetInvitation")
	defer func() { end(err) }()
	return t.inner.GetInvitation(ctx, projectID, tenantID, id)
}

func (t *tracingRepo) GetInvitationByTokenHash(ctx context.Context, projectID, tenantID, tokenHash string) (inv *Invitation, err error) {
	ctx, end := t.traceOp(ctx, "GetInvitationByTokenHash")
	defer func() { end(err) }()
	return t.inner.GetInvitationByTokenHash(ctx, projectID, tenantID, tokenHash)
}

func (t *tracingRepo) UpdateInvitation(ctx context.Context, inv *Invitation) (err error) {
	ctx, end := t.traceOp(ctx, "UpdateInvitation")
	defer func() { end(err) }()
	return t.inner.UpdateInvitation(ctx, inv)
}

func (t *tracingRepo) ListInvitations(ctx context.Context, projectID, tenantID, workspaceID string) (invs []*Invitation, err error) {
	ctx, end := t.traceOp(ctx, "ListInvitations")
	defer func() { end(err) }()
	return t.inner.ListInvitations(ctx, projectID, tenantID, workspaceID)
}

func (t *tracingRepo) CreateGroup(ctx context.Context, g *Group) (err error) {
	ctx, end := t.traceOp(ctx, "CreateGroup")
	defer func() { end(err) }()
	return t.inner.CreateGroup(ctx, g)
}

func (t *tracingRepo) GetGroup(ctx context.Context, projectID, tenantID, id string) (g *Group, err error) {
	ctx, end := t.traceOp(ctx, "GetGroup")
	defer func() { end(err) }()
	return t.inner.GetGroup(ctx, projectID, tenantID, id)
}

func (t *tracingRepo) ListGroups(ctx context.Context, projectID, tenantID, workspaceID string) (gs []*Group, err error) {
	ctx, end := t.traceOp(ctx, "ListGroups")
	defer func() { end(err) }()
	return t.inner.ListGroups(ctx, projectID, tenantID, workspaceID)
}

func (t *tracingRepo) DeleteGroup(ctx context.Context, projectID, tenantID, id string) (err error) {
	ctx, end := t.traceOp(ctx, "DeleteGroup")
	defer func() { end(err) }()
	return t.inner.DeleteGroup(ctx, projectID, tenantID, id)
}

func (t *tracingRepo) SetEnrollmentAndTuples(ctx context.Context, e *Enrollment, inserts, deletes []authz.Tuple) (err error) {
	ctx, end := t.traceOp(ctx, "SetEnrollmentAndTuples")
	defer func() { end(err) }()
	return t.inner.SetEnrollmentAndTuples(ctx, e, inserts, deletes)
}

func (t *tracingRepo) GetEnrollment(ctx context.Context, projectID, tenantID, groupID string, member GroupMember) (e *Enrollment, err error) {
	ctx, end := t.traceOp(ctx, "GetEnrollment")
	defer func() { end(err) }()
	return t.inner.GetEnrollment(ctx, projectID, tenantID, groupID, member)
}

func (t *tracingRepo) ListEnrollments(ctx context.Context, projectID, tenantID, groupID string) (es []*Enrollment, err error) {
	ctx, end := t.traceOp(ctx, "ListEnrollments")
	defer func() { end(err) }()
	return t.inner.ListEnrollments(ctx, projectID, tenantID, groupID)
}

func (t *tracingRepo) SetSeatLimit(ctx context.Context, projectID, tenantID, sku string, limit *int) (err error) {
	ctx, end := t.traceOp(ctx, "SetSeatLimit")
	defer func() { end(err) }()
	return t.inner.SetSeatLimit(ctx, projectID, tenantID, sku, limit)
}

func (t *tracingRepo) GetSeatUsage(ctx context.Context, projectID, tenantID, sku string) (u SeatUsage, err error) {
	ctx, end := t.traceOp(ctx, "GetSeatUsage")
	defer func() { end(err) }()
	return t.inner.GetSeatUsage(ctx, projectID, tenantID, sku)
}

func (t *tracingRepo) AssignSeatAndTuple(ctx context.Context, a *SeatAssignment, tuple authz.Tuple) (alreadyHeld bool, err error) {
	ctx, end := t.traceOp(ctx, "AssignSeatAndTuple")
	defer func() { end(err) }()
	return t.inner.AssignSeatAndTuple(ctx, a, tuple)
}

func (t *tracingRepo) RevokeSeatAndTuple(ctx context.Context, projectID, tenantID, sku, userID string, tuple authz.Tuple) (err error) {
	ctx, end := t.traceOp(ctx, "RevokeSeatAndTuple")
	defer func() { end(err) }()
	return t.inner.RevokeSeatAndTuple(ctx, projectID, tenantID, sku, userID, tuple)
}

func (t *tracingRepo) ListSeats(ctx context.Context, projectID, tenantID, sku string) (ss []*SeatAssignment, err error) {
	ctx, end := t.traceOp(ctx, "ListSeats")
	defer func() { end(err) }()
	return t.inner.ListSeats(ctx, projectID, tenantID, sku)
}
