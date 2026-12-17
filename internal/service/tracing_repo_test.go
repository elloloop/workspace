package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

type failingProjectRepo struct {
	*memory.Store
	err error
}

func (f failingProjectRepo) GetProject(context.Context, string) (*service.Project, error) {
	return nil, f.err
}

func TestTracingRepositoryEmitsSpans(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := trace.NewTracerProvider(trace.WithSpanProcessor(sr))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	mem := memory.New()
	repo := service.NewTracingRepository(mem, "memory", tp)
	ctx := context.Background()

	// Calling NewTracingRepository twice is idempotent.
	if same := service.NewTracingRepository(repo, "memory", tp); same != repo {
		t.Fatal("expected NewTracingRepository to return existing wrapper")
	}

	p := &service.Project{ID: "p1", Name: "Proj", Status: service.ProjectActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := repo.CreateProject(ctx, p); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := repo.GetProject(ctx, "p1"); err != nil {
		t.Fatalf("GetProject: %v", err)
	}
	if err := repo.UpdateProject(ctx, p); err != nil {
		t.Fatalf("UpdateProject: %v", err)
	}
	if _, err := repo.ListProjects(ctx); err != nil {
		t.Fatalf("ListProjects: %v", err)
	}

	cred := &service.ProjectCredential{ID: "c1", ProjectID: "p1", Name: "svc", Digest: "abcd", CreatedAt: time.Now()}
	if err := repo.CreateProjectCredential(ctx, cred); err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	_, _ = repo.GetProjectCredentialByDigest(ctx, "abcd")
	_, _ = repo.ListProjectCredentials(ctx, "p1")
	_, _ = repo.RotateProjectCredential(ctx, "p1", "c1", time.Now(), time.Now().Add(time.Minute), &service.ProjectCredential{
		ID: "c2", ProjectID: "p1", Name: "svc", Digest: "ef01", CreatedAt: time.Now(),
	})
	_, _ = repo.ExpireProjectCredential(ctx, "p1", "c2", time.Now())

	ws := &service.Workspace{ID: "w1", ProjectID: "p1", Slug: "ws1", DisplayName: "WS1", Type: service.TypeTeam, OwnerUserID: "u1", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	_ = repo.CreateWorkspace(ctx, ws)
	_, _ = repo.GetWorkspace(ctx, "p1", "", "w1")
	_ = repo.UpdateWorkspace(ctx, ws)
	_, _ = repo.PersonalWorkspace(ctx, "p1", "", "u1")
	_, _ = repo.WorkspacesForUser(ctx, "p1", "", "u1")

	m := &service.Membership{ProjectID: "p1", WorkspaceID: "w1", UserID: "u1", Role: service.RoleOwner, Status: service.StatusActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	_ = repo.PutMembership(ctx, m)
	_, _ = repo.GetMembership(ctx, "p1", "", "w1", "u1")
	_, _ = repo.ListMembers(ctx, "p1", "", "w1")
	_ = repo.PutMembershipAndTuples(ctx, m, []authz.Tuple{{Namespace: "workspace", ObjectID: "w1", Relation: "owner", Subject: authz.Subject{UserID: "u1"}}}, nil)
	_ = repo.WriteTuples(ctx, "p1", "", []authz.Tuple{{Namespace: "doc", ObjectID: "d1", Relation: "viewer", Subject: authz.Subject{UserID: "u1"}}}, nil)
	_, _ = repo.ReadTuples(ctx, "p1", "", service.TupleFilter{})
	_, _ = repo.ListSubjects(ctx, "p1", "", "doc", "d1", "viewer")
	_, _ = repo.ListObjectIDs(ctx, "p1", "", "doc")
	_, _ = repo.ConsistencyToken(ctx, "p1", "")
	_, _ = repo.ListSubjectTuplesInProject(ctx, "p1", "u1")
	_, _ = repo.ListTuplesForSubjectSetsInProject(ctx, "p1", nil)

	inv := &service.Invitation{ID: "i1", ProjectID: "p1", WorkspaceID: "w1", Email: "u@example.com", TokenHash: "th1", Role: service.RoleMember, Status: service.InvitePending, InvitedBy: "u1", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	_ = repo.CreateInvitation(ctx, inv)
	_, _ = repo.GetInvitation(ctx, "p1", "", "i1")
	_, _ = repo.GetInvitationByTokenHash(ctx, "p1", "", "th1")
	_ = repo.UpdateInvitation(ctx, inv)
	_, _ = repo.ListInvitations(ctx, "p1", "", "w1")

	grp := &service.Group{ID: "g1", ProjectID: "p1", WorkspaceID: "w1", Slug: "grp", DisplayName: "Grp", CreatedBy: "u1", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	_ = repo.CreateGroup(ctx, grp)
	_, _ = repo.GetGroup(ctx, "p1", "", "g1")
	_, _ = repo.ListGroups(ctx, "p1", "", "w1")

	enr := &service.Enrollment{ProjectID: "p1", GroupID: "g1", Member: service.GroupMember{UserID: "u1"}, State: service.EnrollmentActive, UpdatedAt: time.Now()}
	_ = repo.SetEnrollmentAndTuples(ctx, enr, nil, nil)
	_, _ = repo.GetEnrollment(ctx, "p1", "", "g1", service.GroupMember{UserID: "u1"})
	_, _ = repo.ListEnrollments(ctx, "p1", "", "g1")

	limit := 5
	_ = repo.SetSeatLimit(ctx, "p1", "", "pro", &limit)
	_, _ = repo.GetSeatUsage(ctx, "p1", "", "pro")
	_, _ = repo.AssignSeatAndTuple(ctx, &service.SeatAssignment{ProjectID: "p1", SKU: "pro", UserID: "u1", AssignedAt: time.Now()}, authz.Tuple{})
	_, _ = repo.ListSeats(ctx, "p1", "", "pro")
	_ = repo.RevokeSeatAndTuple(ctx, "p1", "", "pro", "u1", authz.Tuple{})

	_ = repo.DeleteGroup(ctx, "p1", "", "g1")
	_ = repo.DeleteMembershipAndTuples(ctx, "p1", "", "w1", "u1", nil)
	_ = repo.DeleteMembership(ctx, "p1", "", "w1", "u2")
	_, _ = repo.DeleteAllSubjectTuplesInProject(ctx, "p1", "u1")
	_ = repo.DeleteWorkspace(ctx, "p1", "", "w1")
	_, _, _ = repo.ApplyProjectUpgrade(ctx, service.ProjectUpgrade{Marker: "m1", Apply: func(*service.Project) bool { return false }}, time.Now())
	_, _, _ = repo.ImportProjectCredentials(ctx, "m2", nil, time.Now())

	if len(sr.Ended()) < 40 {
		t.Fatalf("expected >= 40 DB spans recorded, got %d", len(sr.Ended()))
	}

	t.Run("error recorded on span and cache lookup traced", func(t *testing.T) {
		srErr := tracetest.NewSpanRecorder()
		tpErr := trace.NewTracerProvider(trace.WithSpanProcessor(srErr))
		t.Cleanup(func() { _ = tpErr.Shutdown(context.WithoutCancel(ctx)) })

		boom := errors.New("backend failure")
		badRepo := service.NewTracingRepository(failingProjectRepo{Store: memory.New(), err: boom}, "postgresql", tpErr)
		svc := service.New(badRepo, nil, nil, service.WithTracerProvider(tpErr))
		_, err := svc.GetProject(ctx, "p1")
		if !errors.Is(err, boom) {
			t.Fatalf("expected %v, got %v", boom, err)
		}
		_, _, err = svc.AuthenticateCredential(ctx, "sufficiently-long-token-value-for-lookup-1234")
		if err != nil {
			t.Fatalf("AuthenticateCredential on memory store: %v", err)
		}
		var sawCache, sawErr bool
		for _, s := range srErr.Ended() {
			if s.Name() == "cache.lookup" {
				sawCache = true
			}
			if s.Status().Description == "backend failure" {
				sawErr = true
			}
		}
		if !sawCache || !sawErr {
			t.Fatalf("expected cache span and error DB span; sawCache=%v sawErr=%v", sawCache, sawErr)
		}
	})
}
