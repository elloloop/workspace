package tests

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap/zaptest"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/gen/go/workspace/v1/workspacev1connect"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
	"github.com/elloloop/workspace/workspaceserver"
)

// acmeCred is a credential pinned to the acme project: acme's own.
const acmeCred = "acme-credential-token-0123456789abcdef" //nolint:gosec // test-only credential

type hostCredsHarness struct {
	authz workspacev1connect.AuthzServiceClient
	admin workspacev1connect.AdminServiceClient
	ws    workspacev1connect.WorkspaceServiceClient
}

func newHostCredsHarness(t *testing.T, repo service.Repository) *hostCredsHarness {
	t.Helper()
	srv, err := workspaceserver.New(context.Background(), workspaceserver.Options{
		Logger: zaptest.NewLogger(t),
		Repo:   repo,
		Config: workspaceserver.Config{
			DefaultProjectID:   "default",
			ServiceAuthTokens:  []string{svcToken},
			ServiceCredentials: []middleware.ServiceCredential{{Token: acmeCred, Name: "acme-backend", ProjectID: "acme"}},
			AdminAPISecret:     adminSecret,
		},
	})
	if err != nil {
		t.Fatalf("server new: %v", err)
	}
	t.Cleanup(srv.Close)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return &hostCredsHarness{
		authz: workspacev1connect.NewAuthzServiceClient(hs.Client(), hs.URL),
		admin: workspacev1connect.NewAdminServiceClient(hs.Client(), hs.URL),
		ws:    workspacev1connect.NewWorkspaceServiceClient(hs.Client(), hs.URL),
	}
}

func grantRequest(project string) *workspacev1.WriteRelationTuplesRequest {
	return &workspacev1.WriteRelationTuplesRequest{
		ProjectId: project,
		Updates: []*workspacev1.TupleUpdate{{
			Op:    workspacev1.TupleUpdate_OP_INSERT,
			Tuple: &workspacev1.RelationTuple{Namespace: "doc", ObjectId: "d1", Relation: "viewer", Subject: subjUser("alice")},
		}},
	}
}

// TestHostCredentialCannotReachAnotherCustomersProject is the end-to-end
// regression for the cross-project leak: the host's flat token used to read and
// write any project by naming it. It is now refused in a project that has not
// opted in and in a project id nobody registered, while the project's own
// pinned credential keeps working; only the operator can opt a project in, and
// opting out cuts the host off again.
func TestHostCredentialCannotReachAnotherCustomersProject(t *testing.T) {
	h := newHostCredsHarness(t, nil)
	ctx := context.Background()

	if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "acme", Name: "Acme"})); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	got, err := h.admin.GetProject(ctx, reqAdmin(&workspacev1.GetProjectRequest{Id: "acme"}))
	if err != nil || got.Msg.Project.HostCredentials != workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_NONE {
		t.Fatalf("new project = %v, %v; want host_credentials NONE", got, err)
	}

	if _, err := h.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("acme"))); err != nil {
		t.Fatalf("acme's own credential: %v", err)
	}
	if _, err := h.authz.WriteRelationTuples(ctx, req(grantRequest("acme"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token write into acme = %v, want PermissionDenied", err)
	}
	if _, err := h.authz.Check(ctx, req(&workspacev1.CheckRequest{
		ProjectId: "acme", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token read of acme = %v, want PermissionDenied", err)
	}
	if _, err := h.authz.WriteRelationTuples(ctx, req(grantRequest("never-registered"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token write into an unregistered project = %v, want PermissionDenied", err)
	}
	// The acting-user RPCs and the project-wide export go through the same
	// admission as the authz data plane.
	if _, err := h.ws.ListWorkspaces(ctx, req(&workspacev1.ListWorkspacesRequest{ActingUserId: "alice", ProjectId: "acme"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token acting in acme = %v, want PermissionDenied", err)
	}
	if _, err := h.authz.ExportSubjectGrants(ctx, req(&workspacev1.ExportSubjectGrantsRequest{ProjectId: "acme", UserId: "alice"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token export from acme = %v, want PermissionDenied", err)
	}
	if _, err := h.ws.ListWorkspaces(ctx, reqTok(acmeCred, &workspacev1.ListWorkspacesRequest{ActingUserId: "alice", ProjectId: "acme"})); err != nil {
		t.Fatalf("acme's own credential acting in acme: %v", err)
	}
	if _, err := h.authz.ExportSubjectGrants(ctx, reqTok(acmeCred, &workspacev1.ExportSubjectGrantsRequest{ProjectId: "acme", UserId: "alice"})); err != nil {
		t.Fatalf("acme's own credential exporting from acme: %v", err)
	}

	// The opt-in is the operator's: it needs the admin secret.
	if _, err := h.admin.UpdateProject(ctx, req(&workspacev1.UpdateProjectRequest{
		Id: "acme", HostCredentials: hostOptIn,
	})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("opt-in without the admin secret = %v, want Unauthenticated", err)
	}
	if _, err := h.admin.UpdateProject(ctx, reqAdmin(&workspacev1.UpdateProjectRequest{Id: "acme", HostCredentials: hostOptIn})); err != nil {
		t.Fatalf("operator opt-in: %v", err)
	}
	resp, err := h.authz.Check(ctx, req(&workspacev1.CheckRequest{
		ProjectId: "acme", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	}))
	if err != nil || !resp.Msg.Allowed {
		t.Fatalf("host token after opt-in = %v, %v; want allowed", resp, err)
	}

	if _, err := h.admin.UpdateProject(ctx, reqAdmin(&workspacev1.UpdateProjectRequest{
		Id: "acme", HostCredentials: workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_NONE,
	})); err != nil {
		t.Fatalf("operator opt-out: %v", err)
	}
	if _, err := h.authz.WriteRelationTuples(ctx, req(grantRequest("acme"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token after opt-out = %v, want PermissionDenied", err)
	}
}

// TestHostCredentialsRejectsUnknownSource: a source value this server does not
// know is refused at write time rather than read as "unspecified".
func TestHostCredentialsRejectsUnknownSource(t *testing.T) {
	h := newHostCredsHarness(t, nil)
	ctx := context.Background()
	const unknown = workspacev1.HostDefaultSource(99)
	if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "acme", HostCredentials: unknown})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("CreateProject(unknown source) = %v, want InvalidArgument", err)
	}
	if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "acme"})); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := h.admin.UpdateProject(ctx, reqAdmin(&workspacev1.UpdateProjectRequest{Id: "acme", HostCredentials: unknown})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("UpdateProject(unknown source) = %v, want InvalidArgument", err)
	}
}

// TestUpgradeKeepsHostCallersWorking boots the server over a store written by
// an earlier version: a registered project with no host-credentials value and
// data in a project id nobody registered. The host token reached both before
// the upgrade and still does after it; a project created afterwards does not
// accept it.
func TestUpgradeKeepsHostCallersWorking(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	now := time.Now()
	if err := repo.CreateProject(ctx, &service.Project{ID: "legacy", Name: "Legacy", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	viewer := authz.Tuple{Namespace: "doc", ObjectID: "d1", Relation: "viewer", Subject: authz.Subject{UserID: "alice"}}
	for _, p := range []string{"legacy", "unregistered"} {
		if err := repo.WriteTuples(ctx, p, "", []authz.Tuple{viewer}, nil); err != nil {
			t.Fatalf("seed tuples %s: %v", p, err)
		}
	}

	h := newHostCredsHarness(t, repo)
	for _, p := range []string{"legacy", "unregistered"} {
		resp, err := h.authz.Check(ctx, req(&workspacev1.CheckRequest{
			ProjectId: p, Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		if err != nil || !resp.Msg.Allowed {
			t.Fatalf("host token on pre-upgrade project %q = %v, %v; want allowed", p, resp, err)
		}
	}

	if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "fresh", Name: "Fresh"})); err != nil {
		t.Fatalf("CreateProject fresh: %v", err)
	}
	if _, err := h.authz.WriteRelationTuples(ctx, req(grantRequest("fresh"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("host token on a project created after the upgrade = %v, want PermissionDenied", err)
	}
}
