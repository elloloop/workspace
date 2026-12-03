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
	"github.com/elloloop/workspace/workspaceserver"
)

// hostDefaultTenant is the host's GATEWAY_DEFAULT_TENANT_ID in these tests.
const hostDefaultTenant = "host-tenant"

func newDefaultTenantHarness(t *testing.T, repo service.Repository) *hostCredsHarness {
	t.Helper()
	srv, err := workspaceserver.New(context.Background(), workspaceserver.Options{
		Logger: zaptest.NewLogger(t),
		Repo:   repo,
		Config: workspaceserver.Config{
			DefaultProjectID:  "default",
			DefaultTenantID:   hostDefaultTenant,
			ServiceAuthTokens: []string{svcToken},
			// acme's own backend, pinned to acme.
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
	}
}

// landedIn grants alice doc:d1 viewer in project without a tenant_id and
// reports which of the candidate tenants the grant landed in.
func (h *hostCredsHarness) landedIn(t *testing.T, project string, candidates ...string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := h.authz.WriteRelationTuples(ctx, req(grantRequest(project))); err != nil {
		t.Fatalf("grant in %s: %v", project, err)
	}
	for _, tenant := range candidates {
		resp, err := h.authz.Check(ctx, req(&workspacev1.CheckRequest{
			ProjectId: project, TenantId: tenant, Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		if err != nil {
			t.Fatalf("Check %s/%q: %v", project, tenant, err)
		}
		if resp.Msg.Allowed {
			return tenant
		}
	}
	t.Fatalf("grant in %s landed in none of %q", project, candidates)
	return ""
}

// TestHostDefaultTenantStaysOutOfOtherProjects is the end-to-end regression
// for the host's default tenant deciding where every project's tenant-less
// requests landed. A customer's project that did not opt in now lands in the
// empty tenant, a project with its own default lands in it, and only a project
// the operator opted in uses the host's.
func TestHostDefaultTenantStaysOutOfOtherProjects(t *testing.T) {
	h := newDefaultTenantHarness(t, nil)
	ctx := context.Background()
	creates := []*workspacev1.CreateProjectRequest{
		{Id: "acme", Name: "Acme", HostCredentials: hostOptIn},
		{
			Id: "globex", Name: "Globex", HostCredentials: hostOptIn,
			DefaultTenant: workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_PROJECT, DefaultTenantId: "globex-main",
		},
	}
	for _, c := range creates {
		if _, err := h.admin.CreateProject(ctx, reqAdmin(c)); err != nil {
			t.Fatalf("CreateProject %s: %v", c.Id, err)
		}
	}
	got, err := h.admin.GetProject(ctx, reqAdmin(&workspacev1.GetProjectRequest{Id: "acme"}))
	if err != nil || got.Msg.Project.DefaultTenant != workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_NONE {
		t.Fatalf("new project = %v, %v; want default_tenant NONE", got, err)
	}

	if tenant := h.landedIn(t, "acme", "", hostDefaultTenant); tenant != "" {
		t.Fatalf("acme's tenant-less grant landed in %q, want the empty tenant", tenant)
	}
	if tenant := h.landedIn(t, "globex", "globex-main", hostDefaultTenant, ""); tenant != "globex-main" {
		t.Fatalf("globex's tenant-less grant landed in %q, want its own default", tenant)
	}
	if tenant := h.landedIn(t, "default", hostDefaultTenant, ""); tenant != hostDefaultTenant {
		t.Fatalf("the host's default project landed in %q, want the host's default tenant", tenant)
	}

	if _, err := h.admin.UpdateProject(ctx, reqAdmin(&workspacev1.UpdateProjectRequest{
		Id: "globex", DefaultTenant: workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_HOST_DEFAULT,
	})); err != nil {
		t.Fatalf("opt globex in: %v", err)
	}
	got, err = h.admin.GetProject(ctx, reqAdmin(&workspacev1.GetProjectRequest{Id: "globex"}))
	if err != nil || got.Msg.Project.DefaultTenant != workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_HOST_DEFAULT || got.Msg.Project.DefaultTenantId != "" {
		t.Fatalf("globex after opt-in = %v, %v", got, err)
	}
}

// TestPinnedCallerLandsInItsOwnProjectsDefaultTenant: a credential pinned to
// one project that names another project_id still acts in its own project,
// and a tenant-less write lands in its own project's default tenant, not in
// the named project's.
func TestPinnedCallerLandsInItsOwnProjectsDefaultTenant(t *testing.T) {
	h := newDefaultTenantHarness(t, nil)
	ctx := context.Background()
	project := workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_PROJECT
	for _, c := range []*workspacev1.CreateProjectRequest{
		{Id: "acme", Name: "Acme", DefaultTenant: project, DefaultTenantId: "acme-main"},
		{Id: "globex", Name: "Globex", HostCredentials: hostOptIn, DefaultTenant: project, DefaultTenantId: "globex-main"},
	} {
		if _, err := h.admin.CreateProject(ctx, reqAdmin(c)); err != nil {
			t.Fatalf("CreateProject %s: %v", c.Id, err)
		}
	}
	if _, err := h.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("globex"))); err != nil {
		t.Fatalf("acme's credential naming globex: %v", err)
	}
	allowed := func(t *testing.T, token, project, tenant string) bool {
		t.Helper()
		resp, err := h.authz.Check(ctx, reqTok(token, &workspacev1.CheckRequest{
			ProjectId: project, TenantId: tenant, Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		if err != nil {
			t.Fatalf("Check %s/%q: %v", project, tenant, err)
		}
		return resp.Msg.Allowed
	}
	if !allowed(t, acmeCred, "acme", "acme-main") {
		t.Fatal("the grant did not land in acme's own default tenant")
	}
	for _, tenant := range []string{"globex-main", hostDefaultTenant} {
		if allowed(t, svcToken, "globex", tenant) {
			t.Fatalf("acme's grant landed in globex tenant %q", tenant)
		}
	}
}

// TestDefaultTenantRefusesBadValues: the admin API refuses, at write time, a
// project source with no tenant id, a tenant id with another source, a value
// the wire does not define, and PROJECT for host_credentials.
func TestDefaultTenantRefusesBadValues(t *testing.T) {
	h := newDefaultTenantHarness(t, nil)
	ctx := context.Background()
	bad := []*workspacev1.CreateProjectRequest{
		{Id: "a1", DefaultTenant: workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_PROJECT},
		{Id: "a2", DefaultTenant: workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_NONE, DefaultTenantId: "t1"},
		{Id: "a3", DefaultTenantId: "t1"},
		{Id: "a4", DefaultTenant: workspacev1.HostDefaultSource(99)},
		{Id: "a5", HostCredentials: workspacev1.HostDefaultSource_HOST_DEFAULT_SOURCE_PROJECT},
	}
	for _, c := range bad {
		if _, err := h.admin.CreateProject(ctx, reqAdmin(c)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("CreateProject %+v = %v, want InvalidArgument", c, err)
		}
	}
	if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "acme"})); err != nil {
		t.Fatalf("CreateProject acme: %v", err)
	}
	if _, err := h.admin.UpdateProject(ctx, reqAdmin(&workspacev1.UpdateProjectRequest{Id: "acme", DefaultTenantId: "t1"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("UpdateProject with a tenant id and no source = %v, want InvalidArgument", err)
	}
}

// TestUpgradeKeepsHostDefaultTenant: a deployment that ran with
// GATEWAY_DEFAULT_TENANT_ID before the setting existed keeps its existing
// projects landing there; a project created afterwards does not.
func TestUpgradeKeepsHostDefaultTenant(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	now := time.Now()
	if err := repo.CreateProject(ctx, &service.Project{ID: "legacy", Name: "Legacy", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	h := newDefaultTenantHarness(t, repo)
	if tenant := h.landedIn(t, "legacy", hostDefaultTenant, ""); tenant != hostDefaultTenant {
		t.Fatalf("pre-upgrade project landed in %q, want the host's default tenant", tenant)
	}
	if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "fresh", HostCredentials: hostOptIn})); err != nil {
		t.Fatalf("CreateProject fresh: %v", err)
	}
	if tenant := h.landedIn(t, "fresh", hostDefaultTenant, ""); tenant != "" {
		t.Fatalf("a project created after the upgrade landed in %q, want the empty tenant", tenant)
	}
}
