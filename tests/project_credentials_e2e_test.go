package tests

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap/zaptest"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/gen/go/workspace/v1/workspacev1connect"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/workspaceserver"
)

func newCredentialsHarness(t *testing.T, repo service.Repository, creds []middleware.ServiceCredential) *hostCredsHarness {
	t.Helper()
	return newCredentialsHarnessWithTokens(t, repo, []string{svcToken}, creds)
}

func credentialsServer(t *testing.T, repo service.Repository, tokens []string, creds []middleware.ServiceCredential) (*workspaceserver.Server, error) {
	t.Helper()
	return workspaceserver.New(context.Background(), workspaceserver.Options{
		Logger: zaptest.NewLogger(t),
		Repo:   repo,
		Config: workspaceserver.Config{
			DefaultProjectID:   "default",
			ServiceAuthTokens:  tokens,
			ServiceCredentials: creds,
			AdminAPISecret:     adminSecret,
		},
	})
}

func newCredentialsHarnessWithTokens(t *testing.T, repo service.Repository, tokens []string, creds []middleware.ServiceCredential) *hostCredsHarness {
	t.Helper()
	srv, err := credentialsServer(t, repo, tokens, creds)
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

// checkAs reports whether token is accepted, and whether alice can view
// doc:d1 in the project the token acts in.
func (h *hostCredsHarness) checkAs(token string) (bool, error) {
	resp, err := h.authz.Check(context.Background(), reqTok(token, &workspacev1.CheckRequest{
		ProjectId: "globex", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	}))
	if err != nil {
		return false, err
	}
	return resp.Msg.Allowed, nil
}

// TestStoredProjectCredentials: the operator issues a project's credential
// through the admin API; it acts only in its project whatever the request
// names, is never readable again, rotates with an overlap, and stops at once
// when revoked.
func TestStoredProjectCredentials(t *testing.T) {
	h := newCredentialsHarness(t, nil, nil)
	ctx := context.Background()
	for _, id := range []string{"acme", "globex"} {
		if _, err := h.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: id})); err != nil {
			t.Fatalf("CreateProject %s: %v", id, err)
		}
	}
	if _, err := h.admin.CreateServiceCredential(ctx, connect.NewRequest(&workspacev1.CreateServiceCredentialRequest{ProjectId: "acme", Name: "x"})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("CreateServiceCredential without the admin secret = %v, want Unauthenticated", err)
	}
	created, err := h.admin.CreateServiceCredential(ctx, reqAdmin(&workspacev1.CreateServiceCredentialRequest{ProjectId: "acme", Name: "acme-backend"}))
	if err != nil {
		t.Fatalf("CreateServiceCredential: %v", err)
	}
	token := created.Msg.Token
	cred := created.Msg.Credential

	// The credential writes while naming another project: the grant lands in
	// acme, and globex is untouched.
	if _, err := h.authz.WriteRelationTuples(ctx, reqTok(token, grantRequest("globex"))); err != nil {
		t.Fatalf("grant with the stored credential: %v", err)
	}
	if allowed, err := h.checkAs(token); err != nil || !allowed {
		t.Fatalf("the credential's own project = %v, %v; want allowed", allowed, err)
	}
	inAcme, err := h.authz.Check(ctx, reqTok(token, &workspacev1.CheckRequest{
		ProjectId: "acme", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	}))
	if err != nil || !inAcme.Msg.Allowed {
		t.Fatalf("grant not in acme: %v, %v", inAcme, err)
	}

	listed, err := h.admin.ListServiceCredentials(ctx, reqAdmin(&workspacev1.ListServiceCredentialsRequest{ProjectId: "acme"}))
	if err != nil || len(listed.Msg.Credentials) != 1 || listed.Msg.Credentials[0].Id != cred.Id {
		t.Fatalf("ListServiceCredentials = %v, %v", listed, err)
	}
	if strings.Contains(listed.Msg.String(), token) {
		t.Fatal("a listed credential carries its token")
	}

	rotated, err := h.admin.RotateServiceCredential(ctx, reqAdmin(&workspacev1.RotateServiceCredentialRequest{
		ProjectId: "acme", Id: cred.Id, OverlapSeconds: 3600,
	}))
	if err != nil || rotated.Msg.Previous.ExpiresAt == nil || rotated.Msg.Credential.Name != "acme-backend" {
		t.Fatalf("RotateServiceCredential = %v, %v", rotated, err)
	}
	for _, tok := range []string{token, rotated.Msg.Token} {
		if _, err := h.checkAs(tok); err != nil {
			t.Fatalf("token during the overlap: %v", err)
		}
	}
	if _, err := h.admin.RotateServiceCredential(ctx, reqAdmin(&workspacev1.RotateServiceCredentialRequest{
		ProjectId: "acme", Id: cred.Id, OverlapSeconds: 8 * 24 * 3600,
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("overlap past the maximum = %v, want InvalidArgument", err)
	}

	if _, err := h.admin.RevokeServiceCredential(ctx, reqAdmin(&workspacev1.RevokeServiceCredentialRequest{ProjectId: "globex", Id: rotated.Msg.Credential.Id})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("revoke through another project = %v, want NotFound", err)
	}
	if _, err := h.admin.RevokeServiceCredential(ctx, reqAdmin(&workspacev1.RevokeServiceCredentialRequest{ProjectId: "acme", Id: rotated.Msg.Credential.Id})); err != nil {
		t.Fatalf("RevokeServiceCredential: %v", err)
	}
	if _, err := h.checkAs(rotated.Msg.Token); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("revoked credential = %v, want Unauthenticated", err)
	}
	if _, err := h.admin.CreateServiceCredential(ctx, reqAdmin(&workspacev1.CreateServiceCredentialRequest{ProjectId: "never-registered", Name: "x"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("credential for an unregistered project = %v, want NotFound", err)
	}
}

// TestConfiguredProjectCredentialsImportedOnce is the end-to-end regression
// for project credentials living in configuration: the first boot imports the
// pinned GATEWAY_SERVICE_CREDENTIALS entries into the store; later boots do not
// read them, so a credential keeps working once removed from configuration,
// and one revoked through the admin API does not come back from it.
func TestConfiguredProjectCredentialsImportedOnce(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	configured := []middleware.ServiceCredential{{Token: acmeCred, Name: "acme-backend", ProjectID: "acme"}}

	first := newCredentialsHarness(t, repo, configured)
	if _, err := first.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("acme"))); err != nil {
		t.Fatalf("imported credential on first boot: %v", err)
	}
	listed, err := first.admin.ListServiceCredentials(ctx, reqAdmin(&workspacev1.ListServiceCredentialsRequest{ProjectId: "acme"}))
	if err != nil || len(listed.Msg.Credentials) != 1 {
		t.Fatalf("imported credential not stored: %v, %v", listed, err)
	}

	removed := newCredentialsHarness(t, repo, nil)
	if _, err := removed.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("acme"))); err != nil {
		t.Fatalf("stored credential after its entry was removed: %v", err)
	}
	if _, err := removed.admin.RevokeServiceCredential(ctx, reqAdmin(&workspacev1.RevokeServiceCredentialRequest{
		ProjectId: "acme", Id: listed.Msg.Credentials[0].Id,
	})); err != nil {
		t.Fatalf("RevokeServiceCredential: %v", err)
	}

	stillConfigured := newCredentialsHarness(t, repo, configured)
	if _, err := stillConfigured.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("acme"))); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("revoked credential still configured = %v, want Unauthenticated", err)
	}
}

// TestProjectTokenListedAsHostTokenStaysTheProjects is the end-to-end
// regression for a project's token also listed as a host token, as an earlier
// README advised. The host token was checked first, so the project's backend
// acted as the host in every project that opted in, and revoking its
// credential changed nothing. Configuring both now fails startup; a stored
// credential whose token is later listed as a host token still acts only in
// its project, and once revoked is refused.
func TestProjectTokenListedAsHostTokenStaysTheProjects(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	pinned := []middleware.ServiceCredential{{Token: acmeCred, Name: "acme-backend", ProjectID: "acme"}}

	_, err := credentialsServer(t, repo, []string{svcToken, acmeCred}, pinned)
	if err == nil {
		t.Fatal("a pinned token also listed in GATEWAY_SERVICE_AUTH_TOKENS booted")
	}
	if strings.Contains(err.Error(), acmeCred) || !strings.Contains(err.Error(), "acme-backend") {
		t.Fatalf("boot error %q must name the entry and never the token", err)
	}

	// Stored on a first boot, then moved to the flat host list.
	first := newCredentialsHarness(t, repo, pinned)
	listed, err := first.admin.ListServiceCredentials(ctx, reqAdmin(&workspacev1.ListServiceCredentialsRequest{ProjectId: "acme"}))
	if err != nil || len(listed.Msg.Credentials) != 1 {
		t.Fatalf("imported credential not stored: %v, %v", listed, err)
	}
	if _, err := first.admin.CreateProject(ctx, reqAdmin(&workspacev1.CreateProjectRequest{Id: "globex", Name: "Globex", HostCredentials: hostOptIn})); err != nil {
		t.Fatalf("CreateProject globex: %v", err)
	}
	moved := newCredentialsHarnessWithTokens(t, repo, []string{svcToken, acmeCred}, nil)

	if _, err := moved.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("globex"))); err != nil {
		t.Fatalf("acme's token naming globex: %v", err)
	}
	inGlobex, err := moved.authz.Check(ctx, req(&workspacev1.CheckRequest{
		ProjectId: "globex", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	}))
	if err != nil || inGlobex.Msg.Allowed {
		t.Fatalf("acme's token wrote into globex as the host: %v, %v", inGlobex, err)
	}
	inAcme, err := moved.authz.Check(ctx, reqTok(acmeCred, &workspacev1.CheckRequest{
		ProjectId: "acme", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	}))
	if err != nil || !inAcme.Msg.Allowed {
		t.Fatalf("acme's grant did not land in acme: %v, %v", inAcme, err)
	}

	if _, err := moved.admin.RevokeServiceCredential(ctx, reqAdmin(&workspacev1.RevokeServiceCredentialRequest{
		ProjectId: "acme", Id: listed.Msg.Credentials[0].Id,
	})); err != nil {
		t.Fatalf("RevokeServiceCredential: %v", err)
	}
	if _, err := moved.authz.WriteRelationTuples(ctx, reqTok(acmeCred, grantRequest("globex"))); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("revoked token still listed as a host token = %v, want Unauthenticated", err)
	}
	if _, err := moved.authz.WriteRelationTuples(ctx, req(grantRequest("globex"))); err != nil {
		t.Fatalf("the host's own token after the revocation: %v", err)
	}
}
