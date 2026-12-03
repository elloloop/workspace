package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap/zaptest"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/gen/go/workspace/v1/workspacev1connect"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/workspaceserver"
)

// TestUpgradeFromUnauthenticatedDeployment: a deployment that ran with no
// credential trusted every caller as the host. Its first boot of this release
// refuses every RPC, but the host-credentials upgrade still counts those
// callers, so once the operator configures a host token it reaches the
// projects that existed.
func TestUpgradeFromUnauthenticatedDeployment(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	now := time.Now()
	if err := repo.CreateProject(ctx, &service.Project{ID: "legacy", Name: "Legacy", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	empty, err := workspaceserver.New(ctx, workspaceserver.Options{Logger: zaptest.NewLogger(t), Repo: repo, Config: workspaceserver.Config{DefaultProjectID: "default"}})
	if err != nil {
		t.Fatalf("first boot with no credential: %v", err)
	}
	empty.Close()

	h := newHostCredsHarness(t, repo)
	if _, err := h.authz.WriteRelationTuples(ctx, req(grantRequest("legacy"))); err != nil {
		t.Fatalf("host token on a project from the unauthenticated deployment: %v", err)
	}
}

func newAuthModeServer(t *testing.T, cfg workspaceserver.Config) (*httptest.Server, error) {
	t.Helper()
	srv, err := workspaceserver.New(context.Background(), workspaceserver.Options{Logger: zaptest.NewLogger(t), Config: cfg})
	if err != nil {
		return nil, err
	}
	t.Cleanup(srv.Close)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs, nil
}

func checkDefault(hs *httptest.Server) error {
	c := workspacev1connect.NewAuthzServiceClient(hs.Client(), hs.URL)
	_, err := c.Check(context.Background(), connect.NewRequest(&workspacev1.CheckRequest{
		Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	}))
	return err
}

// TestNoCredentialsRefusesEveryRPC is the end-to-end regression for the
// accidental open service: a server with no credential configured used to
// trust every caller. It now refuses every RPC, while health still answers.
func TestNoCredentialsRefusesEveryRPC(t *testing.T) {
	hs, err := newAuthModeServer(t, workspaceserver.Config{DefaultProjectID: "default"})
	if err != nil {
		t.Fatalf("server new: %v", err)
	}
	if err := checkDefault(hs); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("Check with no credentials configured = %v, want Unauthenticated", err)
	}
	resp, err := hs.Client().Get(hs.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %v, %v", resp, err)
	}
	_ = resp.Body.Close()
}

// TestInsecureNoAuthNeedsLoopback: the development mode starts only on a
// loopback listener with no credential beside it, and then serves a loopback
// caller without one.
func TestInsecureNoAuthNeedsLoopback(t *testing.T) {
	refused := []workspaceserver.Config{
		{DefaultProjectID: "default", InsecureNoAuth: true},
		{DefaultProjectID: "default", InsecureNoAuth: true, ListenHost: "0.0.0.0"},
		{DefaultProjectID: "default", InsecureNoAuth: true, ListenHost: "127.0.0.1", ServiceAuthTokens: []string{svcToken}},
	}
	for _, cfg := range refused {
		if _, err := newAuthModeServer(t, cfg); err == nil {
			t.Fatalf("server started in no-auth mode with listen host %q and %d tokens", cfg.ListenHost, len(cfg.ServiceAuthTokens))
		}
	}
	hs, err := newAuthModeServer(t, workspaceserver.Config{DefaultProjectID: "default", InsecureNoAuth: true, ListenHost: "127.0.0.1"})
	if err != nil {
		t.Fatalf("no-auth on loopback refused: %v", err)
	}
	if err := checkDefault(hs); err != nil {
		t.Fatalf("loopback caller in no-auth mode: %v", err)
	}
}
