package connect

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/internal/config"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
)

// countingRepo counts project lookups, the store work a request does before
// its caller is admitted, and fails them while down is set.
type countingRepo struct {
	*memory.Store
	gets atomic.Int64
	down atomic.Bool
}

var errStoreDown = errors.New("store down")

func (r *countingRepo) GetProject(ctx context.Context, id string) (*service.Project, error) {
	r.gets.Add(1)
	if r.down.Load() {
		return nil, errStoreDown
	}
	return r.Store.GetProject(ctx, id)
}

// TestRefusedCallerIsCutOffBeforeTheStore is the regression for a caller that
// names made-up project ids: each one is refused, but each used to cost a
// store lookup first, without limit. A caller is now cut off once its refusal
// budget is spent, before its requests resolve any project, while another
// caller is unaffected.
func TestRefusedCallerIsCutOffBeforeTheStore(t *testing.T) {
	const budget = 60
	repo := &countingRepo{Store: memory.New()}
	svc := service.New(repo, nil, nil)
	if err := svc.EnsureDefaultProject(context.Background(), testDefaultProject); err != nil {
		t.Fatalf("seed default project: %v", err)
	}
	h := mustHandlerWith(t, svc, config.Config{RefusedRequestLimitPerMinute: budget})
	check := func(ctx context.Context, project string) error {
		_, err := h.Check(ctx, connect.NewRequest(&workspacev1.CheckRequest{
			ProjectId: project, Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		return err
	}

	flooder := middleware.WithCallerKey(context.Background(), "credential:flooder")
	before := repo.gets.Load()
	refused, cutOff := 0, 0
	for i := range 5 * budget {
		switch code := connect.CodeOf(check(flooder, fmt.Sprintf("made-up-%d", i))); code {
		case connect.CodePermissionDenied:
			refused++
		case connect.CodeResourceExhausted:
			cutOff++
		default:
			t.Fatalf("request %d: code %v", i, code)
		}
	}
	if refused != budget || cutOff != 4*budget {
		t.Fatalf("refused %d and cut off %d, want %d and %d", refused, cutOff, budget, 4*budget)
	}
	if lookups := repo.gets.Load() - before; lookups > budget {
		t.Fatalf("the store saw %d project lookups, want at most the budget (%d)", lookups, budget)
	}

	other := middleware.WithCallerKey(context.Background(), "credential:other")
	if err := check(other, testDefaultProject); err != nil {
		t.Fatalf("another caller after the flood: %v", err)
	}
}

// TestOneProjectsRefusalsDoNotThrottleACallerElsewhere is the regression for
// the refusal budget keyed per caller alone: a host caller that one project
// kept refusing (it did not opt in to host credentials) was cut off in every
// project. The budget is now per caller and project.
func TestOneProjectsRefusalsDoNotThrottleACallerElsewhere(t *testing.T) {
	const budget = 60
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil)
	if err := svc.EnsureDefaultProject(ctx, testDefaultProject); err != nil {
		t.Fatalf("seed default project: %v", err)
	}
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "globex", HostCredentials: service.SourceNone}); err != nil {
		t.Fatalf("CreateProject globex: %v", err)
	}
	h := mustHandlerWith(t, svc, config.Config{RefusedRequestLimitPerMinute: budget})
	host := middleware.WithCallerKey(ctx, "credential:host")
	check := func(project string) error {
		_, err := h.Check(host, connect.NewRequest(&workspacev1.CheckRequest{
			ProjectId: project, Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		return err
	}

	for i := range budget {
		if code := connect.CodeOf(check("globex")); code != connect.CodePermissionDenied {
			t.Fatalf("refusal %d in globex = %v, want PermissionDenied", i, code)
		}
	}
	if code := connect.CodeOf(check("globex")); code != connect.CodeResourceExhausted {
		t.Fatalf("globex past the budget = %v, want ResourceExhausted", code)
	}
	if err := check(testDefaultProject); err != nil {
		t.Fatalf("the same caller in a project that admits it: %v", err)
	}
}

// TestStoreErrorsDoNotSpendTheRefusalBudget: a request that fails because the
// store cannot be read was not refused by any project, so it spends nothing;
// once the store is back the caller is served.
func TestStoreErrorsDoNotSpendTheRefusalBudget(t *testing.T) {
	const budget = 60
	ctx := context.Background()
	repo := &countingRepo{Store: memory.New()}
	svc := service.New(repo, nil, nil)
	if err := svc.EnsureDefaultProject(ctx, testDefaultProject); err != nil {
		t.Fatalf("seed default project: %v", err)
	}
	h := mustHandlerWith(t, svc, config.Config{RefusedRequestLimitPerMinute: budget})
	caller := middleware.WithCallerKey(ctx, "credential:host")
	// A tenant id skips the default-tenant lookup, so the store error
	// surfaces in admission itself.
	check := func(project string) error {
		_, err := h.Check(caller, connect.NewRequest(&workspacev1.CheckRequest{
			ProjectId: project, TenantId: "t1", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		return err
	}
	repo.down.Store(true)
	for i := range 3 * budget {
		if code := connect.CodeOf(check("globex")); code == connect.CodeResourceExhausted || code == connect.CodePermissionDenied {
			t.Fatalf("request %d with the store down = %v; a store error must not count as a refusal", i, code)
		}
	}
	repo.down.Store(false)
	if err := check(testDefaultProject); err != nil {
		t.Fatalf("after the store recovered: %v", err)
	}
}
