package connect

import (
	"context"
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
// its caller is admitted.
type countingRepo struct {
	*memory.Store
	gets atomic.Int64
}

func (r *countingRepo) GetProject(ctx context.Context, id string) (*service.Project, error) {
	r.gets.Add(1)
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
