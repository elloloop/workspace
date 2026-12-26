package service_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

type readCountingRepo struct {
	*memory.Store
	reads atomic.Int64
}

func (r *readCountingRepo) ListSubjects(ctx context.Context, projectID, tenantID, namespace, objectID, relation string) ([]authz.Subject, error) {
	r.reads.Add(1)
	return r.Store.ListSubjects(ctx, projectID, tenantID, namespace, objectID, relation)
}

// TestBatchCheckReadsEachRelationOnce pins the cost of naming many people: it
// grows with the relations asked about, not with the people.
func TestBatchCheckReadsEachRelationOnce(t *testing.T) {
	ctx := context.Background()
	repo := &readCountingRepo{Store: memory.New()}
	member := []authz.Tuple{{
		Namespace: "workspace", ObjectID: "w1", Relation: "member", Subject: authz.Subject{UserID: "u7"},
	}}
	if err := repo.WriteTuples(ctx, "default", "", member, nil); err != nil {
		t.Fatal(err)
	}
	svc := service.New(repo, nil, nil)
	p := service.Principal{ProjectID: "default"}
	items := make([]service.BatchCheckItem, 30)
	for i := range items {
		items[i] = service.BatchCheckItem{Namespace: "workspace", ObjectID: "w1", Relation: "member", SubjectUserID: fmt.Sprintf("u%d", i)}
	}
	batch := func(wantMember bool) {
		t.Helper()
		repo.reads.Store(0)
		results, err := svc.BatchCheck(ctx, p, items)
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range results {
			if r.Err != nil || r.Allowed != (wantMember && i == 7) {
				t.Errorf("u%d = %+v", i, r)
			}
		}
		// member is its own tuples, admin's and owner's.
		if got := repo.reads.Load(); got != 3 {
			t.Errorf("a batch of %d people made %d reads, want 3", len(items), got)
		}
	}
	batch(true)
	if err := repo.WriteTuples(ctx, "default", "", nil, member); err != nil {
		t.Fatal(err)
	}
	batch(false) // the next batch sees that u7 was removed
}
