package service

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/elloloop/workspace/internal/negcache"
	"github.com/elloloop/workspace/pkg/authz"
)

// fakeProjectRepo satisfies Repository via an embedded (nil) interface and only
// implements the project reads the resolver touches; any other call would panic,
// which is the point — the resolver must read nothing else.
type fakeProjectRepo struct {
	Repository
	projects map[string]*Project
	getCalls int
}

func (f *fakeProjectRepo) GetProject(_ context.Context, id string) (*Project, error) {
	f.getCalls++
	if p, ok := f.projects[id]; ok {
		return p, nil
	}
	return nil, ErrNotFound
}

func newTestResolver(repo Repository) *modelResolver {
	r := newModelResolver(repo)
	r.ttl = time.Minute
	r.max = 8
	r.missing = negcache.New(r.ttl, r.max)
	return r
}

func TestResolverUnknownProjectsShareDefaultModel(t *testing.T) {
	r := newTestResolver(&fakeProjectRepo{projects: map[string]*Project{}})
	ctx := context.Background()

	e, err := r.resolve(ctx, "ghost")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if e.model != nil {
		t.Fatalf("unknown project should cache a nil model (shared default), got a per-key map")
	}
	// modelOrDefault hands back the single shared instance, not a fresh copy.
	if got := e.modelOrDefault(); len(got) != len(sharedDefaultModel) {
		t.Fatalf("unknown project model = %v, want the shared default", got)
	}
}

func TestResolverCacheIsBounded(t *testing.T) {
	r := newTestResolver(&fakeProjectRepo{projects: map[string]*Project{}})
	ctx := context.Background()
	for i := 0; i < 200; i++ {
		if _, err := r.ModelFor(ctx, "p"+strconv.Itoa(i)); err != nil {
			t.Fatalf("ModelFor: %v", err)
		}
	}
	r.mu.Lock()
	n := len(r.cache)
	r.mu.Unlock()
	if n > r.max {
		t.Fatalf("cache grew to %d entries, want <= cap %d (memory-amplification guard)", n, r.max)
	}
	if m := r.missing.Len(); m > r.max {
		t.Fatalf("negative cache grew to %d entries, want <= cap %d", m, r.max)
	}
}

// TestResolverMissingProjectsSkipTheStore is the regression for made-up
// project ids reaching the store on every request, before the caller is even
// admitted: a missing id is looked up once per TTL, it never evicts a project
// that exists, and creating the project makes it visible at once.
func TestResolverMissingProjectsSkipTheStore(t *testing.T) {
	repo := &fakeProjectRepo{projects: map[string]*Project{"acme": {ID: "acme", Status: ProjectActive}}}
	r := newTestResolver(repo)
	ctx := context.Background()

	if _, err := r.resolve(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if _, err := r.resolve(ctx, "made-up"); err != nil {
			t.Fatal(err)
		}
	}
	if repo.getCalls != 2 {
		t.Fatalf("GetProject calls = %d, want 2 (acme once, the made-up id once)", repo.getCalls)
	}
	for i := range 10 * r.max {
		if _, err := r.resolve(ctx, "made-up-"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	calls := repo.getCalls
	if e, err := r.resolve(ctx, "acme"); err != nil || !e.exists || repo.getCalls != calls {
		t.Fatalf("acme after a flood of made-up ids = %+v, %v, %d new loads; want it still cached", e, err, repo.getCalls-calls)
	}

	repo.projects["made-up"] = &Project{ID: "made-up", Status: ProjectActive}
	r.invalidate("made-up")
	if e, err := r.resolve(ctx, "made-up"); err != nil || !e.exists {
		t.Fatalf("a project created after it was missing = %+v, %v; want it found", e, err)
	}
}

func TestResolverTTLExpiry(t *testing.T) {
	repo := &fakeProjectRepo{projects: map[string]*Project{}}
	r := newTestResolver(repo)
	now := time.Unix(0, 0)
	r.now = func() time.Time { return now }
	ctx := context.Background()

	if _, err := r.ModelFor(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ModelFor(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if repo.getCalls != 1 {
		t.Fatalf("within TTL GetProject calls = %d, want 1 (cached)", repo.getCalls)
	}
	now = now.Add(2 * r.ttl) // expire the entry
	if _, err := r.ModelFor(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if repo.getCalls != 2 {
		t.Fatalf("after TTL GetProject calls = %d, want 2 (re-resolved)", repo.getCalls)
	}
}

func TestResolverReportsSuspended(t *testing.T) {
	repo := &fakeProjectRepo{projects: map[string]*Project{
		"live": {ID: "live", Status: ProjectActive},
		"dead": {ID: "dead", Status: ProjectSuspended},
	}}
	r := newTestResolver(repo)
	ctx := context.Background()

	suspended := func(id string) bool {
		e, err := r.resolve(ctx, id)
		if err != nil {
			t.Fatalf("resolve(%s): %v", id, err)
		}
		return e.suspended
	}
	if suspended("live") {
		t.Fatal("active project reported suspended")
	}
	if !suspended("dead") {
		t.Fatal("suspended project not reported suspended")
	}
	if suspended("ghost") {
		t.Fatal("unknown project reported suspended")
	}
}

func TestResolverConfiguredModelOverlaysDefaults(t *testing.T) {
	custom := authz.Model{"course": {"viewer": {}}}
	repo := &fakeProjectRepo{projects: map[string]*Project{
		"pro": {ID: "pro", Status: ProjectActive, Model: custom},
	}}
	r := newTestResolver(repo)

	m, err := r.ModelFor(context.Background(), "pro")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m["course"]; !ok {
		t.Fatal("custom namespace missing")
	}
	if _, ok := m["workspace"]; !ok {
		t.Fatal("built-in workspace namespace lost under custom model (overlay broken)")
	}
}
