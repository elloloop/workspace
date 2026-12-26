package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestSharingReads_ManyUsersOfOneObjectReadEachRelationOnce(t *testing.T) {
	r := &countingReader{fakeReader: &fakeReader{}}
	r.add("workspace", "w1", "owner", user("u0"))
	r.add("workspace", "w1", "member", user("u1"))
	sharing := NewEngine(nil, r).SharingReads()
	for i := range 30 {
		who := fmt.Sprintf("u%d", i)
		allowed, err := sharing.Check(context.Background(), "p", "", "workspace", "w1", "member", who, nil)
		if err != nil || allowed != (i < 2) {
			t.Fatalf("Check(%s) = %v, %v", who, allowed, err)
		}
	}
	// member is its own tuples, admin's and owner's.
	if r.n != 3 {
		t.Fatalf("30 checks made %d reads, want 3", r.n)
	}
}

// TestSharingReads_AnswersLikeTheEngineItCameFrom asks every question of a
// graph with nested groups, exclusion, conditional grants, a public grant and
// cycles, in one batch and one by one, under budgets that some of them exceed.
func TestSharingReads_AnswersLikeTheEngineItCameFrom(t *testing.T) {
	model := Model{
		"group": {"member": {}},
		"doc": {
			"parent":  {},
			"blocked": {},
			"owner":   {},
			"editor":  {Union: []Rewrite{{}, {Computed: "owner"}}},
			"viewer": {Union: []Rewrite{
				{},
				{Computed: "editor"},
				{TuplesetRelation: "parent", ComputedRelation: "viewer"},
			}},
			"reader": {Exclusion: &Exclusion{Include: Rewrite{Computed: "viewer"}, Exclude: Rewrite{Computed: "blocked"}}},
			"both":   {Intersection: []Rewrite{{Computed: "editor"}, {Computed: "viewer"}}},
		},
	}
	r := &fakeReader{}
	r.add("group", "all", "member", user("ann"))
	r.add("group", "all", "member", set("group", "some", "member"))
	r.add("group", "some", "member", user("bob"))
	r.add("group", "some", "member", set("group", "all", "member"))
	r.add("doc", "root", "viewer", set("group", "all", "member"))
	r.add("doc", "root", "blocked", user("bob"))
	r.add("doc", "child", "parent", set("doc", "root", "viewer"))
	r.add("doc", "child", "owner", user("cat"))
	r.add("doc", "child", "blocked", set("doc", "child", "blocked"))
	r.add("doc", "loop", "parent", set("doc", "loop", "viewer"))
	r.add("doc", "open", "viewer", Subject{Wildcard: true})

	var admitted, overBudget int
	for _, budget := range []int{0, 3, 6} {
		engine := NewEngine(StaticResolver(model), r).WithMaxReads(budget)
		sharing := engine.SharingReads()
		for _, object := range []string{"root", "child", "loop", "open", "missing"} {
			for relation := range model["doc"] {
				for _, who := range []string{"ann", "bob", "cat", "nobody"} {
					question := fmt.Sprintf("budget %d: doc:%s#%s@%s", budget, object, relation, who)
					want, wantErr := engine.Check(context.Background(), "p", "", "doc", object, relation, who, nil)
					got, err := sharing.Check(context.Background(), "p", "", "doc", object, relation, who, nil)
					if got != want || !errors.Is(err, wantErr) {
						t.Errorf("%s = %v, %v; one by one it is %v, %v", question, got, err, want, wantErr)
					}
					if want {
						admitted++
					}
					if errors.Is(wantErr, ErrEvalBudgetExceeded) {
						overBudget++
					}
				}
			}
		}
	}
	if admitted == 0 || overBudget == 0 {
		t.Fatalf("%d questions admitted and %d over budget: the graph does not cover both", admitted, overBudget)
	}
}

// echoReader stores one user per question, named after all of it.
type echoReader struct{}

func (echoReader) ListSubjects(_ context.Context, projectID, tenantID, namespace, objectID, relation string) ([]Subject, error) {
	return []Subject{user(fmt.Sprint(projectID, "/", tenantID, "/", namespace, "/", objectID, "/", relation))}, nil
}

func TestSharingReads_NeverAnswersOneQuestionWithAnothers(t *testing.T) {
	sharing := NewEngine(StaticResolver(Model{}), echoReader{}).SharingReads()
	questions := [][5]string{
		{"p1", "t1", "n1", "o1", "r1"},
		{"p2", "t1", "n1", "o1", "r1"},
		{"p1", "t2", "n1", "o1", "r1"},
		{"p1", "t1", "n2", "o1", "r1"},
		{"p1", "t1", "n1", "o2", "r1"},
		{"p1", "t1", "n1", "o1", "r2"},
	}
	for range 2 {
		for i, q := range questions {
			for j, other := range questions {
				who := fmt.Sprint(other[0], "/", other[1], "/", other[2], "/", other[3], "/", other[4])
				allowed, err := sharing.Check(context.Background(), q[0], q[1], q[2], q[3], q[4], who, nil)
				if err != nil || allowed != (i == j) {
					t.Errorf("%v for the user stored under %v = %v, %v", q, other, allowed, err)
				}
			}
		}
	}
}

type failingOnce struct {
	*fakeReader
	failed bool
}

var errStoreDown = errors.New("store down")

func (f *failingOnce) ListSubjects(ctx context.Context, p, t, ns, obj, rel string) ([]Subject, error) {
	if !f.failed {
		f.failed = true
		return nil, errStoreDown
	}
	return f.fakeReader.ListSubjects(ctx, p, t, ns, obj, rel)
}

func TestSharingReads_AFailedReadIsReadAgain(t *testing.T) {
	r := &failingOnce{fakeReader: &fakeReader{}}
	r.add("workspace", "w1", "owner", user("ann"))
	sharing := NewEngine(nil, r).SharingReads()
	ask := func() (bool, error) {
		return sharing.Check(context.Background(), "p", "", "workspace", "w1", "owner", "ann", nil)
	}
	if allowed, err := ask(); allowed || !errors.Is(err, errStoreDown) {
		t.Fatalf("while the store is down = %v, %v; want its error", allowed, err)
	}
	if allowed, err := ask(); err != nil || !allowed {
		t.Fatalf("once it is back = %v, %v; want allowed", allowed, err)
	}
}

func TestSharingReads_LeavesTheEngineReadingTheStoreEachTime(t *testing.T) {
	r := &fakeReader{}
	r.add("workspace", "w1", "owner", user("ann"))
	engine := NewEngine(nil, r)
	ask := func(e *Engine) bool {
		allowed, err := e.Check(context.Background(), "p", "", "workspace", "w1", "owner", "ann", nil)
		if err != nil {
			t.Fatal(err)
		}
		return allowed
	}
	if !ask(engine.SharingReads()) {
		t.Fatal("the owner is refused")
	}
	r.tuples = nil // ann is removed
	if ask(engine) || ask(engine.SharingReads()) {
		t.Fatal("someone removed is still admitted by the engine, or by the next request's")
	}
}

func TestSharingReads_StillListsObjects(t *testing.T) {
	r := &fakeReader{}
	r.add("workspace", "w1", "owner", user("ann"))
	r.add("workspace", "w2", "owner", user("bob"))
	r.add("workspace", "w3", "member", user("ann"))
	ids, err := NewEngine(nil, r).SharingReads().ListObjects(context.Background(), "p", "", "workspace", "member", "ann", 0)
	if err != nil || !slices.Equal(ids, []string{"w1", "w3"}) {
		t.Fatalf("ListObjects = %v, %v; want ann's workspaces w1 and w3", ids, err)
	}
	if _, err := NewEngine(nil, echoReader{}).SharingReads().ListObjects(context.Background(), "p", "", "workspace", "member", "ann", 0); !errors.Is(err, errListObjectsUnsupported) {
		t.Fatalf("over a store that cannot list = %v, want %v", err, errListObjectsUnsupported)
	}
}
