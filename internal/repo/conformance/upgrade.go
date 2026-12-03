package conformance

import (
	"slices"
	"testing"
	"time"

	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

// testProjectUpgrade pins ApplyProjectUpgrade: it runs once per store (a second
// call with the same marker changes nothing), registers every project id that
// holds data without a project row when asked (whatever table holds it),
// applies the change to every project, and reports exactly the projects it
// changed, in id order.
func testProjectUpgrade(t *testing.T, r service.Repository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	optIn := func(p *service.Project) bool {
		if p.HostCredentials != "" {
			return false
		}
		p.HostCredentials = service.SourceHostDefault
		return true
	}

	for _, p := range []*service.Project{
		{ID: "acme", Name: "Acme", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now},
		{ID: "decided", Name: "Decided", Status: service.ProjectActive, HostCredentials: service.SourceNone, CreatedAt: now, UpdatedAt: now},
	} {
		if err := r.CreateProject(ctx(), p); err != nil {
			t.Fatalf("CreateProject %s: %v", p.ID, err)
		}
	}
	// Unregistered projects holding data in different tables.
	if err := r.WriteTuples(ctx(), "tuples-only", "t1", []authz.Tuple{userTuple("doc", "d1", "viewer", "u1")}, nil); err != nil {
		t.Fatalf("WriteTuples: %v", err)
	}
	limit := 3
	if err := r.SetSeatLimit(ctx(), "seats-only", "", "pro", &limit); err != nil {
		t.Fatalf("SetSeatLimit: %v", err)
	}

	changed, ran, err := r.ApplyProjectUpgrade(ctx(), service.ProjectUpgrade{
		Marker: "conformance-upgrade", RegisterDiscovered: true, Apply: optIn,
	}, now)
	if err != nil || !ran {
		t.Fatalf("first ApplyProjectUpgrade = ran %v, err %v; want ran", ran, err)
	}
	if want := []string{"acme", "seats-only", "tuples-only"}; !slices.Equal(changed, want) {
		t.Fatalf("changed = %v, want %v", changed, want)
	}
	for _, id := range []string{"acme", "seats-only", "tuples-only"} {
		p, err := r.GetProject(ctx(), id)
		if err != nil {
			t.Fatalf("GetProject %s: %v", id, err)
		}
		if p.HostCredentials != service.SourceHostDefault || p.Status != service.ProjectActive {
			t.Fatalf("%s after upgrade = %+v, want active + host_default", id, p)
		}
	}
	if p, _ := r.GetProject(ctx(), "decided"); p.HostCredentials != service.SourceNone {
		t.Fatalf("a project that already had a value must keep it, got %q", p.HostCredentials)
	}
	if p, _ := r.GetProject(ctx(), "tuples-only"); p.Name != "tuples-only" {
		t.Fatalf("a discovered project is named after its id, got %q", p.Name)
	}

	// A project created after the upgrade is never swept up by a second run.
	if err := r.CreateProject(ctx(), &service.Project{ID: "later", Name: "Later", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreateProject later: %v", err)
	}
	changed, ran, err = r.ApplyProjectUpgrade(ctx(), service.ProjectUpgrade{
		Marker: "conformance-upgrade", RegisterDiscovered: true, Apply: optIn,
	}, now)
	if err != nil || ran || len(changed) != 0 {
		t.Fatalf("second ApplyProjectUpgrade = changed %v, ran %v, err %v; want a no-op", changed, ran, err)
	}
	if p, _ := r.GetProject(ctx(), "later"); p.HostCredentials != "" {
		t.Fatalf("a project created after the upgrade must keep its own value, got %q", p.HostCredentials)
	}

	// Without RegisterDiscovered, data without a project row stays unregistered.
	if err := r.WriteTuples(ctx(), "phantom", "", []authz.Tuple{userTuple("doc", "d1", "viewer", "u1")}, nil); err != nil {
		t.Fatalf("WriteTuples phantom: %v", err)
	}
	if _, ran, err := r.ApplyProjectUpgrade(ctx(), service.ProjectUpgrade{
		Marker: "conformance-upgrade-2", Apply: optIn,
	}, now); err != nil || !ran {
		t.Fatalf("second marker = ran %v, err %v; want ran", ran, err)
	}
	if _, err := r.GetProject(ctx(), "phantom"); err == nil {
		t.Fatal("an upgrade without RegisterDiscovered must not register projects")
	}
}
