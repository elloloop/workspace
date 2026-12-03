package conformance

import (
	"errors"
	"testing"
	"time"

	"github.com/elloloop/workspace/internal/service"
)

func cred(id, project, digest string, created time.Time) *service.ProjectCredential {
	return &service.ProjectCredential{ID: id, ProjectID: project, Name: id + "-backend", Digest: digest, CreatedAt: created}
}

// testProjectCredentials pins the credential store: lookup by digest, listing
// scoped to one project in creation order, uniqueness of digest and id,
// rotation that never reaches another project's credential, and deletion.
func testProjectCredentials(t *testing.T, r service.Repository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	a1 := cred("a1", "acme", "digest-a1", now)
	a2 := cred("a2", "acme", "digest-a2", now.Add(time.Second))
	g1 := cred("g1", "globex", "digest-g1", now)
	for _, c := range []*service.ProjectCredential{a2, a1, g1} {
		if err := r.CreateProjectCredential(ctx(), c); err != nil {
			t.Fatalf("CreateProjectCredential %s: %v", c.ID, err)
		}
	}
	if err := r.CreateProjectCredential(ctx(), cred("a3", "acme", "digest-a1", now)); !errors.Is(err, service.ErrAlreadyExists) {
		t.Fatalf("duplicate digest = %v, want ErrAlreadyExists", err)
	}
	if err := r.CreateProjectCredential(ctx(), cred("a1", "acme", "digest-other", now)); !errors.Is(err, service.ErrAlreadyExists) {
		t.Fatalf("duplicate id = %v, want ErrAlreadyExists", err)
	}

	got, err := r.GetProjectCredentialByDigest(ctx(), "digest-g1")
	if err != nil || got.ID != "g1" || got.ProjectID != "globex" || got.Name != "g1-backend" || !got.CreatedAt.Equal(now) || !got.ExpiresAt.IsZero() {
		t.Fatalf("GetProjectCredentialByDigest = %+v, %v", got, err)
	}
	if _, err := r.GetProjectCredentialByDigest(ctx(), "digest-unknown"); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("unknown digest = %v, want ErrNotFound", err)
	}

	list, err := r.ListProjectCredentials(ctx(), "acme")
	if err != nil || len(list) != 2 || list[0].ID != "a1" || list[1].ID != "a2" {
		t.Fatalf("ListProjectCredentials(acme) = %+v, %v; want a1, a2", list, err)
	}
	if list, _ := r.ListProjectCredentials(ctx(), "initech"); len(list) != 0 {
		t.Fatalf("a project with no credentials lists %d", len(list))
	}

	// Rotation through another project's id changes nothing.
	expires := now.Add(time.Hour)
	if err := r.RotateProjectCredential(ctx(), "acme", "g1", expires, cred("n0", "acme", "digest-n0", now)); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("rotate another project's credential = %v, want ErrNotFound", err)
	}
	if _, err := r.GetProjectCredentialByDigest(ctx(), "digest-n0"); !errors.Is(err, service.ErrNotFound) {
		t.Fatal("a refused rotation must not store the replacement")
	}
	if err := r.RotateProjectCredential(ctx(), "acme", "a1", expires, cred("n1", "acme", "digest-n1", now.Add(2*time.Second))); err != nil {
		t.Fatalf("RotateProjectCredential: %v", err)
	}
	old, _ := r.GetProjectCredentialByDigest(ctx(), "digest-a1")
	if !old.ExpiresAt.Equal(expires) {
		t.Fatalf("rotated credential expires at %v, want %v", old.ExpiresAt, expires)
	}
	if next, err := r.GetProjectCredentialByDigest(ctx(), "digest-n1"); err != nil || next.ProjectID != "acme" {
		t.Fatalf("replacement = %+v, %v", next, err)
	}

	if err := r.ExpireProjectCredential(ctx(), "acme", "g1", now); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("expire another project's credential = %v, want ErrNotFound", err)
	}
	ended := now.Add(time.Minute)
	if err := r.ExpireProjectCredential(ctx(), "acme", "a2", ended); err != nil {
		t.Fatalf("ExpireProjectCredential: %v", err)
	}
	// The row stays, so a revoked token is still recognised.
	if c, err := r.GetProjectCredentialByDigest(ctx(), "digest-a2"); err != nil || !c.ExpiresAt.Equal(ended) {
		t.Fatalf("expired credential = %+v, %v; want it kept, ending at %v", c, err, ended)
	}
	// A later expiry never extends it; an earlier one brings it forward.
	if err := r.ExpireProjectCredential(ctx(), "acme", "a2", ended.Add(time.Hour)); err != nil {
		t.Fatalf("ExpireProjectCredential later: %v", err)
	}
	if c, _ := r.GetProjectCredentialByDigest(ctx(), "digest-a2"); !c.ExpiresAt.Equal(ended) {
		t.Fatalf("a later expiry moved the end to %v, want %v", c.ExpiresAt, ended)
	}
	if err := r.ExpireProjectCredential(ctx(), "acme", "a2", now); err != nil {
		t.Fatalf("ExpireProjectCredential earlier: %v", err)
	}
	if c, _ := r.GetProjectCredentialByDigest(ctx(), "digest-a2"); !c.ExpiresAt.Equal(now) {
		t.Fatalf("an earlier expiry left the end at %v, want %v", c.ExpiresAt, now)
	}
}

// testProjectCredentialImport pins ImportProjectCredentials: it runs once per
// store, skips a digest already stored, and reports exactly what it stored.
func testProjectCredentialImport(t *testing.T, r service.Repository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := r.CreateProjectCredential(ctx(), cred("existing", "acme", "digest-existing", now)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	batch := []*service.ProjectCredential{
		cred("i1", "acme", "digest-existing", now),
		cred("i2", "globex", "digest-i2", now),
	}
	imported, ran, err := r.ImportProjectCredentials(ctx(), "import-test", batch, now)
	if err != nil || !ran || len(imported) != 1 || imported[0].ID != "i2" {
		t.Fatalf("first import = %+v, %v, %v; want only i2", imported, ran, err)
	}
	if got, _ := r.GetProjectCredentialByDigest(ctx(), "digest-existing"); got.ID != "existing" {
		t.Fatalf("import replaced a stored credential: %+v", got)
	}
	imported, ran, err = r.ImportProjectCredentials(ctx(), "import-test", []*service.ProjectCredential{cred("i3", "acme", "digest-i3", now)}, now)
	if err != nil || ran || len(imported) != 0 {
		t.Fatalf("second import = %+v, %v, %v; want not run", imported, ran, err)
	}
	if _, err := r.GetProjectCredentialByDigest(ctx(), "digest-i3"); !errors.Is(err, service.ErrNotFound) {
		t.Fatal("a second import stored a credential")
	}
}
