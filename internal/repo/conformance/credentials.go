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
// rotation that never reaches another project's credential, and expiry that
// keeps the row and never extends an end.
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
	if _, err := r.RotateProjectCredential(ctx(), "acme", "g1", now, expires, cred("n0", "acme", "digest-n0", now)); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("rotate another project's credential = %v, want ErrNotFound", err)
	}
	if _, err := r.GetProjectCredentialByDigest(ctx(), "digest-n0"); !errors.Is(err, service.ErrNotFound) {
		t.Fatal("a refused rotation must not store the replacement")
	}
	prev, err := r.RotateProjectCredential(ctx(), "acme", "a1", now, expires, cred("n1", "acme", "digest-n1", now.Add(2*time.Second)))
	if err != nil || prev.ID != "a1" || !prev.ExpiresAt.Equal(expires) {
		t.Fatalf("RotateProjectCredential = %+v, %v; want a1 ending at %v", prev, err, expires)
	}
	old, _ := r.GetProjectCredentialByDigest(ctx(), "digest-a1")
	if !old.ExpiresAt.Equal(expires) {
		t.Fatalf("rotated credential expires at %v, want %v", old.ExpiresAt, expires)
	}
	if next, err := r.GetProjectCredentialByDigest(ctx(), "digest-n1"); err != nil || next.ProjectID != "acme" {
		t.Fatalf("replacement = %+v, %v", next, err)
	}

	if _, err := r.ExpireProjectCredential(ctx(), "acme", "g1", now); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("expire another project's credential = %v, want ErrNotFound", err)
	}
	ended := now.Add(time.Minute)
	if c, err := r.ExpireProjectCredential(ctx(), "acme", "a2", ended); err != nil || !c.ExpiresAt.Equal(ended) {
		t.Fatalf("ExpireProjectCredential = %+v, %v; want it ending at %v", c, err, ended)
	}
	// The row stays, so a revoked token is still recognised.
	if c, err := r.GetProjectCredentialByDigest(ctx(), "digest-a2"); err != nil || !c.ExpiresAt.Equal(ended) {
		t.Fatalf("expired credential = %+v, %v; want it kept, ending at %v", c, err, ended)
	}
	// Once ended, expiring it again is refused and never moves its end.
	if _, err := r.ExpireProjectCredential(ctx(), "acme", "a2", ended.Add(time.Hour)); !errors.Is(err, service.ErrFailedPrecondition) {
		t.Fatalf("expire an ended credential = %v, want ErrFailedPrecondition", err)
	}
	if c, _ := r.GetProjectCredentialByDigest(ctx(), "digest-a2"); !c.ExpiresAt.Equal(ended) {
		t.Fatalf("expiring an ended credential moved its end to %v, want %v", c.ExpiresAt, ended)
	}
	// While it is still active, an earlier end brings it forward.
	if c, err := r.ExpireProjectCredential(ctx(), "acme", "a2", now); err != nil || !c.ExpiresAt.Equal(now) {
		t.Fatalf("ExpireProjectCredential earlier = %+v, %v; want it ending at %v", c, err, now)
	}
}

// testProjectCredentialRotationNeverRevives pins the atomic rotation: the
// check that the credential is still active and the update are one step, so
// a rotation never extends an end already set, and rotating a credential that
// has ended (revoked or expired, even a moment before) changes nothing.
func testProjectCredentialRotationNeverRevives(t *testing.T, r service.Repository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	soon := now.Add(time.Minute)
	ending := cred("r1", "acme", "digest-r1", now)
	ending.ExpiresAt = soon
	if err := r.CreateProjectCredential(ctx(), ending); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// An overlap reaching past the end already set leaves that end.
	prev, err := r.RotateProjectCredential(ctx(), "acme", "r1", now, now.Add(time.Hour), cred("r2", "acme", "digest-r2", now))
	if err != nil || !prev.ExpiresAt.Equal(soon) {
		t.Fatalf("rotation with a longer overlap = %+v, %v; want the end kept at %v", prev, err, soon)
	}
	if c, _ := r.GetProjectCredentialByDigest(ctx(), "digest-r1"); !c.ExpiresAt.Equal(soon) {
		t.Fatalf("a rotation extended the end to %v, want %v", c.ExpiresAt, soon)
	}

	// Rotating once the credential has ended changes nothing.
	later := soon.Add(time.Second)
	if _, err := r.RotateProjectCredential(ctx(), "acme", "r1", later, later.Add(time.Hour), cred("r3", "acme", "digest-r3", later)); !errors.Is(err, service.ErrFailedPrecondition) {
		t.Fatalf("rotate an ended credential = %v, want ErrFailedPrecondition", err)
	}
	if c, _ := r.GetProjectCredentialByDigest(ctx(), "digest-r1"); !c.ExpiresAt.Equal(soon) {
		t.Fatalf("a refused rotation moved the end to %v, want %v", c.ExpiresAt, soon)
	}
	if _, err := r.GetProjectCredentialByDigest(ctx(), "digest-r3"); !errors.Is(err, service.ErrNotFound) {
		t.Fatal("a refused rotation stored its replacement")
	}

	// Rotating one revoked at this very moment is refused too.
	if _, err := r.ExpireProjectCredential(ctx(), "acme", "r2", now); err != nil {
		t.Fatalf("revoke r2: %v", err)
	}
	if _, err := r.RotateProjectCredential(ctx(), "acme", "r2", now, now.Add(time.Hour), cred("r4", "acme", "digest-r4", now)); !errors.Is(err, service.ErrFailedPrecondition) {
		t.Fatalf("rotate a credential revoked at now = %v, want ErrFailedPrecondition", err)
	}
	if c, _ := r.GetProjectCredentialByDigest(ctx(), "digest-r2"); !c.ExpiresAt.Equal(now) {
		t.Fatalf("a rotation revived a revoked credential: it now ends at %v", c.ExpiresAt)
	}
}

// testProjectCredentialNeedsProject pins that no stored credential lacks a
// project: one would authenticate a caller with no project pin, a host caller.
func testProjectCredentialNeedsProject(t *testing.T, r service.Repository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := r.CreateProjectCredential(ctx(), cred("np1", "", "digest-np1", now)); !errors.Is(err, service.ErrInvalidArgument) {
		t.Fatalf("create a credential with no project = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := r.ImportProjectCredentials(ctx(), "import-no-project", []*service.ProjectCredential{cred("np2", "", "digest-np2", now)}, now); !errors.Is(err, service.ErrInvalidArgument) {
		t.Fatalf("import a credential with no project = %v, want ErrInvalidArgument", err)
	}
	for _, d := range []string{"digest-np1", "digest-np2"} {
		if _, err := r.GetProjectCredentialByDigest(ctx(), d); !errors.Is(err, service.ErrNotFound) {
			t.Fatalf("a credential with no project was stored (%s)", d)
		}
	}
}

// testProjectCredentialImport pins ImportProjectCredentials: it runs once per
// store, skips a digest already stored, refuses an id already stored without
// storing anything or recording the marker, and reports exactly what it
// stored.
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

	// An id already stored (with a different digest) fails the whole import:
	// nothing is stored and the marker is not recorded, so it can run again.
	clash := []*service.ProjectCredential{
		cred("c1", "acme", "digest-c1", now),
		cred("existing", "acme", "digest-c2", now),
	}
	if _, _, err := r.ImportProjectCredentials(ctx(), "import-clash", clash, now); !errors.Is(err, service.ErrAlreadyExists) {
		t.Fatalf("import with a stored id = %v, want ErrAlreadyExists", err)
	}
	if _, err := r.GetProjectCredentialByDigest(ctx(), "digest-c1"); !errors.Is(err, service.ErrNotFound) {
		t.Fatal("a failed import stored part of its batch")
	}
	imported, ran, err = r.ImportProjectCredentials(ctx(), "import-clash", clash[:1], now)
	if err != nil || !ran || len(imported) != 1 {
		t.Fatalf("import after a failed one = %+v, %v, %v; want it to run", imported, ran, err)
	}
}
