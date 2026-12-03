package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
)

// fakeClock is a settable clock shared by the replicas of one test.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newCredentialService(t *testing.T, repo service.Repository, clock *fakeClock, opts ...service.Option) *service.Service {
	t.Helper()
	svc := service.New(repo, clock.Now, nil, opts...)
	for _, id := range []string{"acme", "globex"} {
		if _, err := svc.CreateProject(context.Background(), service.ProjectSpec{ID: id}); err != nil && !errors.Is(err, service.ErrAlreadyExists) {
			t.Fatalf("CreateProject %s: %v", id, err)
		}
	}
	return svc
}

func authenticates(t *testing.T, svc *service.Service, token string) (service.ProjectCredential, bool) {
	t.Helper()
	c, state := credentialState(t, svc, token)
	return c, state == service.CredentialActive
}

func credentialState(t *testing.T, svc *service.Service, token string) (service.ProjectCredential, service.CredentialState) {
	t.Helper()
	c, state, err := svc.AuthenticateCredential(context.Background(), token)
	if err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
	return c, state
}

// TestProjectCredentialLifecycle: a stored credential authenticates as its
// project, is listed without its token, and is stored only as a digest.
func TestProjectCredentialLifecycle(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	svc := newCredentialService(t, memory.New(), clock)

	c, token, err := svc.CreateProjectCredential(ctx, "acme", "acme-backend")
	if err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	if len(token) < service.MinCredentialTokenLen || c.Digest == token || strings.Contains(c.Digest, token) {
		t.Fatalf("token %q / digest %q: the token must be long and stored only as a digest", token, c.Digest)
	}
	got, ok := authenticates(t, svc, token)
	if !ok || got.ProjectID != "acme" || got.Name != "acme-backend" || got.ID != c.ID {
		t.Fatalf("authenticate = %+v, %v", got, ok)
	}
	if _, ok := authenticates(t, svc, token+"x"); ok {
		t.Fatal("a different token authenticated")
	}
	if _, ok := authenticates(t, svc, "short"); ok {
		t.Fatal("a short token authenticated")
	}
	list, err := svc.ListProjectCredentials(ctx, "acme")
	if err != nil || len(list) != 1 || list[0].ID != c.ID {
		t.Fatalf("ListProjectCredentials = %+v, %v", list, err)
	}
	if others, _ := svc.ListProjectCredentials(ctx, "globex"); len(others) != 0 {
		t.Fatalf("another project lists %d credentials", len(others))
	}
}

// TestProjectCredentialValidation refuses, at write time, a credential for an
// unregistered project, a bad name, an out-of-range overlap, and an id from
// another project.
func TestProjectCredentialValidation(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Now()}
	svc := newCredentialService(t, memory.New(), clock)
	if _, _, err := svc.CreateProjectCredential(ctx, "never-registered", "x"); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("unregistered project = %v, want ErrNotFound", err)
	}
	for _, name := range []string{"", "bad\nname", strings.Repeat("n", 129)} {
		if _, _, err := svc.CreateProjectCredential(ctx, "acme", name); !errors.Is(err, service.ErrInvalidArgument) {
			t.Fatalf("name %q = %v, want ErrInvalidArgument", name, err)
		}
	}
	g, _, err := svc.CreateProjectCredential(ctx, "globex", "globex-backend")
	if err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	if _, _, _, err := svc.RotateProjectCredential(ctx, "acme", g.ID, 0); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("rotate another project's credential = %v, want ErrNotFound", err)
	}
	if err := svc.RevokeProjectCredential(ctx, "acme", g.ID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("revoke another project's credential = %v, want ErrNotFound", err)
	}
	for _, overlap := range []time.Duration{-time.Second, service.MaxCredentialOverlap + time.Second} {
		if _, _, _, err := svc.RotateProjectCredential(ctx, "globex", g.ID, overlap); !errors.Is(err, service.ErrInvalidArgument) {
			t.Fatalf("overlap %s = %v, want ErrInvalidArgument", overlap, err)
		}
	}
}

// TestProjectCredentialNeedsProject is the regression for a credential with
// no project: a caller presenting it carried no project pin, so it acted as a
// host caller. Every credential call now refuses an empty project.
func TestProjectCredentialNeedsProject(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Now()}
	svc := newCredentialService(t, memory.New(), clock)
	checks := map[string]error{}
	_, _, checks["create"] = svc.CreateProjectCredential(ctx, "", "x")
	_, checks["list"] = svc.ListProjectCredentials(ctx, "")
	_, _, _, checks["rotate"] = svc.RotateProjectCredential(ctx, "", "id", 0)
	checks["revoke"] = svc.RevokeProjectCredential(ctx, "", "id")
	checks["import"] = svc.ImportCredentials(ctx, []service.CredentialImport{{Name: "x", Token: strings.Repeat("t", service.MinCredentialTokenLen)}})
	for call, err := range checks {
		if !errors.Is(err, service.ErrInvalidArgument) {
			t.Fatalf("%s with no project = %v, want ErrInvalidArgument", call, err)
		}
	}
}

// pausingRepo holds a digest lookup after it has read the store, until the
// test lets it go, so a revocation can land between the read and the cache.
type pausingRepo struct {
	*memory.Store
	read    chan struct{}
	release chan struct{}
}

func (r *pausingRepo) GetProjectCredentialByDigest(ctx context.Context, digest string) (*service.ProjectCredential, error) {
	c, err := r.Store.GetProjectCredentialByDigest(ctx, digest)
	r.read <- struct{}{}
	<-r.release
	return c, err
}

// TestRevokeWinsOverARacingLookup is the regression for a revocation racing a
// lookup on the same replica: the lookup read the credential while it was
// active, the revocation then cleared the cache, and the lookup cached what it
// had read, so the revoked credential authenticated from cache for the TTL. A
// lookup now caches only if the digest has not changed since it began.
func TestRevokeWinsOverARacingLookup(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Now()}
	repo := &pausingRepo{Store: memory.New(), read: make(chan struct{}), release: make(chan struct{})}
	svc := newCredentialService(t, repo.Store, clock)
	c, token, err := svc.CreateProjectCredential(ctx, "acme", "acme-backend")
	if err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	racing := service.New(repo, clock.Now, nil)

	done := make(chan service.CredentialState)
	go func() {
		_, state, _ := racing.AuthenticateCredential(ctx, token)
		done <- state
	}()
	<-repo.read // the lookup has read the credential while it was active
	if err := racing.RevokeProjectCredential(ctx, "acme", c.ID); err != nil {
		t.Fatalf("RevokeProjectCredential: %v", err)
	}
	close(repo.release)
	if state := <-done; state != service.CredentialActive {
		t.Fatalf("the racing lookup itself = %v, want the active state it read", state)
	}

	go func() { <-repo.read }() // later lookups may read freely
	if _, state := credentialState(t, racing, token); state != service.CredentialEnded {
		t.Fatalf("after the revocation = %v, want CredentialEnded (the racing read must not be cached)", state)
	}
}

// TestRotateProjectCredentialOverlap: after a rotation both tokens work for
// the overlap, then only the replacement does; an expired credential cannot
// be rotated again.
func TestRotateProjectCredentialOverlap(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	svc := newCredentialService(t, memory.New(), clock)
	old, oldToken, err := svc.CreateProjectCredential(ctx, "acme", "acme-backend")
	if err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	const overlap = time.Hour
	next, previous, newToken, err := svc.RotateProjectCredential(ctx, "acme", old.ID, overlap)
	if err != nil {
		t.Fatalf("RotateProjectCredential: %v", err)
	}
	if next.Name != old.Name || next.ID == old.ID || newToken == oldToken {
		t.Fatalf("replacement = %+v", next)
	}
	if want := clock.Now().Add(overlap); !previous.ExpiresAt.Equal(want) {
		t.Fatalf("previous expires at %v, want %v", previous.ExpiresAt, want)
	}
	for _, tok := range []string{oldToken, newToken} {
		if _, ok := authenticates(t, svc, tok); !ok {
			t.Fatal("both tokens must work during the overlap")
		}
	}
	clock.advance(overlap)
	if _, ok := authenticates(t, svc, oldToken); ok {
		t.Fatal("the replaced token still works after the overlap")
	}
	if _, ok := authenticates(t, svc, newToken); !ok {
		t.Fatal("the replacement stopped working")
	}
	if _, _, _, err := svc.RotateProjectCredential(ctx, "acme", old.ID, 0); !errors.Is(err, service.ErrFailedPrecondition) {
		t.Fatalf("rotating an expired credential = %v, want ErrFailedPrecondition", err)
	}
	// A zero overlap ends the credential at once.
	_, _, _, err = svc.RotateProjectCredential(ctx, "acme", next.ID, 0)
	if err != nil {
		t.Fatalf("rotate with no overlap: %v", err)
	}
	if _, ok := authenticates(t, svc, newToken); ok {
		t.Fatal("a zero-overlap rotation left the old token working")
	}
}

// TestRevokeProjectCredentialConverges: revoking stops the credential at once
// on the replica that revoked it, and on another replica once its cache entry
// ages out.
func TestRevokeProjectCredentialConverges(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := newCredentialService(t, repo, clock)
	b := newCredentialService(t, repo, clock)
	c, token, err := a.CreateProjectCredential(ctx, "acme", "acme-backend")
	if err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	for _, svc := range []*service.Service{a, b} {
		if _, ok := authenticates(t, svc, token); !ok {
			t.Fatal("fresh credential refused")
		}
	}
	if err := a.RevokeProjectCredential(ctx, "acme", c.ID); err != nil {
		t.Fatalf("RevokeProjectCredential: %v", err)
	}
	// A revoked token stays recognised as ended, so nothing else can take it.
	if _, state := credentialState(t, a, token); state != service.CredentialEnded {
		t.Fatalf("the revoking replica reports the token as %v, want ended", state)
	}
	clock.advance(time.Minute)
	if _, state := credentialState(t, b, token); state != service.CredentialEnded {
		t.Fatalf("another replica reports the token as %v after its cache aged out, want ended", state)
	}
	if err := a.RevokeProjectCredential(ctx, "acme", c.ID); !errors.Is(err, service.ErrFailedPrecondition) {
		t.Fatalf("second revoke = %v, want ErrFailedPrecondition", err)
	}
}

// TestProjectCredentialsAuditedWithoutSecrets: every change is audited with
// the credential's id and name, and no record holds the token or its digest.
func TestProjectCredentialsAuditedWithoutSecrets(t *testing.T) {
	ctx := context.Background()
	audit := &capturingAudit{}
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	svc := newCredentialService(t, memory.New(), clock, service.WithAuditLogger(audit))
	importToken := "imported-credential-token-0123456789abcdef"
	if err := svc.ImportCredentials(ctx, []service.CredentialImport{{ProjectID: "globex", Name: "globex-backend", Token: importToken}}); err != nil {
		t.Fatalf("ImportCredentials: %v", err)
	}
	c, token, err := svc.CreateProjectCredential(ctx, "acme", "acme-backend")
	if err != nil {
		t.Fatalf("CreateProjectCredential: %v", err)
	}
	next, _, newToken, err := svc.RotateProjectCredential(ctx, "acme", c.ID, time.Minute)
	if err != nil {
		t.Fatalf("RotateProjectCredential: %v", err)
	}
	if err := svc.RevokeProjectCredential(ctx, "acme", next.ID); err != nil {
		t.Fatalf("RevokeProjectCredential: %v", err)
	}

	var credRecs []service.AdminAuditRecord
	for _, r := range audit.adminRecs() {
		if r.CredentialID != "" {
			credRecs = append(credRecs, r)
		}
	}
	want := []struct {
		action   service.AdminAction
		project  string
		replaces string
	}{
		{service.AdminActionImportCredential, "globex", ""},
		{service.AdminActionCreateCredential, "acme", ""},
		{service.AdminActionRotateCredential, "acme", c.ID},
		{service.AdminActionRevokeCredential, "acme", ""},
	}
	if len(credRecs) != len(want) {
		t.Fatalf("got %d credential records, want %d: %+v", len(credRecs), len(want), credRecs)
	}
	for i, w := range want {
		r := credRecs[i]
		if r.Action != w.action || r.ProjectID != w.project || r.ReplacesCredentialID != w.replaces || r.CredentialName == "" {
			t.Fatalf("record %d = %+v, want %s in %s", i, r, w.action, w.project)
		}
	}
	dump := fmt.Sprintf("%+v", audit.adminRecs())
	for _, secret := range []string{token, newToken, importToken, c.Digest, next.Digest} {
		if strings.Contains(dump, secret) {
			t.Fatal("an audit record holds a token or digest")
		}
	}
}

// TestImportCredentialsOnce is the regression for project credentials living
// in configuration: they are imported to the store once, after which
// configuration is not read for them again, so a credential revoked through
// the admin API stays revoked even while its entry is still configured.
func TestImportCredentialsOnce(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	const token = "acme-configured-token-0123456789abcdef"
	imports := []service.CredentialImport{{ProjectID: "acme", Name: "acme-backend", Token: token}}

	first := newCredentialService(t, repo, clock)
	if err := first.ImportCredentials(ctx, imports); err != nil {
		t.Fatalf("ImportCredentials: %v", err)
	}
	c, ok := authenticates(t, first, token)
	if !ok || c.ProjectID != "acme" {
		t.Fatalf("imported credential = %+v, %v", c, ok)
	}
	if err := first.RevokeProjectCredential(ctx, "acme", c.ID); err != nil {
		t.Fatalf("RevokeProjectCredential: %v", err)
	}

	reboot := newCredentialService(t, repo, clock)
	if err := reboot.ImportCredentials(ctx, imports); err != nil {
		t.Fatalf("ImportCredentials on reboot: %v", err)
	}
	if _, ok := authenticates(t, reboot, token); ok {
		t.Fatal("a revoked credential came back from configuration on reboot")
	}

	short := []service.CredentialImport{{ProjectID: "acme", Name: "acme-backend", Token: "short"}}
	if err := service.New(memory.New(), clock.Now, nil).ImportCredentials(ctx, short); !errors.Is(err, service.ErrInvalidArgument) {
		t.Fatalf("short imported token = %v, want ErrInvalidArgument", err)
	}
}
