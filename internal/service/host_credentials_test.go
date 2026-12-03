package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

// TestHostCallerReachesOnlyOptedInProjects is the regression for the
// cross-project leak: a host credential (not pinned to a project) used to reach
// every project, registered or not. It now reaches only a project that opted
// in, while a pinned caller is never subject to the opt-in.
func TestHostCallerReachesOnlyOptedInProjects(t *testing.T) {
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil)
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("CreateProject acme: %v", err)
	}
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "globex", Name: "Globex", HostCredentials: service.SourceHostDefault}); err != nil {
		t.Fatalf("CreateProject globex: %v", err)
	}

	host := func(project string) service.Principal { return service.Principal{ProjectID: project, HostCaller: true} }
	cases := []struct {
		name string
		p    service.Principal
		want error
	}{
		{"host caller, project that did not opt in", host("acme"), service.ErrPermissionDenied},
		{"host caller, unregistered project", host("never-registered"), service.ErrPermissionDenied},
		{"host caller, opted-in project", host("globex"), nil},
		{"pinned caller, project that did not opt in", service.Principal{ProjectID: "acme"}, nil},
		{"pinned caller, unregistered project", service.Principal{ProjectID: "never-registered"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.EnsureServable(ctx, tc.p)
			if !errors.Is(err, tc.want) && (tc.want != nil || err != nil) {
				t.Fatalf("EnsureServable = %v, want %v", err, tc.want)
			}
		})
	}

	// Opting a project out again cuts the host off at once on this instance.
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "globex", HostCredentials: service.SourceNone}); err != nil {
		t.Fatalf("opt out: %v", err)
	}
	if err := svc.EnsureServable(ctx, host("globex")); !errors.Is(err, service.ErrPermissionDenied) {
		t.Fatalf("after opt-out EnsureServable = %v, want ErrPermissionDenied", err)
	}
}

// TestNewProjectStartsWithoutHostCredentials: a project created without a
// choice does not accept host credentials, and an update that leaves the field
// unset keeps whatever the project has.
func TestNewProjectStartsWithoutHostCredentials(t *testing.T) {
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil)
	p, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme", Name: "Acme"})
	if err != nil || p.HostCredentials != service.SourceNone {
		t.Fatalf("new project = %+v, %v; want host_credentials none", p, err)
	}
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", HostCredentials: service.SourceHostDefault}); err != nil {
		t.Fatalf("opt in: %v", err)
	}
	got, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", Name: "Acme Corp"})
	if err != nil || got.HostCredentials != service.SourceHostDefault {
		t.Fatalf("rename = %+v, %v; want host_default kept", got, err)
	}
}

// TestHostCredentialsValidation refuses any source other than none or
// host_default, at write time, on both create and update.
func TestHostCredentialsValidation(t *testing.T) {
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil)
	for _, bad := range []service.HostDefaultSource{"project", "HOST_DEFAULT", "yes"} {
		if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme", HostCredentials: bad}); !errors.Is(err, service.ErrInvalidArgument) {
			t.Fatalf("CreateProject(%q) = %v, want ErrInvalidArgument", bad, err)
		}
	}
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme"}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", HostCredentials: "project"}); !errors.Is(err, service.ErrInvalidArgument) {
		t.Fatalf("UpdateProject(project) = %v, want ErrInvalidArgument", err)
	}
}

// TestDefaultProjectAcceptsHostCredentials: the deployment's default project is
// the host's own shard, so it is seeded accepting host credentials.
func TestDefaultProjectAcceptsHostCredentials(t *testing.T) {
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil)
	if err := svc.EnsureDefaultProject(ctx, "default"); err != nil {
		t.Fatalf("EnsureDefaultProject: %v", err)
	}
	if err := svc.EnsureServable(ctx, service.Principal{ProjectID: "default", HostCaller: true}); err != nil {
		t.Fatalf("host caller on the default project: %v", err)
	}
}

// TestHostCredentialChangesAreAudited: creating a project and opting it in or
// out each leave an audit record naming the resulting source.
func TestHostCredentialChangesAreAudited(t *testing.T) {
	ctx := context.Background()
	a := &capturingAudit{}
	svc := service.New(memory.New(), nil, nil, service.WithAuditLogger(a))
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme"}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", HostCredentials: service.SourceHostDefault}); err != nil {
		t.Fatalf("opt in: %v", err)
	}
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	recs := a.adminRecs()
	if len(recs) != 3 {
		t.Fatalf("got %d admin records, want 3", len(recs))
	}
	want := []struct {
		src     service.HostDefaultSource
		changed bool
	}{{service.SourceNone, true}, {service.SourceHostDefault, true}, {service.SourceHostDefault, false}}
	for i, w := range want {
		if recs[i].HostCredentials != w.src || recs[i].HostCredentialsChanged != w.changed {
			t.Fatalf("record %d = %+v, want source %q changed %v", i, recs[i], w.src, w.changed)
		}
	}
}

// TestUpgradeHostDefaultsKeepsHostCredentialsWorking: on the first boot
// of a binary with the setting, a deployment whose host callers reached every
// project keeps that access for every project that existed, registered or
// not, with one audit record each; a project created afterwards starts at none
// and a later boot never changes it.
func TestUpgradeHostDefaultsKeepsHostCredentialsWorking(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	now := time.Now()
	// A project stored before the setting existed has no value.
	if err := repo.CreateProject(ctx, &service.Project{ID: "acme", Name: "Acme", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("seed acme: %v", err)
	}
	// Data written by a host caller into a project id nobody registered.
	if err := repo.WriteTuples(ctx, "unregistered", "", []authz.Tuple{{Namespace: "doc", ObjectID: "d1", Relation: "viewer", Subject: authz.Subject{UserID: "u1"}}}, nil); err != nil {
		t.Fatalf("seed tuples: %v", err)
	}
	a := &capturingAudit{}
	svc := service.New(repo, nil, nil, service.WithAuditLogger(a))
	if err := svc.UpgradeHostDefaults(ctx, service.HostValues{Credentials: true}); err != nil {
		t.Fatalf("UpgradeHostDefaults: %v", err)
	}
	for _, id := range []string{"acme", "unregistered"} {
		if err := svc.EnsureServable(ctx, service.Principal{ProjectID: id, HostCaller: true}); err != nil {
			t.Fatalf("host caller on existing project %q after upgrade: %v", id, err)
		}
	}
	recs := hostCredentialRecords(a.adminRecs())
	if len(recs) != 2 {
		t.Fatalf("got %d host-credentials audit records, want one per project (2): %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.Action != service.AdminActionUpgradeHostDefaults || r.HostCredentials != service.SourceHostDefault || !r.HostCredentialsChanged {
			t.Fatalf("upgrade record = %+v", r)
		}
	}

	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "later"}); err != nil {
		t.Fatalf("CreateProject later: %v", err)
	}
	before := len(a.adminRecs())
	if err := svc.UpgradeHostDefaults(ctx, service.HostValues{Credentials: true}); err != nil {
		t.Fatalf("second boot: %v", err)
	}
	if err := svc.EnsureServable(ctx, service.Principal{ProjectID: "later", HostCaller: true}); !errors.Is(err, service.ErrPermissionDenied) {
		t.Fatalf("a project created after the upgrade must not accept host credentials, got %v", err)
	}
	if n := len(a.adminRecs()); n != before {
		t.Fatalf("a second boot must not audit again: %d records, want %d", n, before)
	}
}

// hostCredentialRecords keeps the audit records that changed host_credentials.
func hostCredentialRecords(recs []service.AdminAuditRecord) []service.AdminAuditRecord {
	var out []service.AdminAuditRecord
	for _, r := range recs {
		if r.HostCredentialsChanged {
			out = append(out, r)
		}
	}
	return out
}

// TestUpgradeHostDefaultsWithOnlyPinnedCallers: when every credential is
// pinned, no host caller ever reached a project, so existing projects are
// recorded as none and unregistered ids stay unregistered.
func TestUpgradeHostDefaultsWithOnlyPinnedCallers(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	now := time.Now()
	if err := repo.CreateProject(ctx, &service.Project{ID: "acme", Name: "Acme", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("seed acme: %v", err)
	}
	if err := repo.WriteTuples(ctx, "unregistered", "", []authz.Tuple{{Namespace: "doc", ObjectID: "d1", Relation: "viewer", Subject: authz.Subject{UserID: "u1"}}}, nil); err != nil {
		t.Fatalf("seed tuples: %v", err)
	}
	svc := service.New(repo, nil, nil)
	if err := svc.UpgradeHostDefaults(ctx, service.HostValues{}); err != nil {
		t.Fatalf("UpgradeHostDefaults: %v", err)
	}
	got, err := svc.GetProject(ctx, "acme")
	if err != nil || got.HostCredentials != service.SourceNone {
		t.Fatalf("acme = %+v, %v; want none", got, err)
	}
	if _, err := svc.GetProject(ctx, "unregistered"); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("unregistered project must stay unregistered, got %v", err)
	}
}

// TestUpgradeKeepsTheDefaultProjectTheHosts: the deployment's default project
// is the host's own, so the upgrade records it as host_default for every
// setting even when the host has no value for it (every credential pinned, no
// GATEWAY_DEFAULT_TENANT_ID), the same values a freshly seeded default project
// gets; so a host value configured later still reaches it. Other projects are
// still recorded as none.
func TestUpgradeKeepsTheDefaultProjectTheHosts(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	now := time.Now()
	for _, id := range []string{"default", "acme"} {
		if err := repo.CreateProject(ctx, &service.Project{ID: id, Name: id, Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	a := &capturingAudit{}
	svc := service.New(repo, nil, nil, service.WithAuditLogger(a))
	if err := svc.UpgradeHostDefaults(ctx, service.HostValues{DefaultProjectID: "default"}); err != nil {
		t.Fatalf("UpgradeHostDefaults: %v", err)
	}
	want := map[string]service.HostDefaultSource{"default": service.SourceHostDefault, "acme": service.SourceNone}
	for id, src := range want {
		got, err := svc.GetProject(ctx, id)
		if err != nil || got.HostCredentials != src || got.DefaultTenant != src {
			t.Fatalf("%s = %+v, %v; want host_credentials and default_tenant %s", id, got, err, src)
		}
	}
	recs := a.adminRecs()
	if len(recs) != 2*len(want) {
		t.Fatalf("got %d audit records, want one per project per setting (%d)", len(recs), 2*len(want))
	}
	for _, r := range recs {
		switch {
		case r.HostCredentialsChanged && r.HostCredentials != want[r.ProjectID]:
			t.Fatalf("host_credentials record for %s says %s, want %s", r.ProjectID, r.HostCredentials, want[r.ProjectID])
		case r.DefaultTenantChanged && r.DefaultTenant != want[r.ProjectID]:
			t.Fatalf("default_tenant record for %s says %s, want %s", r.ProjectID, r.DefaultTenant, want[r.ProjectID])
		}
	}

	// A host default tenant configured later reaches the default project.
	later := service.New(repo, nil, nil, service.WithHostDefaultTenant("main"))
	if got, err := later.DefaultTenant(ctx, "default"); err != nil || got != "main" {
		t.Fatalf("default project's tenant after setting the host value = %q, %v; want main", got, err)
	}
}
