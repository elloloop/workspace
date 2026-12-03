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

const hostTenant = "host-tenant"

// TestDefaultTenantIsPerProject is the regression for the host's default
// tenant applying to every project: GATEWAY_DEFAULT_TENANT_ID used to decide
// where every project's tenant-less requests landed. It now applies only to a
// project that opted in; another project uses its own default tenant, or the
// empty conventional one.
func TestDefaultTenantIsPerProject(t *testing.T) {
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil, service.WithHostDefaultTenant(hostTenant))
	specs := []service.ProjectSpec{
		{ID: "acme"},
		{ID: "globex", DefaultTenant: service.SourceProject, DefaultTenantID: "globex-main"},
		{ID: "initech", DefaultTenant: service.SourceHostDefault},
	}
	for _, spec := range specs {
		if _, err := svc.CreateProject(ctx, spec); err != nil {
			t.Fatalf("CreateProject %s: %v", spec.ID, err)
		}
	}
	if err := svc.EnsureDefaultProject(ctx, "default"); err != nil {
		t.Fatalf("EnsureDefaultProject: %v", err)
	}
	want := map[string]string{
		"acme":             "",
		"globex":           "globex-main",
		"initech":          hostTenant,
		"default":          hostTenant,
		"never-registered": "",
	}
	for project, tenant := range want {
		got, err := svc.DefaultTenant(ctx, project)
		if err != nil || got != tenant {
			t.Fatalf("DefaultTenant(%s) = %q, %v; want %q", project, got, err, tenant)
		}
	}

	// Switching a project's source takes effect at once on this instance.
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "globex", DefaultTenant: service.SourceNone}); err != nil {
		t.Fatalf("UpdateProject: %v", err)
	}
	if got, _ := svc.DefaultTenant(ctx, "globex"); got != "" {
		t.Fatalf("after opting out, DefaultTenant(globex) = %q, want empty", got)
	}
	p, err := svc.GetProject(ctx, "globex")
	if err != nil || p.DefaultTenant != service.SourceNone || p.DefaultTenantID != "" {
		t.Fatalf("globex after update = %+v, %v; want none with no tenant id", p, err)
	}
}

// TestDefaultTenantValidation refuses, at write time, a tenant id without the
// project source, a project source without a tenant id, an unknown source, and
// a tenant id a request could not carry.
func TestDefaultTenantValidation(t *testing.T) {
	ctx := context.Background()
	svc := service.New(memory.New(), nil, nil)
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme"}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	bad := []struct {
		name string
		src  service.HostDefaultSource
		id   string
	}{
		{"project without an id", service.SourceProject, ""},
		{"none with an id", service.SourceNone, "t1"},
		{"host default with an id", service.SourceHostDefault, "t1"},
		{"unknown source", "everyone", ""},
		{"control character", service.SourceProject, "t\x001"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "new", DefaultTenant: tc.src, DefaultTenantID: tc.id})
			if !errors.Is(err, service.ErrInvalidArgument) {
				t.Fatalf("CreateProject = %v, want ErrInvalidArgument", err)
			}
			_, err = svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", DefaultTenant: tc.src, DefaultTenantID: tc.id})
			if !errors.Is(err, service.ErrInvalidArgument) {
				t.Fatalf("UpdateProject = %v, want ErrInvalidArgument", err)
			}
		})
	}
	if _, err := svc.UpdateProject(ctx, service.ProjectUpdate{ID: "acme", DefaultTenantID: "t1"}); !errors.Is(err, service.ErrInvalidArgument) {
		t.Fatalf("an id with no source = %v, want ErrInvalidArgument", err)
	}
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "new", HostCredentials: service.SourceProject}); !errors.Is(err, service.ErrInvalidArgument) {
		t.Fatalf("host_credentials project = %v, want ErrInvalidArgument: a project has no credentials of its own to name", err)
	}
}

// TestDefaultTenantAudited: every change to the source or the project's own
// value is audited with the resulting value; an update that leaves both alone
// is not marked changed.
func TestDefaultTenantAudited(t *testing.T) {
	ctx := context.Background()
	a := &capturingAudit{}
	svc := service.New(memory.New(), nil, nil, service.WithAuditLogger(a))
	if _, err := svc.CreateProject(ctx, service.ProjectSpec{ID: "acme"}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	updates := []service.ProjectUpdate{
		{ID: "acme", DefaultTenant: service.SourceProject, DefaultTenantID: "a"},
		{ID: "acme", DefaultTenant: service.SourceProject, DefaultTenantID: "b"},
		{ID: "acme", Name: "Acme"},
	}
	for _, u := range updates {
		if _, err := svc.UpdateProject(ctx, u); err != nil {
			t.Fatalf("UpdateProject %+v: %v", u, err)
		}
	}
	recs := a.adminRecs()
	want := []struct {
		src     service.HostDefaultSource
		id      string
		changed bool
	}{{service.SourceNone, "", true}, {service.SourceProject, "a", true}, {service.SourceProject, "b", true}, {service.SourceProject, "b", false}}
	if len(recs) != len(want) {
		t.Fatalf("got %d records, want %d", len(recs), len(want))
	}
	for i, w := range want {
		if recs[i].DefaultTenant != w.src || recs[i].DefaultTenantID != w.id || recs[i].DefaultTenantChanged != w.changed {
			t.Fatalf("record %d = %+v, want source %q id %q changed %v", i, recs[i], w.src, w.id, w.changed)
		}
	}
}

// TestUpgradeDefaultTenant: on the first boot of a binary with the setting, a
// deployment that configured GATEWAY_DEFAULT_TENANT_ID keeps every existing
// project, registered or not, landing in it; one without leaves them on the
// empty default tenant. Either way it runs once.
func TestUpgradeDefaultTenant(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		want       service.HostDefaultSource
	}{
		{"host default tenant configured", true, service.SourceHostDefault},
		{"no host default tenant", false, service.SourceNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			repo := memory.New()
			now := time.Now()
			if err := repo.CreateProject(ctx, &service.Project{ID: "acme", Name: "Acme", Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatalf("seed acme: %v", err)
			}
			if err := repo.WriteTuples(ctx, "unregistered", "", []authz.Tuple{{Namespace: "doc", ObjectID: "d1", Relation: "viewer", Subject: authz.Subject{UserID: "u1"}}}, nil); err != nil {
				t.Fatalf("seed tuples: %v", err)
			}
			a := &capturingAudit{}
			svc := service.New(repo, nil, nil, service.WithAuditLogger(a), service.WithHostDefaultTenant(hostTenant))
			if err := svc.UpgradeHostDefaults(ctx, service.HostValues{DefaultTenant: tc.configured}); err != nil {
				t.Fatalf("UpgradeHostDefaults: %v", err)
			}
			p, err := svc.GetProject(ctx, "acme")
			if err != nil || p.DefaultTenant != tc.want {
				t.Fatalf("acme = %+v, %v; want default tenant %q", p, err, tc.want)
			}
			if tc.configured {
				if got, _ := svc.DefaultTenant(ctx, "unregistered"); got != hostTenant {
					t.Fatalf("unregistered project with data lands in %q, want %q", got, hostTenant)
				}
			}
			n := len(a.adminRecs())
			if err := svc.UpgradeHostDefaults(ctx, service.HostValues{DefaultTenant: tc.configured}); err != nil {
				t.Fatalf("second boot: %v", err)
			}
			if len(a.adminRecs()) != n {
				t.Fatal("a second boot must not run the upgrade again")
			}
		})
	}
}
