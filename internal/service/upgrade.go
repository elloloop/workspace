package service

import (
	"context"
	"fmt"

	"go.uber.org/zap"
)

// HostCredentialsUpgrade names the one-time upgrade that gave every project
// that existed before the per-project host-credentials setting its value.
const HostCredentialsUpgrade = "host_credentials_opt_in"

// DefaultTenantUpgrade names the one-time upgrade that gave every project that
// existed before the per-project default-tenant setting its value.
const DefaultTenantUpgrade = "default_tenant_opt_in"

// ProjectUpgrade is a change applied once per database to every stored
// project, the first time a binary that needs it boots. The marker makes it
// one-time: a project created afterwards starts from its own defaults and is
// never swept up by a later boot.
type ProjectUpgrade struct {
	// Marker names the upgrade; a database records it when the upgrade runs.
	Marker string
	// RegisterDiscovered also registers, before Apply runs, every project id
	// that holds data but has no project row, with default settings and its id
	// as its name.
	RegisterDiscovered bool
	// Apply changes one project in place and reports whether it changed it.
	Apply func(p *Project) bool
}

// HostValues says which customer-facing settings the host has a server-wide
// value for in this deployment's configuration.
type HostValues struct {
	// Credentials: the configuration's callers act as the host (a flat token,
	// an unpinned credential, the no-auth mode, or no credential at all, which
	// before service auth was always on trusted every caller).
	Credentials bool
	// DefaultTenant: GATEWAY_DEFAULT_TENANT_ID is set.
	DefaultTenant bool
	// DefaultProjectID is the deployment's default project, the host's own:
	// the upgrade always records it as host_default for every setting, as it
	// is when it is first seeded.
	DefaultProjectID string
}

// hostDefaultSetting is one per-project setting that replaced a server-wide
// value: the upgrade that introduced it, the project field holding its source,
// and how an audit record names a change to it.
type hostDefaultSetting struct {
	marker string
	source func(p *Project) *HostDefaultSource
	audit  func(rec *AdminAuditRecord, src HostDefaultSource)
}

var (
	hostCredentialsSetting = hostDefaultSetting{
		marker: HostCredentialsUpgrade,
		source: func(p *Project) *HostDefaultSource { return &p.HostCredentials },
		audit: func(rec *AdminAuditRecord, src HostDefaultSource) {
			rec.HostCredentials, rec.HostCredentialsChanged = src, true
		},
	}
	defaultTenantSetting = hostDefaultSetting{
		marker: DefaultTenantUpgrade,
		source: func(p *Project) *HostDefaultSource { return &p.DefaultTenant },
		audit: func(rec *AdminAuditRecord, src HostDefaultSource) {
			rec.DefaultTenant, rec.DefaultTenantChanged = src, true
		},
	}
)

// UpgradeHostDefaults gives every existing project its value for each setting
// that used to be server-wide, once per database per setting. Before a setting
// existed, the host's server value applied to every project, registered or
// not. Where the host has a value configured, existing projects keep using it:
// each is recorded as host_default, and project ids that hold data without a
// project row are registered first so they keep working too. Otherwise each is
// recorded as none, except the deployment's default project, which is the
// host's own and is always recorded as host_default. Every project changed
// gets one audit record per setting.
func (s *Service) UpgradeHostDefaults(ctx context.Context, host HostValues) error {
	if err := s.upgradeHostDefault(ctx, hostCredentialsSetting, host.Credentials, host.DefaultProjectID); err != nil {
		return err
	}
	return s.upgradeHostDefault(ctx, defaultTenantSetting, host.DefaultTenant, host.DefaultProjectID)
}

func (s *Service) upgradeHostDefault(ctx context.Context, setting hostDefaultSetting, hostValueConfigured bool, defaultProjectID string) error {
	sourceFor := func(id string) HostDefaultSource {
		if hostValueConfigured || id == defaultProjectID {
			return SourceHostDefault
		}
		return SourceNone
	}
	changed, ran, err := s.repo.ApplyProjectUpgrade(ctx, ProjectUpgrade{
		Marker:             setting.marker,
		RegisterDiscovered: hostValueConfigured,
		Apply: func(p *Project) bool {
			field := setting.source(p)
			if *field != "" {
				return false
			}
			*field = sourceFor(p.ID)
			return true
		},
	}, s.now())
	if err != nil {
		return fmt.Errorf("upgrade %s: %w", setting.marker, err)
	}
	if !ran {
		return nil
	}
	now := s.now()
	for _, id := range changed {
		s.resolver.invalidate(id)
		if s.auditLog != nil {
			rec := AdminAuditRecord{Action: AdminActionUpgradeHostDefaults, ProjectID: id, At: now}
			setting.audit(&rec, sourceFor(id))
			s.auditLog.LogAdminMutation(ctx, rec)
		}
	}
	s.log.Info("host_defaults_upgrade_applied",
		zap.String("upgrade", setting.marker),
		zap.Bool("host_value_configured", hostValueConfigured),
		zap.Int("projects", len(changed)))
	return nil
}
