package service

import (
	"context"
	"fmt"

	"go.uber.org/zap"
)

// HostCredentialsUpgrade names the one-time upgrade that gave every project
// that existed before the per-project host-credentials setting its value.
const HostCredentialsUpgrade = "host_credentials_opt_in"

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

// UpgradeHostCredentials gives every existing project its host-credentials
// setting, once per database. Before the setting existed, the host's own
// credentials (flat tokens, credentials not pinned to a project, or every
// caller when no credential is configured) reached every project, registered
// or not. When hostCallersInUse, existing projects keep that access: each is
// recorded as host_default, and project ids that hold data without a project
// row are registered first so they keep working too. Otherwise each is
// recorded as none. The deployment's default project (defaultProjectID) is
// the host's own, so it is always recorded as host_default, as it is when it
// is first seeded. Every project changed gets one audit record.
func (s *Service) UpgradeHostCredentials(ctx context.Context, hostCallersInUse bool, defaultProjectID string) error {
	sourceFor := func(id string) HostDefaultSource {
		if hostCallersInUse || id == defaultProjectID {
			return SourceHostDefault
		}
		return SourceNone
	}
	changed, ran, err := s.repo.ApplyProjectUpgrade(ctx, ProjectUpgrade{
		Marker:             HostCredentialsUpgrade,
		RegisterDiscovered: hostCallersInUse,
		Apply: func(p *Project) bool {
			if p.HostCredentials != "" {
				return false
			}
			p.HostCredentials = sourceFor(p.ID)
			return true
		},
	}, s.now())
	if err != nil {
		return fmt.Errorf("upgrade %s: %w", HostCredentialsUpgrade, err)
	}
	if !ran {
		return nil
	}
	now := s.now()
	for _, id := range changed {
		s.resolver.invalidate(id)
		if s.auditLog != nil {
			s.auditLog.LogAdminMutation(ctx, AdminAuditRecord{
				Action: AdminActionUpgradeHostDefaults, ProjectID: id,
				HostCredentials: sourceFor(id), HostCredentialsChanged: true, At: now,
			})
		}
	}
	s.log.Info("host_defaults_upgrade_applied",
		zap.String("upgrade", HostCredentialsUpgrade),
		zap.Bool("host_callers_in_use", hostCallersInUse),
		zap.Int("projects", len(changed)))
	return nil
}
