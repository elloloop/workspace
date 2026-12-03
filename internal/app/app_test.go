package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/elloloop/workspace/internal/config"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
)

var errUpgradeStore = errors.New("store unavailable")

// failingUpgradeRepo is a store whose one-time project upgrade cannot run.
type failingUpgradeRepo struct{ *memory.Store }

func (failingUpgradeRepo) ApplyProjectUpgrade(context.Context, service.ProjectUpgrade, time.Time) ([]string, bool, error) {
	return nil, false, errUpgradeStore
}

// TestNewFailsClosedWhenUpgradeFails: serving without the host-credentials
// upgrade would cut existing projects off or leave their setting undecided, so
// a failed upgrade stops the boot.
func TestNewFailsClosedWhenUpgradeFails(t *testing.T) {
	_, err := New(context.Background(), Deps{
		Config: &config.Config{DefaultProjectID: "default"},
		Repo:   failingUpgradeRepo{memory.New()},
	})
	if !errors.Is(err, errUpgradeStore) {
		t.Fatalf("New = %v, want the upgrade failure", err)
	}
}

// TestNewRefusesBadTrustedProxies: an embedder builds Config directly, without
// the env loader's validation, so a malformed trusted-proxy list must still
// stop the boot rather than leave the admin limiter keyed on spoofable input.
func TestNewRefusesBadTrustedProxies(t *testing.T) {
	_, err := New(context.Background(), Deps{
		Config: &config.Config{DefaultProjectID: "default", TrustedProxyCIDRs: []string{"10.0.0.1"}},
		Repo:   memory.New(),
	})
	if err == nil {
		t.Fatal("New accepted a trusted proxy that is not a CIDR prefix")
	}
}
