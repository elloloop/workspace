package connect

import (
	"context"
	"testing"

	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
)

// testDefaultProject is the deployment default project the handler tests use.
const testDefaultProject = "default"

// newSeededService builds a memory-backed Service with the deployment's default
// project seeded, as app.New does at boot, so a handler test calling without a
// pinned credential (a host caller) reaches it.
func newSeededService(t *testing.T, opts ...service.Option) *service.Service {
	t.Helper()
	svc := service.New(memory.New(), nil, nil, opts...)
	if err := svc.EnsureDefaultProject(context.Background(), testDefaultProject); err != nil {
		t.Fatalf("seed default project: %v", err)
	}
	return svc
}
