package connect

import (
	"context"
	"testing"

	"github.com/elloloop/workspace/internal/config"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
)

// testDefaultProject is the deployment default project the handler tests use.
const testDefaultProject = "default"

// testMaxBatchCheckItems is the BatchCheck cap the handler tests run with.
const testMaxBatchCheckItems = 100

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

// mustHandler builds a Handler over svc with the test defaults and every rate
// limiter off.
func mustHandler(t *testing.T, svc *service.Service) *Handler {
	t.Helper()
	return mustHandlerWith(t, svc, config.Config{})
}

// mustHandlerWith builds a Handler over svc from cfg, filling in the test
// default project and BatchCheck cap when cfg leaves them empty.
func mustHandlerWith(t *testing.T, svc *service.Service, cfg config.Config) *Handler {
	t.Helper()
	if cfg.DefaultProjectID == "" {
		cfg.DefaultProjectID = testDefaultProject
	}
	if cfg.MaxBatchCheckItems == 0 {
		cfg.MaxBatchCheckItems = testMaxBatchCheckItems
	}
	h, err := NewHandler(svc, &cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}
