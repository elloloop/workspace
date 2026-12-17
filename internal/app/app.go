// Package app assembles the workspace service HTTP handler from injected
// dependencies. It is shared by the production binary (cmd/workspace), the
// embeddable library (workspaceserver), and the e2e tests, so all three
// exercise the same middleware chain and handler registration.
package app

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	"github.com/elloloop/workspace/gen/go/workspace/v1/workspacev1connect"
	"github.com/elloloop/workspace/internal/config"
	connecthandler "github.com/elloloop/workspace/internal/connect"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/service"
)

// Deps are the injectable dependencies needed to build the handler. The full
// service configuration is the single canonical *config.Config (the same struct
// the env loader fills and an embedder passes), NOT re-declared field by field;
// the remaining fields are runtime dependencies that cannot be expressed as env
// config (the persistence driver, the logger, and the optional audit sinks).
type Deps struct {
	// Config is the single source of truth for all service knobs.
	Config *config.Config
	// Repo is the persistence driver.
	Repo service.Repository
	// Logger is the structured logger; nil becomes a no-op.
	Logger *zap.Logger
	// DecisionLogger, when non-nil, receives an audit record for every
	// Check/CheckSet decision. The caller owns its lifecycle (Close).
	DecisionLogger service.DecisionLogger
	// AuditLogger, when non-nil, receives an append-only audit record for every
	// relation-tuple change and admin mutation. The caller owns its lifecycle.
	AuditLogger service.AuditLogger
	// TracerProvider optionally overrides the global OpenTelemetry TracerProvider.
	TracerProvider trace.TracerProvider
	// MeterProvider optionally overrides the global OpenTelemetry MeterProvider.
	MeterProvider metric.MeterProvider
}

// New builds the full HTTP handler: the four Connect services plus health
// routes, wrapped in the recover → service-auth middleware chain. It
// also seeds the default project so the deployment's default shard is always
// resolvable.
func New(ctx context.Context, d Deps) (http.Handler, error) {
	logger := d.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	cfg := d.Config
	if cfg == nil {
		cfg = &config.Config{}
	}
	// An embedder builds Config without the env loader's validation, so the
	// authentication mode is checked here too: no-auth never starts by accident.
	if err := cfg.ValidateAuth(); err != nil {
		return nil, err
	}
	tp := d.TracerProvider
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	repo := d.Repo
	dbSystem := "memory"
	if cfg.PostgresDSN != "" {
		dbSystem = "postgresql"
	}
	if repo != nil {
		repo = service.NewTracingRepository(repo, dbSystem, tp)
	}
	opts := []service.Option{
		service.WithMaxListObjects(cfg.MaxListObjects),
		service.WithMaxExpandNodes(cfg.MaxExpandNodes),
		service.WithMaxCheckReads(cfg.MaxCheckReads),
		service.WithDataRegion(cfg.DataRegion),
		service.WithHostDefaultTenant(cfg.DefaultTenantID),
		service.WithLogger(logger),
		service.WithTracerProvider(tp),
	}
	if d.DecisionLogger != nil {
		opts = append(opts, service.WithDecisionLogger(d.DecisionLogger))
	}
	if d.AuditLogger != nil {
		opts = append(opts, service.WithAuditLogger(d.AuditLogger))
	}
	svc := service.New(repo, nil, nil, opts...)
	// The upgrade runs before anything else touches projects, and a failure
	// stops the boot: serving without it would cut off (or expose) projects.
	if err := svc.UpgradeHostDefaults(ctx, service.HostValues{
		Credentials: cfg.HostCallersInUse(), DefaultTenant: cfg.DefaultTenantID != "",
		DefaultProjectID: cfg.DefaultProjectID,
	}); err != nil {
		return nil, err
	}
	if err := svc.EnsureDefaultProject(ctx, cfg.DefaultProjectID); err != nil {
		return nil, err
	}
	hostCreds, err := importPinnedCredentials(ctx, svc, cfg.ServiceCredentials, logger)
	if err != nil {
		return nil, err
	}
	h, err := connecthandler.NewHandlerWithMeter(svc, cfg, d.MeterProvider)
	if err != nil {
		return nil, err
	}
	proxies, err := config.ParseTrustedProxies(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	// Install the engine-backstop collector centrally on every service handler, so
	// EVERY engine evaluation — data-plane and product-surface alike — feeds
	// authz_eval_backstop_total, counted once per reason per request, and any
	// future engine-check entrypoint is covered without a per-handler install.
	hOpts := connect.WithInterceptors(h.Interceptors()...)
	wsPath, wsHandler := workspacev1connect.NewWorkspaceServiceHandler(h, hOpts)
	mux.Handle(wsPath, wsHandler)
	grpPath, grpHandler := workspacev1connect.NewGroupServiceHandler(h, hOpts)
	mux.Handle(grpPath, grpHandler)
	azPath, azHandler := workspacev1connect.NewAuthzServiceHandler(h, hOpts)
	mux.Handle(azPath, azHandler)
	adminPath, adminHandler := workspacev1connect.NewAdminServiceHandler(h, hOpts)
	mux.Handle(adminPath, adminHandler)
	seatPath, seatHandler := workspacev1connect.NewSeatServiceHandler(h, hOpts)
	mux.Handle(seatPath, seatHandler)

	health := middleware.Health()
	mux.Handle("/healthz", health)
	mux.Handle("/readyz", health)

	return middleware.Chain(mux,
		middleware.Recover(logger),
		middleware.ServiceAuth(middleware.AuthPolicy{
			Tokens: cfg.ServiceAuthTokens, Credentials: hostCreds, InsecureNoAuth: cfg.InsecureNoAuth,
			Lookup: storedCredentialLookup(svc), RefusedPerMinute: cfg.RefusedRequestLimitPerMinute, TrustedProxies: proxies,
			TracerProvider: tp, TrustedTraceCallers: cfg.TraceTrustedCallers, TrustAllTraceCallers: cfg.TraceTrustAllCallers,
		}, logger),
	), nil
}
