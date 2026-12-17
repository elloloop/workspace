package observability

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"
)

const (
	// flushTimeout bounds how long Shutdown waits for pending OTLP batches.
	flushTimeout = 5 * time.Second
	// errorReportInterval caps background export failure log lines to at most
	// once per minute across all signals.
	errorReportInterval = time.Minute
)

// Telemetry holds optional OpenTelemetry trace and metric providers built
// from standard OTEL_* configuration. When export is disabled for a signal, its
// provider falls back to an OpenTelemetry no-op provider.
type Telemetry struct {
	TracerProvider trace.TracerProvider
	MeterProvider  metric.MeterProvider

	sdkTracer *sdktrace.TracerProvider
	sdkMeter  *sdkmetric.MeterProvider
}

// Setup configures OpenTelemetry tracing and OTLP metric push from OTEL_*
// environment variables. Export is off unless an endpoint variable is set;
// malformed OTEL_* settings return a startup error naming the setting, while
// unreachable collectors never fail startup and log export errors at most once
// per minute to localLogger (a stdout-only logger that must not wrap an OTLP
// log bridge).
func Setup(ctx context.Context, localLogger *zap.Logger) (*Telemetry, error) {
	if localLogger == nil {
		localLogger = zap.NewNop()
	}
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}

	// Always install the W3C TraceContext propagator so inbound traceparent
	// headers can be read and linked or logged even when export is disabled.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	InstallErrorHandler(localLogger)

	t := &Telemetry{
		TracerProvider: tracenoop.NewTracerProvider(),
		MeterProvider:  noop.NewMeterProvider(),
	}

	var res *resource.Resource
	if cfg.TracesEnabled() || cfg.MetricsEnabled() {
		res, err = BuildResource(ctx, cfg.ServiceName)
		if err != nil {
			return nil, fmt.Errorf("observability: build resource: %w", err)
		}
	}

	if cfg.TracesEnabled() {
		tp, err := buildTracerProvider(ctx, cfg, res)
		if err != nil {
			localLogger.Warn("trace_export_failed", zap.Error(fmt.Errorf("trace export off: %w", err)))
		} else {
			t.sdkTracer = tp
			t.TracerProvider = tp
			otel.SetTracerProvider(tp)
		}
	}

	if cfg.MetricsEnabled() {
		mp, err := buildMeterProvider(ctx, cfg, res)
		if err != nil {
			localLogger.Warn("metric_export_failed", zap.Error(fmt.Errorf("metric export off: %w", err)))
		} else {
			t.sdkMeter = mp
			t.MeterProvider = mp
			otel.SetMeterProvider(mp)
		}
	}

	return t, nil
}

// Shutdown flushes and closes any active trace and metric providers within the
// bounded shutdown timeout.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		ctx, cancel = context.WithTimeout(ctx, flushTimeout)
		defer cancel()
	}
	var errs []error
	if t.sdkTracer != nil {
		if err := t.sdkTracer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("observability: shutdown traces: %w", err))
		}
	}
	if t.sdkMeter != nil {
		if err := t.sdkMeter.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("observability: shutdown metrics: %w", err))
		}
	}
	return errors.Join(errs...)
}

// BuildResource builds the OpenTelemetry resource with service.name defaulting
// to serviceName and OTEL_SERVICE_NAME / OTEL_RESOURCE_ATTRIBUTES applied.
func BuildResource(ctx context.Context, serviceName string) (*resource.Resource, error) {
	if serviceName == "" {
		serviceName = DefaultServiceName
	}
	// Later options override earlier ones so OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES win over defaults.
	res, err := resource.New(ctx,
		resource.WithAttributes(attribute.String("service.name", serviceName)),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv(),
	)
	if errors.Is(err, resource.ErrPartialResource) {
		otel.Handle(fmt.Errorf("observability: build resource: %w", err))
		return res, nil
	}
	return res, err
}

// NewLogProvider builds the OTLP log provider from validated Config.
func NewLogProvider(ctx context.Context, cfg Config) (*sdklog.LoggerProvider, error) {
	var exp sdklog.Exporter
	var err error
	switch cfg.LogsProtocol {
	case ProtocolGRPC:
		exp, err = otlploggrpc.New(ctx)
	default:
		exp, err = otlploghttp.New(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("build OTLP log exporter: %w", err)
	}
	res, err := BuildResource(ctx, cfg.ServiceName)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("build log resource: %w", err), exp.Shutdown(ctx))
	}
	return sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)),
	), nil
}

func buildTracerProvider(ctx context.Context, cfg Config, res *resource.Resource) (*sdktrace.TracerProvider, error) {
	var exp *otlptrace.Exporter
	var err error
	switch cfg.TracesProtocol {
	case ProtocolGRPC:
		exp, err = otlptracegrpc.New(ctx)
	default:
		exp, err = otlptracehttp.New(ctx)
	}
	if err != nil {
		return nil, err
	}
	return sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithSampler(cfg.sampler()),
		sdktrace.WithBatcher(exp),
	), nil
}

func buildMeterProvider(ctx context.Context, cfg Config, res *resource.Resource) (*sdkmetric.MeterProvider, error) {
	var exp sdkmetric.Exporter
	var err error
	switch cfg.MetricsProtocol {
	case ProtocolGRPC:
		exp, err = otlpmetricgrpc.New(ctx)
	default:
		exp, err = otlpmetrichttp.New(ctx)
	}
	if err != nil {
		return nil, err
	}
	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp)),
	), nil
}

// InstallErrorHandler routes OpenTelemetry background export errors to local
// at most once per minute. Passing a local-only logger prevents export errors
// from looping back into an OTLP log bridge.
func InstallErrorHandler(local *zap.Logger) {
	otel.SetErrorHandler(NewErrorReporter(local, time.Now))
}

// ErrorReporter is an otel.ErrorHandler that logs at most once per minute.
type ErrorReporter struct {
	local *zap.Logger
	now   func() time.Time
	start time.Time
	last  atomic.Int64 // nanoseconds after start + 1; 0 means never
}

// NewErrorReporter constructs an ErrorReporter using local and clock now.
func NewErrorReporter(local *zap.Logger, now func() time.Time) *ErrorReporter {
	if local == nil {
		local = zap.NewNop()
	}
	if now == nil {
		now = time.Now
	}
	return &ErrorReporter{local: local, now: now, start: now()}
}

// Handle logs an OTel export error at most once every errorReportInterval.
func (e *ErrorReporter) Handle(err error) {
	if err == nil {
		return
	}
	at := int64(e.now().Sub(e.start)) + 1
	prev := e.last.Load()
	if prev != 0 && time.Duration(at-prev) < errorReportInterval {
		return
	}
	if !e.last.CompareAndSwap(prev, at) {
		return
	}
	e.local.Warn("log_export_failed", zap.Error(err))
}
