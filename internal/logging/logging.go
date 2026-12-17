// Package logging builds the service logger: zap's production JSON on stdout
// and, when OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_LOGS_ENDPOINT is
// set, the same records exported over OTLP to a collector. The OpenTelemetry
// SDK reads the standard OTEL_* variables itself (endpoint, headers,
// protocol, OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES), so a deploy
// configures the export without code.
package logging

import (
	"context"
	"fmt"
	"os"
	"time"

	"go.opentelemetry.io/contrib/bridges/otelzap"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/workspace/internal/observability"
)

const (
	// EndpointEnv turns the export on: the collector's base URL (http:// or
	// https://). Unset, empty or blank leaves stdout as the only output.
	EndpointEnv = observability.EnvEndpoint
	// defaultServiceName is service.name when OTEL_SERVICE_NAME does not set one.
	defaultServiceName = observability.DefaultServiceName
	// instrumentationScope names the bridge's logger on exported records.
	instrumentationScope = observability.InstrumentationScope
	// flushTimeout bounds how long Close waits for queued records to reach the collector.
	flushTimeout = 5 * time.Second
	// samplingTick is the window zap's production config samples over
	// (zap.Config.Build hardcodes it; the counts come from NewProductionConfig).
	samplingTick = time.Second
	// errorReportInterval is the most often an export failure is logged.
	errorReportInterval = time.Minute
)

// Logger is the service logger plus the export it may own.
type Logger struct {
	*zap.Logger
	local *zap.Logger
	// shutdown flushes and stops the export; nil when the export is off.
	shutdown     func(context.Context) error
	flushTimeout time.Duration
}

// Local returns the stdout-only logger without any OTLP bridge, safe for
// reporting background OpenTelemetry export errors without recursion.
func (l *Logger) Local() *zap.Logger {
	if l == nil || l.local == nil {
		return zap.NewNop()
	}
	return l.local
}

// New returns the service logger. With the export off it writes production JSON
// to stdout. With it on, malformed OTEL_* settings fail startup loudly with an
// error naming the setting; runtime export failures never block callers and are
// reported at most once a minute to stdout. A Fatal line is flushed before exit;
// call Close before exiting otherwise.
func New(ctx context.Context) (*Logger, error) { return newLogger(ctx, os.Exit) }

func newLogger(ctx context.Context, exit func(int), opts ...zap.Option) (*Logger, error) {
	cfgOTel, err := observability.LoadConfig()
	if err != nil {
		return nil, err
	}

	l := &Logger{flushTimeout: flushTimeout}
	opts = append(opts, zap.WithFatalHook(exitAfter{flush: l.Close, exit: exit}))
	// zap.NewProduction on stdout, with its sampler lifted out so it can sit
	// outside the tee below: stdout and the export then keep and drop the same lines.
	cfg := zap.NewProductionConfig()
	cfg.OutputPaths = []string{"stdout"}
	sampling := cfg.Sampling
	cfg.Sampling = nil
	unsampled, err := cfg.Build(opts...)
	if err != nil {
		return nil, fmt.Errorf("logging: build the stdout logger: %w", err)
	}
	sample := func(c zapcore.Core) zapcore.Core {
		sampled := zapcore.NewSamplerWithOptions(c, samplingTick, sampling.Initial, sampling.Thereafter)
		return importantExemptSampler{unsampled: c, sampled: sampled}
	}
	local := unsampled.WithOptions(zap.WrapCore(func(c zapcore.Core) zapcore.Core {
		return sample(stripContextCore{c})
	}))
	l.Logger = local
	l.local = local
	if !cfgOTel.LogsEnabled() {
		return l, nil
	}
	// Installed before the exporter is built, so the SDK's own complaints about
	// its runtime state are reported at most once per minute.
	observability.InstallErrorHandler(local)
	provider, err := observability.NewLogProvider(ctx, cfgOTel)
	if err != nil {
		// Runtime exporter construction failure (e.g. TLS mismatch): the
		// endpoint syntax already passed startup validation, so fall back to
		// stdout only and surface the warning once.
		local.Warn("log_export_failed", zap.Error(fmt.Errorf("export off, logging to stdout only: %w", err)))
		return l, nil
	}
	exported := otelzap.NewCore(instrumentationScope, otelzap.WithLoggerProvider(provider))
	l.Logger = unsampled.WithOptions(zap.WrapCore(func(c zapcore.Core) zapcore.Core {
		return sample(zapcore.NewTee(stripContextCore{c}, levelled{Core: exported, LevelEnabler: c}))
	}))
	l.shutdown = provider.Shutdown
	return l, nil
}

// Close writes out the local output and flushes the export within its budget.
// It is safe to call more than once.
func (l *Logger) Close() error {
	// Sync on stdout reports EINVAL for a terminal or pipe on some platforms;
	// there is nothing buffered to lose, so its error is not the caller's concern.
	_ = l.Sync()
	if l.shutdown == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.flushTimeout)
	defer cancel()
	if err := l.shutdown(ctx); err != nil {
		return fmt.Errorf("logging: flush the export: %w", err)
	}
	return nil
}

// levelled gives the exported core the local core's level, so the collector
// receives exactly the levels the local output does.
type levelled struct {
	zapcore.Core
	zapcore.LevelEnabler
}

func (l levelled) Enabled(lvl zapcore.Level) bool { return l.LevelEnabler.Enabled(lvl) }

func (l levelled) With(fields []zapcore.Field) zapcore.Core {
	return levelled{Core: l.Core.With(fields), LevelEnabler: l.LevelEnabler}
}

func (l levelled) Check(e zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if !l.Enabled(e.Level) {
		return ce
	}
	return l.Core.Check(e, ce)
}

// exitAfter is the Fatal hook: flush everything, then exit as zap would.
type exitAfter struct {
	flush func() error
	exit  func(int)
}

func (h exitAfter) OnWrite(*zapcore.CheckedEntry, []zapcore.Field) {
	_ = h.flush() // exiting regardless; the local output already holds the line
	h.exit(1)
}

func newErrorReporter(local *zap.Logger, now func() time.Time) *observability.ErrorReporter {
	return observability.NewErrorReporter(local, now)
}

// importantExemptSampler bypasses burst sampling for refusal and fault error
// lines so an alertable event is never dropped during high request throughput.
type importantExemptSampler struct {
	unsampled zapcore.Core
	sampled   zapcore.Core
}

func (s importantExemptSampler) Enabled(lvl zapcore.Level) bool {
	return s.unsampled.Enabled(lvl)
}

func (s importantExemptSampler) With(fields []zapcore.Field) zapcore.Core {
	return importantExemptSampler{
		unsampled: s.unsampled.With(fields),
		sampled:   s.sampled.With(fields),
	}
}

func (s importantExemptSampler) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if ent.Message == "refusal" || ent.Message == "request_error" || ent.Level >= zapcore.ErrorLevel {
		return s.unsampled.Check(ent, ce)
	}
	return s.sampled.Check(ent, ce)
}

func (s importantExemptSampler) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	if ent.Message == "refusal" || ent.Message == "request_error" || ent.Level >= zapcore.ErrorLevel {
		return s.unsampled.Write(ent, fields)
	}
	return s.sampled.Write(ent, fields)
}

func (s importantExemptSampler) Sync() error { return s.unsampled.Sync() }

// stripContextCore omits context.Context fields (used by otelzap to read the
// active trace/span IDs) from the stdout JSON encoder so stdout stays clean.
type stripContextCore struct {
	zapcore.Core
}

func (s stripContextCore) With(fields []zapcore.Field) zapcore.Core {
	return stripContextCore{s.Core.With(filterContextFields(fields))}
}

func (s stripContextCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if s.Enabled(ent.Level) {
		return ce.AddCore(ent, s)
	}
	return ce
}

func (s stripContextCore) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	return s.Core.Write(ent, filterContextFields(fields))
}

func filterContextFields(fields []zapcore.Field) []zapcore.Field {
	hasCtx := false
	for _, f := range fields {
		if _, ok := f.Interface.(context.Context); ok {
			hasCtx = true
			break
		}
	}
	if !hasCtx {
		return fields
	}
	out := make([]zapcore.Field, 0, len(fields)-1)
	for _, f := range fields {
		if _, ok := f.Interface.(context.Context); ok {
			continue
		}
		out = append(out, f)
	}
	return out
}
