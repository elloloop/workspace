// Package observability configures OpenTelemetry traces, metrics, and log
// export from standard OTEL_* environment variables and exposes a bounded
// shutdown and rate-limited export error reporter.
package observability

import (
	"fmt"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	// DefaultServiceName is the default service.name resource attribute when
	// OTEL_SERVICE_NAME is unset.
	DefaultServiceName = "workspace"

	// InstrumentationScope names telemetry emitted by this service.
	InstrumentationScope = "github.com/elloloop/workspace"

	// EnvSDKDisabled turns all OpenTelemetry export off when set to true.
	EnvSDKDisabled = "OTEL_SDK_DISABLED"
	// EnvEndpoint is the base OTLP collector URL (http:// or https://).
	EnvEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"
	// EnvTracesEndpoint overrides the OTLP endpoint for traces.
	EnvTracesEndpoint = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	// EnvMetricsEndpoint overrides the OTLP endpoint for metrics.
	EnvMetricsEndpoint = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
	// EnvLogsEndpoint overrides the OTLP endpoint for logs.
	EnvLogsEndpoint = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"

	// EnvProtocol selects the shared OTLP wire protocol (http/protobuf or grpc).
	EnvProtocol = "OTEL_EXPORTER_OTLP_PROTOCOL"
	// EnvTracesProtocol overrides the wire protocol for traces.
	EnvTracesProtocol = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"
	// EnvMetricsProtocol overrides the wire protocol for metrics.
	EnvMetricsProtocol = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL"
	// EnvLogsProtocol overrides the wire protocol for logs.
	EnvLogsProtocol = "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL"

	// EnvTracesExporter controls trace export (otlp or none).
	EnvTracesExporter = "OTEL_TRACES_EXPORTER"
	// EnvMetricsExporter controls OTLP metric push (otlp or none).
	EnvMetricsExporter = "OTEL_METRICS_EXPORTER"
	// EnvLogsExporter controls OTLP log export (otlp or none).
	EnvLogsExporter = "OTEL_LOGS_EXPORTER"

	// EnvTracesSampler selects the trace sampler.
	EnvTracesSampler = "OTEL_TRACES_SAMPLER"
	// EnvTracesSamplerArg configures ratio samplers in [0, 1].
	EnvTracesSamplerArg = "OTEL_TRACES_SAMPLER_ARG"
	// EnvServiceName overrides service.name.
	EnvServiceName = "OTEL_SERVICE_NAME"

	// ProtocolHTTPProtobuf is the default OTLP/HTTP protobuf protocol.
	ProtocolHTTPProtobuf = "http/protobuf"
	// ProtocolGRPC is the OTLP/gRPC protocol.
	ProtocolGRPC = "grpc"
)

// Config holds the resolved OpenTelemetry configuration parsed from OTEL_*
// environment variables.
type Config struct {
	SDKDisabled     bool
	ServiceName     string
	Endpoint        string
	TracesEndpoint  string
	MetricsEndpoint string
	LogsEndpoint    string

	TracesProtocol  string
	MetricsProtocol string
	LogsProtocol    string

	TracesExporter  string
	MetricsExporter string
	LogsExporter    string

	TracesSampler    string
	TracesSamplerArg float64
}

// LoadConfig reads and validates standard OTEL_* environment variables from the
// process environment.
func LoadConfig() (Config, error) {
	return loadConfig(os.Getenv)
}

// ValidateEnv validates every standard OTEL_* setting in the process
// environment so misconfigured endpoints or samplers fail startup loudly.
func ValidateEnv() error {
	_, err := LoadConfig()
	return err
}

func loadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{
		ServiceName:      DefaultServiceName,
		TracesProtocol:   ProtocolHTTPProtobuf,
		MetricsProtocol:  ProtocolHTTPProtobuf,
		LogsProtocol:     ProtocolHTTPProtobuf,
		TracesSampler:    "parentbased_always_on",
		TracesSamplerArg: 1.0,
	}

	if v := strings.TrimSpace(getenv(EnvServiceName)); v != "" {
		cfg.ServiceName = v
	}
	if v := strings.TrimSpace(getenv(EnvSDKDisabled)); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("%s: invalid boolean %q", EnvSDKDisabled, v)
		}
		cfg.SDKDisabled = b
	}

	var err error
	if cfg.Endpoint, err = ValidateEndpoint(EnvEndpoint, getenv(EnvEndpoint)); err != nil {
		return Config{}, err
	}
	if cfg.TracesEndpoint, err = ValidateEndpoint(EnvTracesEndpoint, getenv(EnvTracesEndpoint)); err != nil {
		return Config{}, err
	}
	if cfg.MetricsEndpoint, err = ValidateEndpoint(EnvMetricsEndpoint, getenv(EnvMetricsEndpoint)); err != nil {
		return Config{}, err
	}
	if cfg.LogsEndpoint, err = ValidateEndpoint(EnvLogsEndpoint, getenv(EnvLogsEndpoint)); err != nil {
		return Config{}, err
	}

	sharedProto := ProtocolHTTPProtobuf
	if v := strings.TrimSpace(getenv(EnvProtocol)); v != "" {
		sharedProto, err = validateProtocol(EnvProtocol, v)
		if err != nil {
			return Config{}, err
		}
	}
	if cfg.TracesProtocol, err = resolveProtocol(EnvTracesProtocol, getenv(EnvTracesProtocol), sharedProto); err != nil {
		return Config{}, err
	}
	if cfg.MetricsProtocol, err = resolveProtocol(EnvMetricsProtocol, getenv(EnvMetricsProtocol), sharedProto); err != nil {
		return Config{}, err
	}
	if cfg.LogsProtocol, err = resolveProtocol(EnvLogsProtocol, getenv(EnvLogsProtocol), sharedProto); err != nil {
		return Config{}, err
	}

	if cfg.TracesExporter, err = validateExporter(EnvTracesExporter, getenv(EnvTracesExporter)); err != nil {
		return Config{}, err
	}
	if cfg.MetricsExporter, err = validateExporter(EnvMetricsExporter, getenv(EnvMetricsExporter)); err != nil {
		return Config{}, err
	}
	if cfg.LogsExporter, err = validateExporter(EnvLogsExporter, getenv(EnvLogsExporter)); err != nil {
		return Config{}, err
	}

	if v := strings.TrimSpace(getenv(EnvTracesSampler)); v != "" {
		cfg.TracesSampler = strings.ToLower(v)
	}
	if err := validateSampler(&cfg, getenv); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ValidateEndpoint checks that a non-empty OTLP endpoint begins with http://
// or https://, parses as an absolute URL with a host, and contains no query,
// fragment, or userinfo. Errors always name envVar.
func ValidateEndpoint(envVar, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	low := strings.ToLower(trimmed)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return "", fmt.Errorf("%s: endpoint must start with http:// or https://", envVar)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%s: endpoint must be a valid http:// or https:// URL with a host and no query, fragment, or userinfo", envVar)
	}
	return trimmed, nil
}

func resolveProtocol(envVar, raw, fallback string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, nil
	}
	return validateProtocol(envVar, trimmed)
}

func validateProtocol(envVar, raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ProtocolHTTPProtobuf:
		return ProtocolHTTPProtobuf, nil
	case ProtocolGRPC:
		return ProtocolGRPC, nil
	default:
		return "", fmt.Errorf("%s: unsupported protocol %q (want %q or %q)", envVar, raw, ProtocolHTTPProtobuf, ProtocolGRPC)
	}
}

func validateExporter(envVar, raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "otlp", "none":
		return v, nil
	default:
		return "", fmt.Errorf("%s: unsupported exporter %q (want otlp or none)", envVar, raw)
	}
}

func validateSampler(cfg *Config, getenv func(string) string) error {
	switch cfg.TracesSampler {
	case "always_on", "always_off", "parentbased_always_on", "parentbased_always_off":
	case "traceidratio", "parentbased_traceidratio":
	default:
		return fmt.Errorf("%s: unsupported sampler %q", EnvTracesSampler, cfg.TracesSampler)
	}
	if raw := strings.TrimSpace(getenv(EnvTracesSamplerArg)); raw != "" {
		ratio, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(ratio) || ratio < 0 || ratio > 1 {
			return fmt.Errorf("%s: must be a number in [0, 1]", EnvTracesSamplerArg)
		}
		cfg.TracesSamplerArg = ratio
	}
	return nil
}

// TracesEnabled reports whether OTLP trace export is active.
func (c Config) TracesEnabled() bool {
	return !c.SDKDisabled && c.TracesExporter != "none" && (c.TracesEndpoint != "" || c.Endpoint != "")
}

// MetricsEnabled reports whether OTLP metric push is active.
func (c Config) MetricsEnabled() bool {
	return !c.SDKDisabled && c.MetricsExporter != "none" && (c.MetricsEndpoint != "" || c.Endpoint != "")
}

// LogsEnabled reports whether OTLP log export is active.
func (c Config) LogsEnabled() bool {
	return !c.SDKDisabled && c.LogsExporter != "none" && (c.LogsEndpoint != "" || c.Endpoint != "")
}

func (c Config) sampler() sdktrace.Sampler {
	switch c.TracesSampler {
	case "always_on":
		return sdktrace.AlwaysSample()
	case "always_off":
		return sdktrace.NeverSample()
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(c.TracesSamplerArg)
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample())
	case "parentbased_traceidratio":
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(c.TracesSamplerArg))
	default:
		return sdktrace.ParentBased(sdktrace.AlwaysSample())
	}
}
