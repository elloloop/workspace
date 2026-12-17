package observability

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	colmetric "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

func clearOTELEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		EnvSDKDisabled, EnvEndpoint, EnvTracesEndpoint, EnvMetricsEndpoint, EnvLogsEndpoint,
		EnvProtocol, EnvTracesProtocol, EnvMetricsProtocol, EnvLogsProtocol,
		EnvTracesExporter, EnvMetricsExporter, EnvLogsExporter,
		EnvTracesSampler, EnvTracesSamplerArg, EnvServiceName,
		"OTEL_RESOURCE_ATTRIBUTES", "OTEL_EXPORTER_OTLP_CERTIFICATE",
		"OTEL_METRIC_EXPORT_INTERVAL",
	} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unset %s: %v", k, err)
		}
	}
}

func TestLoadConfigValidation(t *testing.T) {
	t.Run("defaults disabled", func(t *testing.T) {
		clearOTELEnv(t)
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.TracesEnabled() || cfg.MetricsEnabled() || cfg.LogsEnabled() {
			t.Fatal("expected all OTLP signals disabled by default")
		}
		if cfg.ServiceName != DefaultServiceName {
			t.Fatalf("ServiceName = %q, want %q", cfg.ServiceName, DefaultServiceName)
		}
	})

	badCases := []struct {
		name string
		env  string
		val  string
	}{
		{"endpoint without scheme", EnvEndpoint, "collector.example.com:4318"},
		{"endpoint ftp scheme", EnvEndpoint, "ftp://collector.example.com:4318"},
		{"endpoint with query", EnvTracesEndpoint, "https://collector.example.com:4318?x=1"},
		{"metrics endpoint invalid", EnvMetricsEndpoint, "http://"},
		{"logs endpoint invalid", EnvLogsEndpoint, "https://user:pass@collector.example.com:4318"},
		{"bad shared protocol", EnvProtocol, "http/json"},
		{"bad traces protocol", EnvTracesProtocol, "tcp"},
		{"bad traces exporter", EnvTracesExporter, "jaeger"},
		{"bad metrics exporter", EnvMetricsExporter, "prometheus"},
		{"bad logs exporter", EnvLogsExporter, "stdout"},
		{"bad sampler", EnvTracesSampler, "invalid_sampler"},
		{"bad sampler ratio text", EnvTracesSamplerArg, "abc"},
		{"bad sampler ratio > 1", EnvTracesSamplerArg, "1.5"},
		{"bad sdk disabled", EnvSDKDisabled, "notabool"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			clearOTELEnv(t)
			t.Setenv(tc.env, tc.val)
			_, err := LoadConfig()
			if err == nil {
				t.Fatalf("expected error for %s=%q", tc.env, tc.val)
			}
			if !strings.Contains(err.Error(), tc.env) {
				t.Fatalf("error %q must name setting %s", err.Error(), tc.env)
			}
		})
	}
}

func TestSetupDisabledVsEnabledAndShutdown(t *testing.T) {
	clearOTELEnv(t)
	tel, err := Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup off: %v", err)
	}
	if tel.sdkTracer != nil || tel.sdkMeter != nil {
		t.Fatal("expected nil SDK providers when OTLP endpoint is unset")
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown off: %v", err)
	}

	var mu sync.Mutex
	var traceHits, metricHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/traces":
			var req coltrace.ExportTraceServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			traceHits++
		case "/v1/metrics":
			var req colmetric.ExportMetricsServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			metricHits++
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(srv.Close)

	clearOTELEnv(t)
	t.Setenv(EnvEndpoint, srv.URL)
	t.Setenv(EnvServiceName, "workspace-test")
	t.Setenv(EnvTracesSampler, "traceidratio")
	t.Setenv(EnvTracesSamplerArg, "1.0")

	tel, err = Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup on: %v", err)
	}
	if tel.sdkTracer == nil || tel.sdkMeter == nil {
		t.Fatal("expected active SDK tracer and meter providers")
	}
	_, sp := tel.TracerProvider.Tracer("test").Start(context.Background(), "op")
	sp.End()
	c, err := tel.MeterProvider.Meter("test").Int64Counter("test_counter")
	if err != nil {
		t.Fatalf("Int64Counter: %v", err)
	}
	c.Add(context.Background(), 1)

	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown on: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if traceHits == 0 || metricHits == 0 {
		t.Fatalf("expected OTLP traces & metrics pushed on flush; traceHits=%d metricHits=%d", traceHits, metricHits)
	}
}

func TestSetupHonoursHTTPS(t *testing.T) {
	var mu sync.Mutex
	var traceHits int
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			mu.Lock()
			traceHits++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(tlsSrv.Close)

	certFile := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	clearOTELEnv(t)
	t.Setenv(EnvTracesEndpoint, tlsSrv.URL+"/v1/traces")
	t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", certFile)

	tel, err := Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup https: %v", err)
	}
	_, sp := tel.TracerProvider.Tracer("test").Start(context.Background(), "tls_op")
	sp.End()
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown https: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if traceHits == 0 {
		t.Fatal("expected TLS trace export to HTTPS collector")
	}
}

func TestSetupDeadCollectorDoesNotFailRequests(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	clearOTELEnv(t)
	t.Setenv(EnvEndpoint, "http://"+addr)

	core, logs := observer.New(zapcore.InfoLevel)
	tel, err := Setup(context.Background(), zap.New(core))
	if err != nil {
		t.Fatalf("dead collector must not abort Setup: %v", err)
	}
	_, sp := tel.TracerProvider.Tracer("test").Start(context.Background(), "op")
	sp.End()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = tel.Shutdown(ctx)
	if logs.FilterMessage("log_export_failed").Len() > 1 {
		t.Fatalf("expected at most 1 error report within 1 minute, got %d", logs.FilterMessage("log_export_failed").Len())
	}
}

func TestConfigSignalsAndGRPC(t *testing.T) {
	clearOTELEnv(t)
	t.Setenv(EnvEndpoint, "http://127.0.0.1:4317")
	t.Setenv(EnvProtocol, ProtocolGRPC)
	t.Setenv(EnvTracesExporter, "none")
	t.Setenv(EnvMetricsExporter, "otlp")
	t.Setenv(EnvLogsExporter, "otlp")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.TracesEnabled() {
		t.Fatal("TracesEnabled should be false when OTEL_TRACES_EXPORTER=none")
	}
	if !cfg.MetricsEnabled() || !cfg.LogsEnabled() {
		t.Fatal("MetricsEnabled and LogsEnabled should be true")
	}
	if cfg.MetricsProtocol != ProtocolGRPC || cfg.LogsProtocol != ProtocolGRPC {
		t.Fatalf("protocols = %q / %q, want %q", cfg.MetricsProtocol, cfg.LogsProtocol, ProtocolGRPC)
	}

	tel, err := Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup grpc: %v", err)
	}
	if tel.sdkTracer != nil || tel.sdkMeter == nil {
		t.Fatalf("unexpected providers: tracer=%v meter=%v", tel.sdkTracer, tel.sdkMeter)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = tel.Shutdown(ctx)

	lp, err := NewLogProvider(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewLogProvider grpc: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	_ = lp.Shutdown(ctx2)

	t.Setenv(EnvSDKDisabled, "true")
	cfgDisabled, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig disabled: %v", err)
	}
	if cfgDisabled.TracesEnabled() || cfgDisabled.MetricsEnabled() || cfgDisabled.LogsEnabled() {
		t.Fatal("expected all signals disabled when OTEL_SDK_DISABLED=true")
	}
}

func TestErrorReporterRateLimit(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	now := time.Unix(1_000, 0)
	r := NewErrorReporter(zap.New(core), func() time.Time { return now })

	r.Handle(errors.New("first"))
	r.Handle(errors.New("suppressed"))
	now = now.Add(time.Minute)
	r.Handle(errors.New("after a minute"))

	entries := logs.FilterMessage("log_export_failed").All()
	if len(entries) != 2 {
		t.Fatalf("got %d reports, want 2", len(entries))
	}
}
