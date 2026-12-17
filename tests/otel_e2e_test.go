package tests

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetric "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricpb "go.opentelemetry.io/proto/otlp/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/gen/go/workspace/v1/workspacev1connect"
	"github.com/elloloop/workspace/internal/logging"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/observability"
	"github.com/elloloop/workspace/internal/repo/memory"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
	"github.com/elloloop/workspace/workspaceserver"
)

type fakeOTLPCollector struct {
	mu      sync.Mutex
	traces  []*coltrace.ExportTraceServiceRequest
	metrics []*colmetric.ExportMetricsServiceRequest
	logs    []*collogs.ExportLogsServiceRequest
}

func (f *fakeOTLPCollector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var resp proto.Message
	switch r.URL.Path {
	case "/v1/traces":
		req := &coltrace.ExportTraceServiceRequest{}
		if err := proto.Unmarshal(body, req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.traces = append(f.traces, req)
		f.mu.Unlock()
		resp = &coltrace.ExportTraceServiceResponse{}
	case "/v1/metrics":
		req := &colmetric.ExportMetricsServiceRequest{}
		if err := proto.Unmarshal(body, req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.metrics = append(f.metrics, req)
		f.mu.Unlock()
		resp = &colmetric.ExportMetricsServiceResponse{}
	case "/v1/logs":
		req := &collogs.ExportLogsServiceRequest{}
		if err := proto.Unmarshal(body, req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.logs = append(f.logs, req)
		f.mu.Unlock()
		resp = &collogs.ExportLogsServiceResponse{}
	default:
		http.NotFound(w, r)
		return
	}
	raw, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(raw)
}

func (f *fakeOTLPCollector) allSpans() []*tracepb.Span {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*tracepb.Span
	for _, req := range f.traces {
		for _, rs := range req.GetResourceSpans() {
			for _, ss := range rs.GetScopeSpans() {
				out = append(out, ss.GetSpans()...)
			}
		}
	}
	return out
}

func (f *fakeOTLPCollector) allLogs() []*logspb.LogRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*logspb.LogRecord
	for _, req := range f.logs {
		for _, rl := range req.GetResourceLogs() {
			for _, sl := range rl.GetScopeLogs() {
				out = append(out, sl.GetLogRecords()...)
			}
		}
	}
	return out
}

func (f *fakeOTLPCollector) allMetrics() []*metricpb.Metric {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*metricpb.Metric
	for _, req := range f.metrics {
		for _, rm := range req.GetResourceMetrics() {
			for _, sm := range rm.GetScopeMetrics() {
				out = append(out, sm.GetMetrics()...)
			}
		}
	}
	return out
}

type faultyTupleRepo struct {
	service.Repository
	failReads atomic.Bool
}

func (r *faultyTupleRepo) ListSubjects(ctx context.Context, projectID, tenantID, namespace, objectID, relation string) ([]authz.Subject, error) {
	if r.failReads.Load() {
		return nil, errors.New("synthetic store outage")
	}
	return r.Repository.ListSubjects(ctx, projectID, tenantID, namespace, objectID, relation)
}

func kvString(attrs []*commonpb.KeyValue, key string) string {
	for _, kv := range attrs {
		if kv.GetKey() == key {
			return kv.GetValue().GetStringValue()
		}
	}
	return ""
}

func hasKey(attrs []*commonpb.KeyValue, key string) bool {
	for _, kv := range attrs {
		if kv.GetKey() == key {
			return true
		}
	}
	return false
}

func findLogRecord(recs []*logspb.LogRecord, body, requestID string) *logspb.LogRecord {
	for _, r := range recs {
		if r.GetBody().GetStringValue() == body && kvString(r.GetAttributes(), "request_id") == requestID {
			return r
		}
	}
	return nil
}

func findStdoutLog(lines []map[string]any, msg, requestID string) map[string]any {
	for _, line := range lines {
		if line["msg"] == msg && line["request_id"] == requestID {
			return line
		}
	}
	return nil
}

func TestOTelCollectorE2E(t *testing.T) {
	collector := &fakeOTLPCollector{}
	collectorSrv := httptest.NewServer(collector)
	defer collectorSrv.Close()

	for _, k := range []string{
		observability.EnvSDKDisabled,
		observability.EnvEndpoint,
		observability.EnvTracesEndpoint,
		observability.EnvMetricsEndpoint,
		observability.EnvLogsEndpoint,
		observability.EnvProtocol,
		observability.EnvTracesProtocol,
		observability.EnvMetricsProtocol,
		observability.EnvLogsProtocol,
		observability.EnvTracesExporter,
		observability.EnvMetricsExporter,
		observability.EnvLogsExporter,
		observability.EnvTracesSampler,
		observability.EnvTracesSamplerArg,
		observability.EnvServiceName,
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Setenv(observability.EnvEndpoint, collectorSrv.URL)
	t.Setenv(observability.EnvServiceName, "workspace-e2e")
	t.Setenv("OTEL_BLRP_SCHEDULE_DELAY", "50")
	t.Setenv("OTEL_BSP_SCHEDULE_DELAY", "50")
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "50")

	origStdout := os.Stdout
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = pw
	restoredStdout := false
	restoreStdout := func() {
		if !restoredStdout {
			_ = pw.Close()
			os.Stdout = origStdout
			restoredStdout = true
		}
	}
	defer restoreStdout()

	var stdoutBuf bytes.Buffer
	copyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&stdoutBuf, pr)
		close(copyDone)
	}()

	ctx := context.Background()
	logs, err := logging.New(ctx)
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	tel, err := observability.Setup(ctx, logs.Local())
	if err != nil {
		t.Fatalf("observability.Setup: %v", err)
	}

	trustedToken := "trusted-" + strings.Repeat("a", 32)
	untrustedToken := "edge-" + strings.Repeat("b", 32)
	repo := &faultyTupleRepo{Repository: memory.New()}
	cfg := workspaceserver.Config{
		DefaultProjectID: "default",
		ServiceCredentials: []middleware.ServiceCredential{
			{Name: "trusted-service", Token: trustedToken},
			{Name: "edge-client", Token: untrustedToken},
		},
		TraceTrustedCallers: []string{"trusted-service"},
		MaxBatchCheckItems:  100,
	}
	srv, err := workspaceserver.New(ctx, workspaceserver.Options{
		Logger:         logs.Logger,
		Repo:           repo,
		Config:         cfg,
		TracerProvider: tel.TracerProvider,
		MeterProvider:  tel.MeterProvider,
	})
	if err != nil {
		t.Fatalf("workspaceserver.New: %v", err)
	}

	rpcSrv := httptest.NewServer(srv.Handler())
	defer rpcSrv.Close()
	metricsSrv := httptest.NewServer(promhttp.Handler())
	defer metricsSrv.Close()

	authzClient := workspacev1connect.NewAuthzServiceClient(rpcSrv.Client(), rpcSrv.URL)

	trustedCall := func(traceID, reqID string, msg *workspacev1.CheckRequest) (*connect.Response[workspacev1.CheckResponse], error) {
		r := connect.NewRequest(msg)
		r.Header().Set("Authorization", "Bearer "+trustedToken)
		r.Header().Set("X-Request-Id", reqID)
		if traceID != "" {
			r.Header().Set("traceparent", "00-"+traceID+"-1111111111111111-01")
		}
		return authzClient.Check(ctx, r)
	}

	// Seed a direct relation tuple so the succeeding Check returns Allowed: true.
	seedReq := connect.NewRequest(&workspacev1.WriteRelationTuplesRequest{
		Updates: []*workspacev1.TupleUpdate{{
			Op: workspacev1.TupleUpdate_OP_INSERT,
			Tuple: &workspacev1.RelationTuple{
				Namespace: "resource",
				ObjectId:  "doc-1",
				Relation:  "viewer",
				Subject:   &workspacev1.Subject{Kind: &workspacev1.Subject_UserId{UserId: "user-1"}},
			},
		}},
	})
	seedReq.Header().Set("Authorization", "Bearer "+trustedToken)
	if _, err := authzClient.WriteRelationTuples(ctx, seedReq); err != nil {
		t.Fatalf("seed WriteRelationTuples: %v", err)
	}

	// 1. Succeeding request from trusted caller joining its traceparent.
	const trustedTraceID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	okResp, err := trustedCall(trustedTraceID, "req-succeed", &workspacev1.CheckRequest{
		Namespace:     "resource",
		ObjectId:      "doc-1",
		Relation:      "viewer",
		SubjectUserId: "user-1",
	})
	if err != nil || !okResp.Msg.Allowed {
		t.Fatalf("succeed Check = (%v, %v), want Allowed=true", okResp, err)
	}

	// 2. Refused request from untrusted caller with unregistered project and traceparent link.
	const untrustedTraceID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	refusedReq := connect.NewRequest(&workspacev1.CheckRequest{
		ProjectId:     "missing-project",
		Namespace:     "resource",
		ObjectId:      "doc-1",
		Relation:      "viewer",
		SubjectUserId: "user-1",
	})
	refusedReq.Header().Set("Authorization", "Bearer "+untrustedToken)
	refusedReq.Header().Set("X-Request-Id", "req-refused")
	refusedReq.Header().Set("traceparent", "00-"+untrustedTraceID+"-2222222222222222-01")
	if _, err := authzClient.Check(ctx, refusedReq); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("refused Check err = %v, want PermissionDenied", err)
	}

	// 3. Failing request due to repository outage (service fault).
	repo.failReads.Store(true)
	if _, err := trustedCall("", "req-fail", &workspacev1.CheckRequest{
		Namespace:     "resource",
		ObjectId:      "doc-1",
		Relation:      "viewer",
		SubjectUserId: "user-1",
	}); err == nil || connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("fail Check err = %v, want Internal", err)
	}

	// Scrape /metrics before shutdown to verify Prometheus metrics stay live.
	resp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	promText := string(metricsBody)
	for _, metricName := range []string{
		"authz_check_decisions_total",
		"authz_check_duration_seconds",
		"authz_decision_errors_total",
	} {
		if !strings.Contains(promText, metricName) {
			t.Fatalf("/metrics missing %q", metricName)
		}
	}

	// Flush logs and telemetry to fake collector on shutdown, then stop capturing stdout.
	srv.Close()
	flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := tel.Shutdown(flushCtx); err != nil {
		t.Fatalf("tel.Shutdown: %v", err)
	}
	if err := logs.Close(); err != nil {
		t.Fatalf("logs.Close: %v", err)
	}
	restoreStdout()
	<-copyDone
	_ = pr.Close()

	// Parse stdout JSON lines.
	var stdoutLines []map[string]any
	sc := bufio.NewScanner(&stdoutBuf)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("stdout line %q is not valid JSON: %v", line, err)
		}
		stdoutLines = append(stdoutLines, obj)
	}

	otlpLogs := collector.allLogs()
	otlpSpans := collector.allSpans()
	otlpMetrics := collector.allMetrics()

	// Assert succeed request telemetry (stdout JSON + OTLP log + OTLP spans).
	succeedStdout := findStdoutLog(stdoutLines, "request", "req-succeed")
	if succeedStdout == nil {
		t.Fatalf("missing stdout request log for req-succeed")
	}
	if succeedStdout["result_code"] != "ok" || succeedStdout["calling_service"] != "trusted-service" || succeedStdout["trace_id"] != trustedTraceID {
		t.Fatalf("unexpected succeed stdout log: %v", succeedStdout)
	}
	succeedOTLPLog := findLogRecord(otlpLogs, "request", "req-succeed")
	if succeedOTLPLog == nil || hex.EncodeToString(succeedOTLPLog.GetTraceId()) != trustedTraceID {
		t.Fatalf("missing/mismatched OTLP log for req-succeed: %v", succeedOTLPLog)
	}
	var joinedSpanFound, dbSpanFound, cacheSpanFound bool
	for _, sp := range otlpSpans {
		tid := hex.EncodeToString(sp.GetTraceId())
		if tid != trustedTraceID {
			continue
		}
		switch {
		case sp.GetName() == "/workspace.v1.AuthzService/Check" && kvString(sp.GetAttributes(), "request.id") == "req-succeed":
			joinedSpanFound = true
		case sp.GetName() == "db.ListSubjects" && kvString(sp.GetAttributes(), "db.system.name") == "memory":
			dbSpanFound = true
		case sp.GetName() == "cache.lookup":
			cacheSpanFound = true
		}
	}
	if !joinedSpanFound || !dbSpanFound || !cacheSpanFound {
		t.Fatalf("missing spans on joined trusted trace: check=%v db=%v cache=%v", joinedSpanFound, dbSpanFound, cacheSpanFound)
	}

	// Assert refused request telemetry (stdout refusal + request, OTLP log, new linked trace span).
	refusalStdout := findStdoutLog(stdoutLines, "refusal", "req-refused")
	refusedReqStdout := findStdoutLog(stdoutLines, "request", "req-refused")
	if refusalStdout == nil || refusedReqStdout == nil {
		t.Fatalf("missing stdout refusal/request logs: refusal=%v request=%v", refusalStdout, refusedReqStdout)
	}
	if refusalStdout["reason_code"] != "project_not_registered" || refusedReqStdout["caller_trace_id"] != untrustedTraceID {
		t.Fatalf("unexpected refusal logs: refusal=%v request=%v", refusalStdout, refusedReqStdout)
	}
	if refusedReqStdout["trace_id"] == untrustedTraceID || refusedReqStdout["trace_id"] == "" {
		t.Fatalf("untrusted caller should get a new trace_id, got %v", refusedReqStdout["trace_id"])
	}
	if findLogRecord(otlpLogs, "refusal", "req-refused") == nil || findLogRecord(otlpLogs, "request", "req-refused") == nil {
		t.Fatalf("missing OTLP refusal/request logs for req-refused")
	}
	var linkedSpanFound bool
	for _, sp := range otlpSpans {
		if kvString(sp.GetAttributes(), "request.id") == "req-refused" && sp.GetName() == "/workspace.v1.AuthzService/Check" {
			if hex.EncodeToString(sp.GetTraceId()) == untrustedTraceID {
				t.Fatalf("untrusted refused span must start a new root trace")
			}
			for _, link := range sp.GetLinks() {
				if hex.EncodeToString(link.GetTraceId()) == untrustedTraceID {
					linkedSpanFound = true
				}
			}
			if kvString(sp.GetAttributes(), "refusal.reason_code") != "project_not_registered" {
				t.Fatalf("missing refusal.reason_code on refused span")
			}
		}
	}
	if !linkedSpanFound {
		t.Fatalf("refused untrusted span missing TraceLink to %s", untrustedTraceID)
	}

	// Assert fault request telemetry (stdout request_error + request, OTLP log, error span).
	errStdout := findStdoutLog(stdoutLines, "request_error", "req-fail")
	errReqStdout := findStdoutLog(stdoutLines, "request", "req-fail")
	if errStdout == nil || errReqStdout == nil {
		t.Fatalf("missing stdout request_error/request logs: err=%v req=%v", errStdout, errReqStdout)
	}
	cause, _ := errStdout["cause"].(string)
	if !strings.Contains(cause, "synthetic store outage") || errReqStdout["result_code"] != "internal" {
		t.Fatalf("unexpected fault logs: err=%v req=%v", errStdout, errReqStdout)
	}
	if findLogRecord(otlpLogs, "request_error", "req-fail") == nil || findLogRecord(otlpLogs, "request", "req-fail") == nil {
		t.Fatalf("missing OTLP fault logs for req-fail")
	}
	failSpanFound := false
	failTraceID, _ := errReqStdout["trace_id"].(string)
	for _, sp := range otlpSpans {
		if hex.EncodeToString(sp.GetTraceId()) == failTraceID && sp.GetName() == "/workspace.v1.AuthzService/Check" {
			if sp.GetStatus().GetCode() != tracepb.Status_STATUS_CODE_ERROR {
				t.Fatalf("fault span status = %v, want ERROR", sp.GetStatus().GetCode())
			}
			failSpanFound = true
		}
	}
	if !failSpanFound {
		t.Fatalf("missing error span for req-fail")
	}

	// Assert OTLP pushed metrics match Prometheus names and omit user/tenant/free-text labels.
	seenMetrics := map[string]bool{}
	for _, m := range otlpMetrics {
		seenMetrics[m.GetName()] = true
		switch m.GetName() {
		case "authz_check_decisions_total", "authz_decision_errors_total":
			for _, dp := range m.GetSum().GetDataPoints() {
				for _, forbidden := range []string{"user_id", "tenant", "tenant_id", "email", "client_ip", "remote_addr"} {
					if hasKey(dp.GetAttributes(), forbidden) {
						t.Fatalf("forbidden attribute %s on metric %s", forbidden, m.GetName())
					}
				}
			}
		case "authz_check_duration_seconds":
			if len(m.GetHistogram().GetDataPoints()) == 0 {
				t.Fatalf("expected histogram datapoints for %s", m.GetName())
			}
		}
	}
	for _, required := range []string{"authz_check_decisions_total", "authz_check_duration_seconds", "authz_decision_errors_total"} {
		if !seenMetrics[required] {
			t.Fatalf("OTLP collector missing metric %q (got %v)", required, seenMetrics)
		}
	}

	// Verify no new stdout log line leaked tokens or client IPs.
	for _, line := range stdoutLines {
		for _, forbidden := range []string{"client_ip", "remote_addr", "email", "authorization", trustedToken, untrustedToken} {
			if _, ok := line[forbidden]; ok {
				t.Fatalf("forbidden log field %q in %v", forbidden, line)
			}
		}
	}
}
