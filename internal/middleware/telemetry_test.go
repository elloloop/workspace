package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestTrustedAndLinkedTracing(t *testing.T) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))

	const (
		callerTraceID = "0123456789abcdef0123456789abcdef"
		callerSpanID  = "0123456789abcdef"
		traceparent   = "00-" + callerTraceID + "-" + callerSpanID + "-01"
	)

	runReq := func(t *testing.T, policy AuthPolicy, authHeader, reqID string) (*observer.ObservedLogs, []sdktrace.ReadOnlySpan) {
		t.Helper()
		sr := tracetest.NewSpanRecorder()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		policy.TracerProvider = tp

		core, obs := observer.New(zapcore.InfoLevel)
		h := ServiceAuth(policy, zap.New(core))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			SetProcedure(r.Context(), r.URL.Path)
			SetResult(r.Context(), "ok")
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodPost, checkPath, nil)
		req.Header.Set("traceparent", traceparent)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if reqID != "" {
			req.Header.Set("X-Request-Id", reqID)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return obs, sr.Ended()
	}

	t.Run("trusted named credential joins trace", func(t *testing.T) {
		obs, spans := runReq(t, AuthPolicy{
			Credentials:         []ServiceCredential{{Token: "trusted-svc-token-0123456789abcdef01", Name: "edge-proxy", ProjectID: "proj-1"}},
			TrustedTraceCallers: []string{"edge-proxy"},
		}, "Bearer trusted-svc-token-0123456789abcdef01", "req-123")

		if len(spans) != 1 {
			t.Fatalf("got %d spans, want 1", len(spans))
		}
		sp := spans[0]
		if got := sp.SpanContext().TraceID().String(); got != callerTraceID {
			t.Fatalf("joined trace_id = %s, want %s", got, callerTraceID)
		}
		if sp.Parent().SpanID().String() != callerSpanID {
			t.Fatalf("parent span_id = %s, want %s", sp.Parent().SpanID().String(), callerSpanID)
		}
		if len(sp.Links()) != 0 {
			t.Fatalf("expected no link when trace is joined, got %d", len(sp.Links()))
		}

		reqLogs := obs.FilterMessage("request").All()
		if len(reqLogs) != 1 {
			t.Fatalf("got %d request logs, want 1", len(reqLogs))
		}
		ctxMap := reqLogs[0].ContextMap()
		if ctxMap["trace_id"] != callerTraceID || ctxMap["caller_trace_id"] != callerTraceID {
			t.Fatalf("unexpected trace fields: %v", ctxMap)
		}
		if ctxMap["calling_service"] != "edge-proxy" || ctxMap["request_id"] != "req-123" {
			t.Fatalf("unexpected caller/request fields: %v", ctxMap)
		}
		if _, hasRemoteAddr := ctxMap["remote_addr"]; hasRemoteAddr {
			t.Fatal("request log must not carry client IP / remote_addr")
		}
	})

	t.Run("untrusted named credential gets new root trace with link and logs caller_trace_id", func(t *testing.T) {
		obs, spans := runReq(t, AuthPolicy{
			Credentials:         []ServiceCredential{{Token: "partner-svc-token-0123456789abcdef01", Name: "partner-svc"}},
			TrustedTraceCallers: []string{"edge-proxy"},
		}, "Bearer partner-svc-token-0123456789abcdef01", "bad free text\nwith newline")

		if len(spans) != 1 {
			t.Fatalf("got %d spans, want 1", len(spans))
		}
		sp := spans[0]
		if got := sp.SpanContext().TraceID().String(); got == callerTraceID || !sp.SpanContext().TraceID().IsValid() {
			t.Fatalf("expected new root trace_id distinct from caller %s, got %s", callerTraceID, got)
		}
		if sp.Parent().IsValid() {
			t.Fatalf("expected root span without remote parent, got %v", sp.Parent())
		}
		if len(sp.Links()) != 1 || sp.Links()[0].SpanContext.TraceID().String() != callerTraceID {
			t.Fatalf("expected 1 link to caller trace %s, got %+v", callerTraceID, sp.Links())
		}

		ctxMap := obs.FilterMessage("request").All()[0].ContextMap()
		if ctxMap["trace_id"] != sp.SpanContext().TraceID().String() {
			t.Fatalf("log trace_id = %v, want new trace %s", ctxMap["trace_id"], sp.SpanContext().TraceID().String())
		}
		if ctxMap["caller_trace_id"] != callerTraceID {
			t.Fatalf("caller_trace_id = %v, want %s", ctxMap["caller_trace_id"], callerTraceID)
		}
		if rid, _ := ctxMap["request_id"].(string); rid == "" || strings.Contains(rid, "free text") {
			t.Fatalf("free-text X-Request-Id should be replaced, got %q", rid)
		}
	})

	t.Run("flat anonymous token never matches allowlist unless trustAll is true", func(t *testing.T) {
		_, spans := runReq(t, AuthPolicy{
			Tokens:              []string{"flat-host-token-0123456789abcdef0123"},
			TrustedTraceCallers: []string{"", "host", "flat-host-token-0123456789abcdef0123"},
		}, "Bearer flat-host-token-0123456789abcdef0123", "")
		if spans[0].SpanContext().TraceID().String() == callerTraceID {
			t.Fatal("anonymous flat token must never join caller trace via allowlist")
		}

		_, spansTrusted := runReq(t, AuthPolicy{
			Tokens:               []string{"flat-host-token-0123456789abcdef0123"},
			TrustAllTraceCallers: true,
		}, "Bearer flat-host-token-0123456789abcdef0123", "")
		if spansTrusted[0].SpanContext().TraceID().String() != callerTraceID {
			t.Fatal("TrustAllTraceCallers=true must join valid caller trace")
		}
	})
}

func TestRequestLogsRefusalAndFault(t *testing.T) {
	t.Run("missing credentials refusal logs refusal and request line", func(t *testing.T) {
		sr := tracetest.NewSpanRecorder()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

		core, obs := observer.New(zapcore.InfoLevel)
		h := ServiceAuth(AuthPolicy{
			Tokens:         []string{"secret"},
			TracerProvider: tp,
		}, zap.New(core))(okHandler())

		req := httptest.NewRequest(http.MethodPost, checkPath, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}

		refusals := obs.FilterMessage("refusal").All()
		if len(refusals) != 1 || refusals[0].ContextMap()["reason_code"] != "missing_credentials" {
			t.Fatalf("refusal logs = %+v", refusals)
		}
		if obs.FilterMessage("request").Len() != 1 || obs.FilterMessage("request_error").Len() != 0 {
			t.Fatalf("expected 1 request log and 0 request_error logs")
		}
	})

	t.Run("lookup error logs request_error with cause and request line", func(t *testing.T) {
		sr := tracetest.NewSpanRecorder()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

		core, obs := observer.New(zapcore.InfoLevel)
		h := ServiceAuth(AuthPolicy{
			Lookup: func(context.Context, string, bool) (CredentialLookupResult, error) {
				return CredentialLookupResult{ReadStore: true}, errors.New("db connection reset")
			},
			TracerProvider: tp,
		}, zap.New(core))(okHandler())

		req := httptest.NewRequest(http.MethodPost, checkPath, nil)
		req.Header.Set("Authorization", "Bearer some-stored-token-0123456789abcdef")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}

		errs := obs.FilterMessage("request_error").All()
		if len(errs) != 1 || errs[0].ContextMap()["cause"] != "db connection reset" {
			t.Fatalf("request_error logs = %+v", errs)
		}
		if obs.FilterMessage("request").Len() != 1 || obs.FilterMessage("refusal").Len() != 0 {
			t.Fatalf("expected 1 request log and 0 refusal logs")
		}
		if len(sr.Ended()) != 1 || sr.Ended()[0].Status().Description == "" {
			t.Fatalf("expected error span recorded")
		}
	})

	t.Run("caller identity helpers", func(t *testing.T) {
		c := CallerIdentity{CredentialID: "cred-1", Name: "svc-a", ProjectID: "proj-1"}
		ids := c.VerifiedIDs()
		b, _ := json.Marshal(ids)
		if string(b) != `["service:svc-a","credential:cred-1","project:proj-1"]` {
			t.Fatalf("VerifiedIDs = %s", b)
		}
		set := TrustedCallerSet([]string{" cred-1 "})
		if !c.IsTrustedTraceCaller(set, false) {
			t.Fatal("expected match by CredentialID")
		}
		var nilSC trace.SpanContext
		_ = nilSC
	})
}
