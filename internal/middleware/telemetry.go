package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"
)

const (
	requestIDHeader = "X-Request-Id"
	maxRequestIDLen = 128
	tracerName      = "github.com/elloloop/workspace"
)

type requestOutcomeCtxKey struct{}

// RequestOutcome captures per-request RPC outcome details across HTTP
// authentication middleware and Connect interceptors so a single request log
// line and at most one refusal or fault line is emitted when the request finishes.
type RequestOutcome struct {
	mu          sync.Mutex
	Procedure   string
	ResultCode  string
	RefusalCode string
	FaultCause  string
}

func withRequestOutcome(ctx context.Context, o *RequestOutcome) context.Context {
	return context.WithValue(ctx, requestOutcomeCtxKey{}, o)
}

func requestOutcomeFrom(ctx context.Context) *RequestOutcome {
	o, _ := ctx.Value(requestOutcomeCtxKey{}).(*RequestOutcome)
	return o
}

// SetProcedure records the RPC procedure name on the active request outcome.
func SetProcedure(ctx context.Context, proc string) {
	if o := requestOutcomeFrom(ctx); o != nil && proc != "" {
		o.mu.Lock()
		o.Procedure = proc
		o.mu.Unlock()
	}
}

// SetResult records a non-error RPC completion result code (e.g. "ok").
func SetResult(ctx context.Context, resultCode string) {
	if o := requestOutcomeFrom(ctx); o != nil {
		o.mu.Lock()
		o.ResultCode = resultCode
		o.mu.Unlock()
	}
}

// SetRefusal records a fixed refusal reason code for the active request.
func SetRefusal(ctx context.Context, resultCode, reasonCode string) {
	if o := requestOutcomeFrom(ctx); o != nil {
		o.mu.Lock()
		o.ResultCode = resultCode
		o.RefusalCode = reasonCode
		o.mu.Unlock()
	}
}

// SetFault records a service-side internal error cause for the active request.
func SetFault(ctx context.Context, resultCode string, err error) {
	if o := requestOutcomeFrom(ctx); o != nil {
		o.mu.Lock()
		o.ResultCode = resultCode
		if err != nil {
			o.FaultCause = sanitizeLogValue(err.Error())
		} else {
			o.FaultCause = "internal error"
		}
		o.mu.Unlock()
	}
}

// ExtractOrNewRequestID returns a validated request ID token from X-Request-Id
// if safe ([A-Za-z0-9._:/-], up to 128 bytes), or generates a fresh hex ID.
func ExtractOrNewRequestID(r *http.Request) string {
	if r != nil {
		if tok := safeHeaderToken(r.Header.Get(requestIDHeader), maxRequestIDLen); tok != "" {
			return tok
		}
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req-" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func safeHeaderToken(v string, maxLen int) string {
	v = strings.ReplaceAll(strings.ReplaceAll(v, "\r", ""), "\n", "")
	if v == "" || len(v) > maxLen {
		return ""
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			strings.IndexByte("-._:/", c) >= 0
		if !ok {
			return ""
		}
		b.WriteByte(c)
	}
	return b.String()
}

// TrustedCallerSet normalizes a slice of trusted service credential names/IDs
// into a lookup set.
func TrustedCallerSet(callers []string) map[string]bool {
	if len(callers) == 0 {
		return nil
	}
	out := make(map[string]bool, len(callers))
	for _, c := range callers {
		if c = strings.TrimSpace(c); c != "" {
			out[c] = true
		}
	}
	return out
}

func startRequestSpan(
	ctx context.Context,
	tp trace.TracerProvider,
	r *http.Request,
	caller CallerIdentity,
	trustedCallers map[string]bool,
	trustAll bool,
	requestID string,
) (newCtx context.Context, span trace.Span, callerTraceID string) {
	if tp == nil {
		tp = tracenoop.NewTracerProvider()
	}
	prop := otel.GetTextMapPropagator()
	if prop == nil {
		prop = propagation.TraceContext{}
	}
	extracted := prop.Extract(ctx, propagation.HeaderCarrier(r.Header))
	remoteSC := trace.SpanContextFromContext(extracted)
	if remoteSC.IsValid() && remoteSC.HasTraceID() {
		callerTraceID = remoteSC.TraceID().String()
	}

	trusted := caller.IsTrustedTraceCaller(trustedCallers, trustAll)
	attrs := []attribute.KeyValue{
		attribute.String("http.request.method", r.Method),
		attribute.String("url.path", sanitizeLogValue(r.URL.Path)),
		attribute.String("request.id", requestID),
	}
	if caller.Name != "" {
		attrs = append(attrs, attribute.String("calling.service", caller.Name))
	}
	if callerTraceID != "" {
		attrs = append(attrs, attribute.String("caller.trace_id", callerTraceID))
		attrs = append(attrs, attribute.Bool("caller.trace_trusted", trusted))
	}

	opts := []trace.SpanStartOption{
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(attrs...),
	}
	parentCtx := ctx
	switch {
	case remoteSC.IsValid() && trusted:
		parentCtx = extracted
	case remoteSC.IsValid() && !trusted:
		opts = append(opts, trace.WithNewRoot(), trace.WithLinks(trace.Link{SpanContext: remoteSC}))
	default:
		opts = append(opts, trace.WithNewRoot())
	}

	spanName := sanitizeLogValue(r.URL.Path)
	if spanName == "" {
		spanName = r.Method
	}
	newCtx, span = tp.Tracer(tracerName).Start(parentCtx, spanName, opts...)
	return newCtx, span, callerTraceID
}

type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.statusCode = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if sr.statusCode == 0 {
		sr.statusCode = http.StatusOK
	}
	return sr.ResponseWriter.Write(b)
}

// Unwrap returns the underlying http.ResponseWriter for ResponseController.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func emitRequestTelemetry(
	ctx context.Context,
	logger *zap.Logger,
	span trace.Span,
	r *http.Request,
	outcome *RequestOutcome,
	caller CallerIdentity,
	requestID, callerTraceID string,
	statusCode int,
	duration time.Duration,
) {
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	outcome.mu.Lock()
	proc := outcome.Procedure
	resultCode := outcome.ResultCode
	refusalCode := outcome.RefusalCode
	faultCause := outcome.FaultCause
	outcome.mu.Unlock()

	method := proc
	if method == "" {
		method = sanitizeLogValue(r.URL.Path)
	}
	method = strings.ReplaceAll(strings.ReplaceAll(method, "\r", "_"), "\n", "_")
	urlPath := strings.ReplaceAll(strings.ReplaceAll(sanitizeLogValue(r.URL.Path), "\r", "_"), "\n", "_")
	requestID = strings.ReplaceAll(strings.ReplaceAll(requestID, "\r", ""), "\n", "")
	if resultCode == "" {
		resultCode = httpStatusToResultCode(statusCode)
	}

	if span != nil {
		span.SetAttributes(
			attribute.Int("http.response.status_code", statusCode),
			attribute.String("rpc.response.status_code", resultCode),
		)
		if proc != "" {
			span.SetName(proc)
			span.SetAttributes(attribute.String("rpc.method", proc))
		}
		if refusalCode != "" {
			span.SetAttributes(attribute.String("refusal.reason_code", refusalCode))
		}
		if faultCause != "" {
			span.SetStatus(codes.Error, faultCause)
		}
		span.End()
	}

	if logger == nil {
		return
	}

	traceID := ""
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() && sc.HasTraceID() {
		traceID = sc.TraceID().String()
	}

	baseFields := make([]zap.Field, 0, 12)
	baseFields = append(baseFields,
		zap.Any("context", ctx),
		zap.String("method", method),
		zap.String("url.path", urlPath),
		zap.String("result_code", resultCode),
		zap.Int("http.response.status_code", statusCode),
		zap.Int64("duration_ms", duration.Milliseconds()),
		zap.Float64("duration", duration.Seconds()),
		zap.String("trace_id", traceID),
		zap.String("request_id", requestID),
		zap.String("calling_service", caller.Name),
		zap.Strings("verified_caller_ids", caller.VerifiedIDs()),
	)
	if callerTraceID != "" {
		baseFields = append(baseFields, zap.String("caller_trace_id", callerTraceID))
	}
	if caller.CredentialID != "" {
		baseFields = append(baseFields, zap.String("caller_credential_id", caller.CredentialID))
	}
	if caller.ProjectID != "" {
		baseFields = append(baseFields, zap.String("caller_project_id", caller.ProjectID))
	}

	if refusalCode != "" {
		refusalFields := append(append([]zap.Field(nil), baseFields...), zap.String("reason_code", refusalCode))
		logger.Warn("refusal", refusalFields...)
	} else if faultCause != "" || statusCode >= http.StatusInternalServerError {
		if faultCause == "" {
			faultCause = http.StatusText(statusCode)
		}
		errFields := append(append([]zap.Field(nil), baseFields...), zap.String("cause", faultCause))
		logger.Error("request_error", errFields...)
	}
	logger.Info("request", baseFields...)
}

func httpStatusToResultCode(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "ok"
	case code == http.StatusBadRequest:
		return "invalid_argument"
	case code == http.StatusUnauthorized:
		return "unauthenticated"
	case code == http.StatusForbidden:
		return "permission_denied"
	case code == http.StatusNotFound:
		return "not_found"
	case code == http.StatusConflict:
		return "already_exists"
	case code == http.StatusTooManyRequests:
		return "resource_exhausted"
	case code == http.StatusServiceUnavailable:
		return "unavailable"
	case code >= 500:
		return "internal"
	default:
		return strconv.Itoa(code)
	}
}
