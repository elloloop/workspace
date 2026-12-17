package connect

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

type promMetrics struct {
	decisions     *prometheus.CounterVec   // authz_check_decisions_total{namespace,relation,allowed}
	duration      *prometheus.HistogramVec // authz_check_duration_seconds{rpc}
	errors        *prometheus.CounterVec   // authz_decision_errors_total{rpc}
	batchItems    prometheus.Histogram     // authz_batchcheck_items
	regionRefused prometheus.Counter       // authz_region_refused_total
	backstops     *prometheus.CounterVec   // authz_eval_backstop_total{reason}
}

type otelMetrics struct {
	decisions     metric.Int64Counter
	duration      metric.Float64Histogram
	errors        metric.Int64Counter
	batchItems    metric.Float64Histogram
	regionRefused metric.Int64Counter
	backstops     metric.Int64Counter
}

// metrics holds the authorization decision instrumentation exposed at /metrics
// and optionally mirrored over OpenTelemetry push export under the same names.
// Label cardinality is kept low on purpose — namespace + relation + outcome, and
// the RPC name — never user, tenant, object_id, or free text. All methods are
// nil-safe so an unwired handler simply records nothing.
type metrics struct {
	prom *promMetrics
	otel *otelMetrics
}

func newPromMetrics(reg prometheus.Registerer) *promMetrics {
	f := promauto.With(reg)
	return &promMetrics{
		decisions: f.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_check_decisions_total",
			Help: "Authorization Check/CheckSet/BatchCheck decisions by namespace, relation, and outcome.",
		}, []string{"namespace", "relation", "allowed"}),
		duration: f.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "authz_check_duration_seconds",
			Help:    "Authorization decision RPC latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"rpc"}),
		errors: f.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_decision_errors_total",
			Help: "Authorization decision RPC errors (validation + internal).",
		}, []string{"rpc"}),
		batchItems: f.NewHistogram(prometheus.HistogramOpts{
			Name:    "authz_batchcheck_items",
			Help:    "Items per BatchCheck request.",
			Buckets: []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000},
		}),
		regionRefused: f.NewCounter(prometheus.CounterOpts{
			Name: "authz_region_refused_total",
			Help: "Requests refused because the project's pinned data region differs from this instance's region (data-residency fail-closed).",
		}),
		backstops: f.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_eval_backstop_total",
			Help: "Engine per-request safety backstops that fired, by reason: depth/cycle (graceful fail-closed deny) or budget (read-budget exhausted, ResourceExhausted error). A rising rate signals an abusive tenant or a misconfigured deep/cyclic model.",
		}, []string{"reason"}),
	}
}

func newOTelMetrics(mp metric.MeterProvider) *otelMetrics {
	if mp == nil {
		mp = metricnoop.NewMeterProvider()
	}
	meter := mp.Meter("github.com/elloloop/workspace")
	decisions, err := meter.Int64Counter(
		"authz_check_decisions_total",
		metric.WithDescription("Authorization Check/CheckSet/BatchCheck decisions by namespace, relation, and outcome."),
	)
	if err != nil {
		otel.Handle(err)
	}
	duration, err := meter.Float64Histogram(
		"authz_check_duration_seconds",
		metric.WithDescription("Authorization decision RPC latency in seconds."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(prometheus.DefBuckets...),
	)
	if err != nil {
		otel.Handle(err)
	}
	errsCounter, err := meter.Int64Counter(
		"authz_decision_errors_total",
		metric.WithDescription("Authorization decision RPC errors (validation + internal)."),
	)
	if err != nil {
		otel.Handle(err)
	}
	batchItems, err := meter.Float64Histogram(
		"authz_batchcheck_items",
		metric.WithDescription("Items per BatchCheck request."),
		metric.WithExplicitBucketBoundaries(1, 5, 10, 25, 50, 100, 250, 500, 1000),
	)
	if err != nil {
		otel.Handle(err)
	}
	regionRefused, err := meter.Int64Counter(
		"authz_region_refused_total",
		metric.WithDescription("Requests refused because the project's pinned data region differs from this instance's region (data-residency fail-closed)."),
	)
	if err != nil {
		otel.Handle(err)
	}
	backstops, err := meter.Int64Counter(
		"authz_eval_backstop_total",
		metric.WithDescription("Engine per-request safety backstops that fired, by reason: depth/cycle (graceful fail-closed deny) or budget (read-budget exhausted, ResourceExhausted error)."),
	)
	if err != nil {
		otel.Handle(err)
	}
	return &otelMetrics{
		decisions:     decisions,
		duration:      duration,
		errors:        errsCounter,
		batchItems:    batchItems,
		regionRefused: regionRefused,
		backstops:     backstops,
	}
}

// newMetrics constructs and registers the decision metrics on reg and the
// global OpenTelemetry MeterProvider.
func newMetrics(reg prometheus.Registerer) *metrics {
	return newMetricsWithMeter(reg, otel.GetMeterProvider())
}

func newMetricsWithMeter(reg prometheus.Registerer, mp metric.MeterProvider) *metrics {
	return &metrics{
		prom: newPromMetrics(reg),
		otel: newOTelMetrics(mp),
	}
}

var (
	defaultPromOnce sync.Once
	defaultPromInst *promMetrics
)

func defaultPromMetrics() *promMetrics {
	defaultPromOnce.Do(func() {
		defaultPromInst = newPromMetrics(prometheus.DefaultRegisterer)
	})
	return defaultPromInst
}

// defaultMetrics returns the process-wide Prometheus metrics paired with OTel
// instruments bound to mp (falling back to the global MeterProvider when nil).
func defaultMetricsFor(mp metric.MeterProvider) *metrics {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return &metrics{
		prom: defaultPromMetrics(),
		otel: newOTelMetrics(mp),
	}
}

// undeclaredLabel stands in for a namespace or relation name the project's
// model does not define. Such names are caller data: labelling with them would
// let any caller add series without bound to the one registry every project
// shares.
const undeclaredLabel = "_undeclared"

// decisionLabels returns the labeller for decisions in p's project: it gives
// the names themselves when the project's model declares them, and
// undeclaredLabel for both otherwise. The model is resolved once, here, so a
// batch labels all of its items against one resolution.
func (h *Handler) decisionLabels(ctx context.Context, p service.Principal) func(namespace, relation string) (string, string) {
	declared := h.svc.DeclaredRelations(ctx, p)
	return func(namespace, relation string) (string, string) {
		if declared(namespace, relation) {
			return namespace, relation
		}
		return undeclaredLabel, undeclaredLabel
	}
}

func (m *metrics) recordDecision(namespace, relation string, allowed bool) {
	if m == nil {
		return
	}
	allowedStr := strconv.FormatBool(allowed)
	if m.prom != nil {
		m.prom.decisions.WithLabelValues(namespace, relation, allowedStr).Inc()
	}
	if m.otel != nil && m.otel.decisions != nil {
		m.otel.decisions.Add(context.Background(), 1, metric.WithAttributes(
			attribute.String("namespace", namespace),
			attribute.String("relation", relation),
			attribute.String("allowed", allowedStr),
		))
	}
}

func (m *metrics) observe(rpc string, start time.Time) {
	if m == nil {
		return
	}
	elapsed := time.Since(start).Seconds()
	if m.prom != nil {
		m.prom.duration.WithLabelValues(rpc).Observe(elapsed)
	}
	if m.otel != nil && m.otel.duration != nil {
		m.otel.duration.Record(context.Background(), elapsed, metric.WithAttributes(
			attribute.String("rpc", rpc),
		))
	}
}

func (m *metrics) recordError(rpc string) {
	if m == nil {
		return
	}
	if m.prom != nil {
		m.prom.errors.WithLabelValues(rpc).Inc()
	}
	if m.otel != nil && m.otel.errors != nil {
		m.otel.errors.Add(context.Background(), 1, metric.WithAttributes(
			attribute.String("rpc", rpc),
		))
	}
}

func (m *metrics) observeBatchItems(n int) {
	if m == nil {
		return
	}
	if m.prom != nil {
		m.prom.batchItems.Observe(float64(n))
	}
	if m.otel != nil && m.otel.batchItems != nil {
		m.otel.batchItems.Record(context.Background(), float64(n))
	}
}

// recordBackstops counts each engine backstop that fired during one operation,
// keyed by low-cardinality reason. Depth/cycle are graceful denies; budget is a
// ResourceExhausted error. Counting once per reason per request (not per hit)
// keeps the signal a clean "this request tripped a backstop" indicator for
// alerting. Nil-safe.
func (m *metrics) recordBackstops(b *authz.Backstops) {
	if m == nil || b == nil {
		return
	}
	record := func(reason authz.BackstopReason) {
		r := string(reason)
		if m.prom != nil {
			m.prom.backstops.WithLabelValues(r).Inc()
		}
		if m.otel != nil && m.otel.backstops != nil {
			m.otel.backstops.Add(context.Background(), 1, metric.WithAttributes(
				attribute.String("reason", r),
			))
		}
	}
	if b.Depth > 0 {
		record(authz.BackstopDepth)
	}
	if b.Cycle > 0 {
		record(authz.BackstopCycle)
	}
	if b.Budget > 0 {
		record(authz.BackstopBudget)
	}
}

// recordRegionRefused counts a data-residency fail-closed refusal (the project's
// pinned region differs from this instance's), giving on-call a direct,
// alertable signal that an instance is mis-routed — distinct from a generic
// decision error or a suspended project.
func (m *metrics) recordRegionRefused() {
	if m == nil {
		return
	}
	if m.prom != nil {
		m.prom.regionRefused.Inc()
	}
	if m.otel != nil && m.otel.regionRefused != nil {
		m.otel.regionRefused.Add(context.Background(), 1)
	}
}
