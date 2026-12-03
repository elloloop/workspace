package connect

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/internal/config"
	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/service"
)

// TestDecisionMetricsLabelOnlyDeclaredNames is the regression for unbounded
// label growth in the registry every project shares: Check and BatchCheck
// accept namespaces and relations the model never declared, and used to label
// the decision counter with whatever the caller sent. Undeclared names now fall
// into one _undeclared series; declared ones keep their names.
func TestDecisionMetricsLabelOnlyDeclaredNames(t *testing.T) {
	h := mustHandler(t, newSeededService(t))
	reg := prometheus.NewRegistry()
	h.metrics = newMetrics(reg)
	ctx := context.Background()

	const callerMinted = 50
	for i := range callerMinted {
		if _, err := h.Check(ctx, connect.NewRequest(&workspacev1.CheckRequest{
			Namespace: fmt.Sprintf("ns-%d", i), ObjectId: "o1", Relation: fmt.Sprintf("rel-%d", i), SubjectUserId: "alice",
		})); err != nil {
			t.Fatalf("Check %d: %v", i, err)
		}
	}
	items := []*workspacev1.BatchCheckItem{
		{Namespace: "made-up", ObjectId: "o1", Relation: "made-up", SubjectUserId: "alice"},
		{Namespace: "workspace", ObjectId: "w1", Relation: "owner", SubjectUserId: "alice"},
	}
	if _, err := h.BatchCheck(ctx, connect.NewRequest(&workspacev1.BatchCheckRequest{Items: items})); err != nil {
		t.Fatalf("BatchCheck: %v", err)
	}

	undeclared := map[string]string{"namespace": undeclaredLabel, "relation": undeclaredLabel, "allowed": "false"}
	if got := counterValue(t, reg, "authz_check_decisions_total", undeclared); got != callerMinted+1 {
		t.Fatalf("_undeclared decisions = %v, want %d", got, callerMinted+1)
	}
	declared := map[string]string{"namespace": "workspace", "relation": "owner", "allowed": "false"}
	if got := counterValue(t, reg, "authz_check_decisions_total", declared); got != 1 {
		t.Fatalf("declared workspace#owner decisions = %v, want 1", got)
	}
	if n := seriesCount(t, reg, "authz_check_decisions_total"); n != 2 {
		t.Fatalf("decision series = %d, want 2 (one _undeclared, one declared)", n)
	}
}

func seriesCount(t *testing.T, reg *prometheus.Registry, name string) int {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			return len(mf.GetMetric())
		}
	}
	return 0
}

// TestProjectRateLimitBoundsTenantRotation is the regression for the per-tenant
// limit being escapable: tenant_id is request data, so a project spreading
// requests over new tenant ids got a fresh bucket each time. The per-project
// limit is checked first, so the project is held to it however many tenant ids
// it mints, while another project keeps its own full budget.
func TestProjectRateLimitBoundsTenantRotation(t *testing.T) {
	const perMinute = 60
	h := mustHandlerWith(t, newSeededService(t), config.Config{
		TenantRateLimitPerMinute: perMinute, ProjectRateLimitPerMinute: perMinute,
	})

	for i := range perMinute {
		if err := h.requireTenantRate(service.Principal{ProjectID: "acme", TenantID: fmt.Sprintf("tenant-%d", i)}); err != nil {
			t.Fatalf("request %d within the project budget: %v", i, err)
		}
	}
	err := h.requireTenantRate(service.Principal{ProjectID: "acme", TenantID: "yet-another-tenant"})
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("request past the project budget on a fresh tenant id = %v, want ResourceExhausted", err)
	}
	if err := h.requireTenantRate(service.Principal{ProjectID: "globex", TenantID: "t1"}); err != nil {
		t.Fatalf("another project must keep its own budget: %v", err)
	}
}

// TestProjectRateLimitDisabledByDefault keeps today's behaviour when the knob
// is unset: only the per-tenant limit applies.
func TestProjectRateLimitDisabledByDefault(t *testing.T) {
	const perMinute = 60
	h := mustHandlerWith(t, newSeededService(t), config.Config{TenantRateLimitPerMinute: perMinute})
	for i := range 2 * perMinute {
		if err := h.requireTenantRate(service.Principal{ProjectID: "acme", TenantID: fmt.Sprintf("tenant-%d", i)}); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
}

// TestClientKeyIgnoresSpoofedForwardedFor is the regression for the admin
// limiter trusting X-Forwarded-For from anyone: a client could send a new
// header value per attempt and get a fresh bucket each time. The header is
// believed only from a configured trusted proxy, and even then only the hops
// those proxies appended, read from the right.
func TestClientKeyIgnoresSpoofedForwardedFor(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name      string
		peer      string
		forwarded []string
		trusted   []netip.Prefix
		want      string
	}{
		{"no trusted proxies: header ignored", "198.51.100.7:4242", []string{"203.0.113.1"}, nil, "198.51.100.7"},
		{"untrusted peer: header ignored", "198.51.100.7:4242", []string{"203.0.113.1"}, proxies, "198.51.100.7"},
		{"trusted proxy: the client it saw", "10.0.0.5:4242", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
		{"client-written hops to the left are ignored", "10.0.0.5:4242", []string{"1.2.3.4, 5.6.7.8, 203.0.113.9"}, proxies, "203.0.113.9"},
		{"a chain of trusted proxies is walked", "10.0.0.5:4242", []string{"203.0.113.9, 10.1.1.1", "10.2.2.2"}, proxies, "203.0.113.9"},
		{"garbage hop stops at the last trusted address", "10.0.0.5:4242", []string{"203.0.113.9, not-an-ip"}, proxies, "10.0.0.5"},
		{"trusted proxy with no header", "10.0.0.5:4242", nil, proxies, "10.0.0.5"},
		{"IPv4-mapped IPv6 peer is matched as IPv4", "[::ffff:10.0.0.5]:4242", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clientKey(tc.peer, tc.forwarded, tc.trusted); got != tc.want {
				t.Fatalf("clientKey = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAdminLimiterNotBypassedByForwardedFor drives the admin limiter through
// requireAdmin: with no trusted proxy, rotating X-Forwarded-For on every wrong
// guess no longer buys a fresh bucket.
func TestAdminLimiterNotBypassedByForwardedFor(t *testing.T) {
	const perMinute = 5
	h := mustHandlerWith(t, newSeededService(t), config.Config{
		AdminAPISecret:          "admin-secret-0123456789abcdef-0123456789",
		AdminRateLimitPerMinute: perMinute,
	})
	attempt := func(i int) error {
		r := connect.NewRequest(&workspacev1.ListProjectsRequest{})
		r.Header().Set(forwardedForHeader, fmt.Sprintf("203.0.113.%d", i))
		r.Header().Set(adminSecretHeader, "wrong")
		_, err := h.ListProjects(context.Background(), r)
		return err
	}
	for i := range perMinute {
		if err := attempt(i); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("attempt %d = %v, want Unauthenticated", i, err)
		}
	}
	if err := attempt(perMinute); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("attempt past the limit with a new X-Forwarded-For = %v, want ResourceExhausted", err)
	}
}

// TestNewHandlerRefusesBadProxyList fails closed on a trusted-proxy entry that
// is not a CIDR prefix, on the embeddable path too.
func TestNewHandlerRefusesBadProxyList(t *testing.T) {
	for _, bad := range []string{"10.0.0.1", "not-a-cidr", "10.0.0.0/33"} {
		if _, err := NewHandler(service.New(nil, nil, nil), &config.Config{TrustedProxyCIDRs: []string{bad}}); err == nil {
			t.Fatalf("NewHandler accepted trusted proxy %q", bad)
		}
	}
}

func limiterBuckets(l *rateLimiter) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// TestRefusedCallerCannotSpendAProjectsBudget is the regression for the rate
// limits running before admission: a host caller refused in a project that did
// not opt in used to spend that project's budget, so it could lock out the
// project's own pinned backend. Refused requests now spend nothing.
func TestRefusedCallerCannotSpendAProjectsBudget(t *testing.T) {
	const perMinute = 60
	svc := newSeededService(t)
	if _, err := svc.CreateProject(context.Background(), service.ProjectSpec{ID: "acme"}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	h := mustHandlerWith(t, svc, config.Config{TenantRateLimitPerMinute: perMinute, ProjectRateLimitPerMinute: perMinute})
	check := &workspacev1.CheckRequest{ProjectId: "acme", Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice"}

	host := context.Background()
	for i := range 2 * perMinute {
		if _, err := h.Check(host, connect.NewRequest(check)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("host request %d in a project that did not opt in = %v, want PermissionDenied", i, err)
		}
	}
	pinned := middleware.WithCaller(context.Background(), middleware.CallerIdentity{Name: "acme-backend", ProjectID: "acme"})
	if _, err := h.Check(pinned, connect.NewRequest(check)); err != nil {
		t.Fatalf("the project's own backend after refused host traffic: %v", err)
	}
}

// TestUnreachableProjectIDsCreateNoBuckets: request-supplied project ids a
// caller cannot reach never become limiter keys, so they cannot grow the
// limiter's memory.
func TestUnreachableProjectIDsCreateNoBuckets(t *testing.T) {
	const perMinute = 60
	h := mustHandlerWith(t, newSeededService(t), config.Config{TenantRateLimitPerMinute: perMinute, ProjectRateLimitPerMinute: perMinute})
	for i := range 100 {
		_, err := h.Check(context.Background(), connect.NewRequest(&workspacev1.CheckRequest{
			ProjectId: fmt.Sprintf("made-up-%d", i), Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
		}))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("made-up project %d = %v, want PermissionDenied", i, err)
		}
	}
	if n := limiterBuckets(h.projectLimiter) + limiterBuckets(h.tenantLimiter); n != 0 {
		t.Fatalf("made-up project ids created %d limiter buckets, want 0", n)
	}
}

// TestClientKeyGroupsIPv6ByPrefix: an IPv6 client is one budget per /64, so
// rotating through the addresses of its own /64 buys nothing; IPv4 keeps one
// budget per address.
func TestClientKeyGroupsIPv6ByPrefix(t *testing.T) {
	a := clientKey("[2001:db8:1:2::1]:4242", nil, nil)
	b := clientKey("[2001:db8:1:2:ffff:ffff:ffff:ffff]:4242", nil, nil)
	other := clientKey("[2001:db8:1:3::1]:4242", nil, nil)
	if a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("one /64 keyed as %q and %q, want 2001:db8:1:2::/64 for both", a, b)
	}
	if other == a {
		t.Fatal("a different /64 shares the budget")
	}
	if got := clientKey("198.51.100.7:4242", nil, nil); got != "198.51.100.7" {
		t.Fatalf("IPv4 key = %q", got)
	}
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if got := clientKey("10.0.0.5:4242", []string{"2001:db8:1:2::99"}, proxies); got != "2001:db8:1:2::/64" {
		t.Fatalf("forwarded IPv6 client key = %q", got)
	}
}

// TestReadRPCsSpendTheProjectBudget: the read RPCs (ReadRelationTuples,
// GetSeatUsage, ListSeats) spend the same per-project budget as the rest of
// the data plane, so a project cannot read without limit.
func TestReadRPCsSpendTheProjectBudget(t *testing.T) {
	const perMinute = 60
	h := mustHandlerWith(t, newSeededService(t), config.Config{ProjectRateLimitPerMinute: perMinute})
	ctx := context.Background()
	reads := []func() error{
		func() error {
			_, err := h.ReadRelationTuples(ctx, connect.NewRequest(&workspacev1.ReadRelationTuplesRequest{Namespace: "doc"}))
			return err
		},
		func() error {
			_, err := h.GetSeatUsage(ctx, connect.NewRequest(&workspacev1.GetSeatUsageRequest{Sku: "pro"}))
			return err
		},
		func() error {
			_, err := h.ListSeats(ctx, connect.NewRequest(&workspacev1.ListSeatsRequest{Sku: "pro"}))
			return err
		},
	}
	for i := range perMinute {
		if err := reads[i%len(reads)](); err != nil {
			t.Fatalf("read %d within the project budget: %v", i, err)
		}
	}
	for i, read := range reads {
		if err := read(); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Fatalf("read RPC %d past the project budget = %v, want ResourceExhausted", i, err)
		}
	}
}

// TestProjectWideRPCsFallBackToTheProjectLimit: with only the per-project limit
// on, DeprovisionUser and ExportSubjectGrants are limited at its rate, each on
// its own bucket so an export storm leaves the Check path its budget.
func TestProjectWideRPCsFallBackToTheProjectLimit(t *testing.T) {
	const perMinute = 60
	h := mustHandlerWith(t, newSeededService(t), config.Config{ProjectRateLimitPerMinute: perMinute})
	ctx := context.Background()
	export := func() error {
		_, err := h.ExportSubjectGrants(ctx, connect.NewRequest(&workspacev1.ExportSubjectGrantsRequest{UserId: "alice"}))
		return err
	}
	for i := range perMinute {
		if err := export(); err != nil {
			t.Fatalf("export %d within the limit: %v", i, err)
		}
	}
	if err := export(); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("export past the limit = %v, want ResourceExhausted", err)
	}
	if _, err := h.DeprovisionUser(ctx, connect.NewRequest(&workspacev1.DeprovisionUserRequest{UserId: "alice"})); err != nil {
		t.Fatalf("deprovision has its own bucket: %v", err)
	}
	if _, err := h.Check(ctx, connect.NewRequest(&workspacev1.CheckRequest{
		Namespace: "doc", ObjectId: "d1", Relation: "viewer", SubjectUserId: "alice",
	})); err != nil {
		t.Fatalf("Check keeps its budget after an export storm: %v", err)
	}
}
