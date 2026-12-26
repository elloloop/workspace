package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	// Unset every knob so the defaults apply (set-empty is not the same as
	// unset for the string fallbacks). t.Setenv registers cleanup so the
	// values are restored after the test.
	for _, k := range []string{
		"GATEWAY_CONNECT_PORT", "GATEWAY_METRICS_PORT", "GATEWAY_DEFAULT_PROJECT_ID",
		"GATEWAY_POSTGRES_DSN", "GATEWAY_SERVICE_AUTH_TOKENS", "GATEWAY_INSECURE_NO_AUTH", "GATEWAY_LISTEN_HOST",
		"GATEWAY_HTTP_MAX_BODY_BYTES", "GATEWAY_POSTGRES_AUTO_MIGRATE",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ConnectPort != 8080 || c.MetricsPort != 9090 {
		t.Fatalf("ports = %d/%d, want 8080/9090", c.ConnectPort, c.MetricsPort)
	}
	if c.DefaultProjectID != DefaultProjectIDFallback {
		t.Fatalf("default project = %q, want %q", c.DefaultProjectID, DefaultProjectIDFallback)
	}
	if c.PostgresAutoMigrate {
		t.Fatal("auto-migrate should default false (opt-in)")
	}
	if c.HTTPMaxBodyBytes != 1<<20 {
		t.Fatalf("max body = %d, want %d", c.HTTPMaxBodyBytes, 1<<20)
	}
	if len(c.ServiceAuthTokens) != 0 {
		t.Fatalf("service tokens should default empty, got %v", c.ServiceAuthTokens)
	}
	if len(c.TraceTrustedCallers) != 0 || c.TraceTrustAllCallers {
		t.Fatalf("trace trusted settings should default empty/false, got %v/%v", c.TraceTrustedCallers, c.TraceTrustAllCallers)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Setenv("GATEWAY_CONNECT_PORT", "9191")
	t.Setenv("GATEWAY_DEFAULT_PROJECT_ID", "acme")
	t.Setenv("GATEWAY_POSTGRES_DSN", "postgres://x")
	t.Setenv("GATEWAY_POSTGRES_AUTO_MIGRATE", "true")
	t.Setenv("GATEWAY_SERVICE_AUTH_TOKENS", "a, b ,, c")
	t.Setenv("GATEWAY_TRACE_TRUSTED_CALLERS", "edge-proxy, worker-1")
	t.Setenv("GATEWAY_TRACE_TRUST_ALL_CALLERS", "true")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ConnectPort != 9191 || c.DefaultProjectID != "acme" || c.PostgresDSN != "postgres://x" {
		t.Fatalf("overrides not applied: %+v", c)
	}
	if !c.PostgresAutoMigrate {
		t.Fatal("auto-migrate should parse true when set")
	}
	if len(c.ServiceAuthTokens) != 3 { // empty entries trimmed
		t.Fatalf("service tokens = %v, want 3 non-empty", c.ServiceAuthTokens)
	}
	if len(c.TraceTrustedCallers) != 2 || c.TraceTrustedCallers[0] != "edge-proxy" || !c.TraceTrustAllCallers {
		t.Fatalf("trace trusted settings = %+v / %v", c.TraceTrustedCallers, c.TraceTrustAllCallers)
	}
}

func TestValidate(t *testing.T) {
	base := func() *Config {
		return &Config{ConnectPort: 8080, MetricsPort: 9090, HTTPMaxBodyBytes: 1024}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for name, mut := range map[string]func(*Config){
		"bad connect port":     func(c *Config) { c.ConnectPort = 0 },
		"bad metrics port":     func(c *Config) { c.MetricsPort = 70000 },
		"zero body bytes":      func(c *Config) { c.HTTPMaxBodyBytes = 0 },
		"weak admin secret":    func(c *Config) { c.AdminAPISecret = "short" },
		"low tenant rate":      func(c *Config) { c.TenantRateLimitPerMinute = 1 },
		"low tenant rate (59)": func(c *Config) { c.TenantRateLimitPerMinute = minTenantRateLimitPerMinute - 1 },
		"low max check reads":  func(c *Config) { c.MaxCheckReads = 5 },
		"max check reads (99)": func(c *Config) { c.MaxCheckReads = MinMaxCheckReads - 1 },
	} {
		c := base()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}

	// Empty admin secret is allowed (disables the admin API); a strong one passes.
	c := base()
	c.AdminAPISecret = ""
	if err := c.Validate(); err != nil {
		t.Errorf("empty admin secret rejected: %v", err)
	}
	c.AdminAPISecret = "this-is-a-sufficiently-long-admin-secret-0123456789"
	if err := c.Validate(); err != nil {
		t.Errorf("strong admin secret rejected: %v", err)
	}

	// 0 (disabled) and a value at/above the floor pass.
	c = base()
	c.TenantRateLimitPerMinute = 0
	if err := c.Validate(); err != nil {
		t.Errorf("disabled tenant rate (0) rejected: %v", err)
	}
	c.TenantRateLimitPerMinute = minTenantRateLimitPerMinute
	if err := c.Validate(); err != nil {
		t.Errorf("tenant rate at the floor rejected: %v", err)
	}

	// 0/negative (use the default) and a healthy value pass; a small positive is
	// rejected above.
	c = base()
	c.MaxCheckReads = 0
	if err := c.Validate(); err != nil {
		t.Errorf("default max check reads (0) rejected: %v", err)
	}
	c.MaxCheckReads = -1
	if err := c.Validate(); err != nil {
		t.Errorf("default max check reads (-1) rejected: %v", err)
	}
	c.MaxCheckReads = DefaultMaxCheckReads
	if err := c.Validate(); err != nil {
		t.Errorf("healthy max check reads rejected: %v", err)
	}
}

func TestValidateDataRegion(t *testing.T) {
	// Empty (region-agnostic) and well-formed values pass.
	for _, ok := range []string{"", "us-east-1", "eu_west_2", "region0"} {
		if err := validateDataRegion(ok); err != nil {
			t.Errorf("validateDataRegion(%q) = %v, want nil", ok, err)
		}
	}
	// Bad charset (uppercase, dot, space, slash) and over-length are rejected.
	bad := []string{"US-EAST-1", "us.east.1", "us east", "a/b", strings.Repeat("a", maxDataRegionLen+1)}
	for _, b := range bad {
		if err := validateDataRegion(b); err == nil {
			t.Errorf("validateDataRegion(%q) = nil, want error", b)
		}
	}
	// A value exactly at the length bound is allowed.
	if err := validateDataRegion(strings.Repeat("a", maxDataRegionLen)); err != nil {
		t.Errorf("region at the length bound rejected: %v", err)
	}
}

func TestPostgresMaxConns(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    int
		refused bool
	}{
		{value: "", want: 0},
		{value: "20", want: 20},
		{value: "262143", want: 262143},
		{value: "262144", refused: true},
		{value: "-1", refused: true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("GATEWAY_POSTGRES_MAX_CONNS", tc.value)
			c, err := Load()
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "GATEWAY_POSTGRES_MAX_CONNS") {
					t.Fatalf("Load = %v, want a refusal naming the setting", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if c.PostgresMaxConns != tc.want {
				t.Fatalf("PostgresMaxConns = %d, want %d", c.PostgresMaxConns, tc.want)
			}
		})
	}
}
