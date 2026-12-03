package config

import (
	"strings"
	"testing"
)

// TestProjectRateLimitValidation: an enabled per-project limit must clear the
// same floor as the per-tenant one and must not undercut it.
func TestProjectRateLimitValidation(t *testing.T) {
	base := func() Config { return Config{ConnectPort: 8080, MetricsPort: 9090, HTTPMaxBodyBytes: 1} }
	cases := []struct {
		name            string
		tenant, project int
		wantErr         string
	}{
		{"disabled", 0, 0, ""},
		{"project only", 0, minTenantRateLimitPerMinute, ""},
		{"project equal to tenant", 120, 120, ""},
		{"project above tenant", 120, 600, ""},
		{"project below the floor", 0, minTenantRateLimitPerMinute - 1, "GATEWAY_PROJECT_RATE_LIMIT_PER_MINUTE, when enabled"},
		{"project below tenant", 600, 120, "must be >= GATEWAY_TENANT_RATE_LIMIT_PER_MINUTE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			c.TenantRateLimitPerMinute, c.ProjectRateLimitPerMinute = tc.tenant, tc.project
			err := c.Validate()
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Validate = %v, want nil", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestTrustedProxyValidation fails closed at boot on any entry that is not a
// CIDR prefix, and loads a valid list from the environment.
func TestTrustedProxyValidation(t *testing.T) {
	for _, bad := range []string{"10.0.0.1", "10.0.0.0/33", "proxy.example.com", "0.0.0.0/0", "::/0", "10.0.0.0/8, 0.0.0.0/0"} {
		c := Config{ConnectPort: 8080, MetricsPort: 9090, HTTPMaxBodyBytes: 1, TrustedProxyCIDRs: strings.Split(bad, ",")}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_TRUSTED_PROXY_CIDRS") {
			t.Fatalf("Validate(%q) = %v, want a GATEWAY_TRUSTED_PROXY_CIDRS error", bad, err)
		}
	}
	t.Setenv("GATEWAY_TRUSTED_PROXY_CIDRS", "10.0.0.0/8, 2001:db8::/32")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, err := ParseTrustedProxies(c.TrustedProxyCIDRs)
	if err != nil || len(got) != 2 || got[0].String() != "10.0.0.0/8" || got[1].String() != "2001:db8::/32" {
		t.Fatalf("trusted proxies = %v, %v", got, err)
	}
}
