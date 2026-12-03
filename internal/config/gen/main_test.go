package main

import (
	"go/parser"
	"go/token"
	"testing"
)

// TestValidateConstraints is the regression for two gaps in the generated
// config reference: a knob checked by two validations kept only the last
// bound, and a message wrapping an error printed a literal %w.
func TestValidateConstraints(t *testing.T) {
	const src = `package config

const minRate = 60

func (c *Config) Validate() error {
	if c.Project > 0 && c.Project < minRate {
		return fmt.Errorf("GATEWAY_PROJECT_RATE, when enabled, must be >= %d (use 0 to disable)", minRate)
	}
	if c.Project < c.Tenant {
		return errors.New("GATEWAY_PROJECT_RATE must be >= GATEWAY_TENANT_RATE when both are enabled")
	}
	if _, err := parse(c.Proxies); err != nil {
		return fmt.Errorf("GATEWAY_PROXIES: %w", err)
	}
	return nil
}
`
	file, err := parser.ParseFile(token.NewFileSet(), "config.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := collectValidateConstraints(file, map[string]string{"minRate": "60"})
	want := "when enabled, must be >= 60 (use 0 to disable); must be >= GATEWAY_TENANT_RATE when both are enabled"
	if got["GATEWAY_PROJECT_RATE"] != want {
		t.Fatalf("GATEWAY_PROJECT_RATE constraint = %q, want %q", got["GATEWAY_PROJECT_RATE"], want)
	}
	if c, ok := got["GATEWAY_PROXIES"]; ok {
		t.Fatalf("a wrapped error must give no constraint, got %q", c)
	}
}
