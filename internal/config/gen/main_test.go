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

func TestCollectKnobs_IncludesGetenvAssignments(t *testing.T) {
	const src = `package config

type Config struct {
	// ServicePort serves requests.
	ServicePort int
	// Credentials lists JSON credentials.
	Credentials []string
}

func Load() (*Config, error) {
	c := &Config{
		ServicePort: envInt("GATEWAY_CONNECT_PORT", 8080),
	}
	creds, err := parseCreds(os.Getenv("GATEWAY_SERVICE_CREDENTIALS"))
	if err != nil {
		return nil, err
	}
	c.Credentials = creds
	return c, nil
}
`
	file, err := parser.ParseFile(token.NewFileSet(), "config.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	knobs, err := collectKnobs(file, map[string]string{}, collectFieldDocs(file), map[string]bool{}, map[string]string{})
	if err != nil {
		t.Fatalf("collectKnobs: %v", err)
	}
	got := map[string]knob{}
	for _, k := range knobs {
		got[k.Name] = k
	}
	cred, ok := got["GATEWAY_SERVICE_CREDENTIALS"]
	if !ok {
		t.Fatalf("GATEWAY_SERVICE_CREDENTIALS missing from %v", got)
	}
	if cred.Type != "json" || cred.Description != "Credentials lists JSON credentials." {
		t.Fatalf("unexpected GATEWAY_SERVICE_CREDENTIALS knob: %+v", cred)
	}
	if cred.Category != "Authentication & credentials" || cred.Anchor != "authentication-and-credentials" {
		t.Fatalf("unexpected category/anchor: category=%q anchor=%q", cred.Category, cred.Anchor)
	}
}

func TestCategoryAndSlugify(t *testing.T) {
	if got := categoryFor("GATEWAY_CONNECT_PORT"); got != "Server & ports" {
		t.Fatalf("categoryFor(GATEWAY_CONNECT_PORT) = %q", got)
	}
	if got := slugify("Budgets & rate limiting"); got != "budgets-and-rate-limiting" {
		t.Fatalf("slugify = %q", got)
	}
}

func TestCollectKnobs_RejectsMissingFieldDoc(t *testing.T) {
	const src = `package config

type Config struct {
	ServicePort int
}

func Load() (*Config, error) {
	return &Config{ServicePort: envInt("GATEWAY_CONNECT_PORT", 8080)}, nil
}
`
	file, err := parser.ParseFile(token.NewFileSet(), "config.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := collectKnobs(file, map[string]string{}, collectFieldDocs(file), map[string]bool{}, map[string]string{}); err == nil {
		t.Fatal("expected error for missing Config field doc comment, got nil")
	}
}
