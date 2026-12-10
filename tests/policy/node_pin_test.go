package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	exactVersion   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	nodeVersionSet = regexp.MustCompile(`node-version: [^$]`)
	envPinRE       = func(key string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `:\s*'([^']+)'`)
	}
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func TestWorkflowToolchainsAndDocsGatesPinned(t *testing.T) {
	root := repoRoot(t)
	docsBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "docs.yml")) //nolint:gosec // fixed in-repo workflow file
	if err != nil {
		t.Fatalf("read docs.yml: %v", err)
	}
	docs := string(docsBytes)

	for _, key := range []string{"NODE_VERSION", "PNPM_VERSION"} {
		m := envPinRE(key).FindStringSubmatch(docs)
		if m == nil {
			t.Fatalf("docs.yml missing env %s", key)
		}
		if !exactVersion.MatchString(m[1]) {
			t.Errorf("docs.yml %s=%q must be an exact x.y.z version", key, m[1])
		}
	}
	if nodeVersionSet.MatchString(docs) {
		t.Error("docs.yml sets node-version other than from NODE_VERSION")
	}
	if !strings.Contains(docs, "proto/**") {
		t.Error("docs.yml must rebuild and deploy when proto/** changes")
	}

	ciBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml")) //nolint:gosec // fixed in-repo workflow file
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	ci := string(ciBytes)
	if !strings.Contains(ci, "docs-drift") {
		t.Error("ci.yml must run docs-drift and include it in the aggregate CI gate")
	}
}
