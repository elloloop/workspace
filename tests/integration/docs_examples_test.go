//go:build integration

// Package integration boots the real workspace service against the exact
// configuration and curl requests documented in quickstart/docker/configuration
// pages and executes them over HTTP — so a snippet that references a stale env
// var, invalid enum, or wrong path fails in CI.
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap/zaptest"

	"github.com/elloloop/workspace/workspaceserver"
)

var (
	codeBlockRE   = regexp.MustCompile(`(?s)code=\{` + "`" + `(.*?)` + "`" + `\}`)
	envFlagRE     = regexp.MustCompile(`-e\s+(GATEWAY_[A-Z0-9_]+)=([^\s\\]+)`)
	yamlEnvRE     = regexp.MustCompile(`(?m)^\s*(GATEWAY_[A-Z0-9_]+):\s*(.+?)\s*$`)
	tokenExportRE = regexp.MustCompile(`export WS_SERVICE_TOKEN=([^\s\n]+)`)
	composeProjRE = regexp.MustCompile(`(?m)^\s*GATEWAY_DEFAULT_PROJECT_ID:\s*([^\s#]+)`)
	curlSplitRE   = regexp.MustCompile(`(?m)\bcurl\b`)
	curlProcRE    = regexp.MustCompile(`(/workspace\.v1\.[A-Za-z0-9_]+/[A-Za-z0-9_]+)`)
	curlBodyRE    = regexp.MustCompile(`(?s)-d\s+'([^']*)'`)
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

type configKnob struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func extractAstroBlocks(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // fixed in-repo doc path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	matches := codeBlockRE.FindAllStringSubmatch(string(b), -1)
	blocks := make([]string, 0, len(matches))
	for _, m := range matches {
		s := strings.ReplaceAll(m[1], `\\`, `\`)
		s = strings.ReplaceAll(s, "\\`", "`")
		s = strings.ReplaceAll(s, `\$`, `$`)
		blocks = append(blocks, s)
	}
	return blocks
}

func unquoteEnvValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && ((raw[0] == '\'' && raw[len(raw)-1] == '\'') || (raw[0] == '"' && raw[len(raw)-1] == '"')) {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func checkDocEnvExamples(t *testing.T, root string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "data", "generated", "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var knobs []configKnob
	if err := json.Unmarshal(b, &knobs); err != nil {
		t.Fatalf("parse config.json: %v", err)
	}
	knownType := map[string]string{}
	for _, k := range knobs {
		knownType[k.Name] = k.Type
	}

	pages := []string{
		filepath.Join(root, "docs-site", "src", "pages", "docs", "quickstart.astro"),
		filepath.Join(root, "docs-site", "src", "pages", "docs", "deployment", "docker.astro"),
		filepath.Join(root, "docs-site", "src", "pages", "docs", "installation", "configuration.astro"),
	}
	checked := 0
	for _, page := range pages {
		for _, blk := range extractAstroBlocks(t, page) {
			for _, m := range envFlagRE.FindAllStringSubmatch(blk, -1) {
				assertDocEnvValid(t, page, m[1], unquoteEnvValue(m[2]), knownType)
				checked++
			}
			for _, m := range yamlEnvRE.FindAllStringSubmatch(blk, -1) {
				assertDocEnvValid(t, page, m[1], unquoteEnvValue(m[2]), knownType)
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("parsed zero env var examples from docs")
	}
}

func assertDocEnvValid(t *testing.T, page, name, val string, knownType map[string]string) {
	t.Helper()
	typ, ok := knownType[name]
	if !ok {
		t.Fatalf("%s documents unknown env var %s", page, name)
	}
	switch typ {
	case "int":
		if _, err := strconv.Atoi(val); err != nil {
			t.Fatalf("%s sets int knob %s=%q, parse error: %v", page, name, val, err)
		}
	case "bool":
		if val != "true" && val != "false" {
			t.Fatalf("%s sets bool knob %s=%q, want true or false", page, name, val)
		}
	}
}

type docCurlCall struct {
	procedure string
	body      string
}

func extractQuickstartCurls(t *testing.T, quickstartPath string) (token string, calls []docCurlCall) {
	t.Helper()
	for _, blk := range extractAstroBlocks(t, quickstartPath) {
		if m := tokenExportRE.FindStringSubmatch(blk); m != nil {
			token = strings.TrimSpace(m[1])
		}
		locs := curlSplitRE.FindAllStringIndex(blk, -1)
		for i, loc := range locs {
			end := len(blk)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			cmd := blk[loc[0]:end]
			pm := curlProcRE.FindStringSubmatch(cmd)
			bm := curlBodyRE.FindStringSubmatch(cmd)
			if pm != nil && bm != nil {
				calls = append(calls, docCurlCall{procedure: pm[1], body: bm[1]})
			}
		}
	}
	if token == "" {
		t.Fatal("quickstart.astro missing export WS_SERVICE_TOKEN=...")
	}
	if len(calls) < 7 {
		t.Fatalf("expected >= 7 curl calls in quickstart.astro, got %d", len(calls))
	}
	return token, calls
}

// TestDocumentedSetupBoots parses env examples and quickstart curl commands
// straight from docs-site and executes the documented walkthrough end-to-end.
func TestDocumentedSetupBoots(t *testing.T) {
	root := repoRoot(t)
	checkDocEnvExamples(t, root)

	composeBytes, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	pm := composeProjRE.FindSubmatch(composeBytes)
	if pm == nil {
		t.Fatal("docker-compose.yml missing GATEWAY_DEFAULT_PROJECT_ID")
	}
	projectID := string(pm[1])

	quickstartPath := filepath.Join(root, "docs-site", "src", "pages", "docs", "quickstart.astro")
	serviceToken, calls := extractQuickstartCurls(t, quickstartPath)

	srv, err := workspaceserver.New(context.Background(), workspaceserver.Options{
		Logger: zaptest.NewLogger(t),
		Config: workspaceserver.Config{
			DefaultProjectID:  projectID,
			ServiceAuthTokens: []string{serviceToken},
		},
	})
	if err != nil {
		t.Fatalf("server new with documented config: %v", err)
	}
	t.Cleanup(srv.Close)

	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	for _, probe := range []string{"/healthz", "/readyz"} {
		resp, err := hs.Client().Get(hs.URL + probe)
		if err != nil {
			t.Fatalf("GET %s: %v", probe, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", probe, resp.StatusCode)
		}
	}

	var teamWorkspaceID string
	for i, c := range calls {
		body := strings.ReplaceAll(c.body, "<workspace-id>", teamWorkspaceID)
		respBytes := postConnectJSON(t, hs.Client(), hs.URL+c.procedure, serviceToken, body, http.StatusOK)

		switch c.procedure {
		case "/workspace.v1.WorkspaceService/ListWorkspaces":
			var out struct {
				Workspaces []struct {
					ID        string `json:"id"`
					ProjectID string `json:"projectId"`
					Slug      string `json:"slug"`
					Type      string `json:"type"`
				} `json:"workspaces"`
			}
			if err := json.Unmarshal(respBytes, &out); err != nil {
				t.Fatalf("call %d ListWorkspaces decode: %v", i, err)
			}
			if len(out.Workspaces) != 1 || out.Workspaces[0].Slug != "personal" || out.Workspaces[0].ProjectID != projectID {
				t.Fatalf("unexpected personal workspace: %+v", out.Workspaces)
			}
		case "/workspace.v1.WorkspaceService/CreateWorkspace":
			var out struct {
				Workspace struct {
					ID        string `json:"id"`
					ProjectID string `json:"projectId"`
					Slug      string `json:"slug"`
				} `json:"workspace"`
			}
			if err := json.Unmarshal(respBytes, &out); err != nil || out.Workspace.ID == "" {
				t.Fatalf("call %d CreateWorkspace decode: %v (body=%s)", i, err, respBytes)
			}
			if out.Workspace.ProjectID != projectID || out.Workspace.Slug != "acme" {
				t.Fatalf("unexpected CreateWorkspace output: %+v", out.Workspace)
			}
			teamWorkspaceID = out.Workspace.ID
		case "/workspace.v1.AuthzService/Check":
			var out struct {
				Allowed bool `json:"allowed"`
			}
			if err := json.Unmarshal(respBytes, &out); err != nil {
				t.Fatalf("call %d Check decode: %v", i, err)
			}
			wantAllowed := !strings.Contains(body, `"relation":"admin"`)
			if out.Allowed != wantAllowed {
				t.Fatalf("Check(%s): allowed = %v, want %v", body, out.Allowed, wantAllowed)
			}
		}
	}

	// Verify documented bearer auth rejects a wrong token.
	postConnectJSON(t, hs.Client(), hs.URL+calls[0].procedure, "wrong-token", calls[0].body, http.StatusUnauthorized)
}

func postConnectJSON(t *testing.T, client *http.Client, url, token, body string, wantStatus int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("NewRequest %s: %v", url, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST %s status = %d, want %d (body: %s)", url, resp.StatusCode, wantStatus, out)
	}
	return out
}
