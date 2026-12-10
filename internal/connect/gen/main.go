// Command gen extracts every Connect service and RPC from
// proto/workspace/v1/workspace.proto (cross-checked against compiled protobuf
// descriptors and handler auth checks) plus non-proto HTTP routes from
// internal/middleware/http.go and cmd/workspace/main.go, writing the result to
// docs-site/src/data/generated/services.json.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	_ "github.com/elloloop/workspace/gen/go/workspace/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

type rpcDoc struct {
	Name        string `json:"name"`
	Procedure   string `json:"procedure"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	Description string `json:"description,omitempty"`
}

type serviceDoc struct {
	Name        string   `json:"name"`
	FullName    string   `json:"fullName"`
	Auth        string   `json:"auth"`
	Description string   `json:"description,omitempty"`
	RPCs        []rpcDoc `json:"rpcs"`
}

type httpRouteDoc struct {
	Path        string `json:"path"`
	Port        string `json:"port"`
	Auth        string `json:"auth"`
	Description string `json:"description"`
}

type payload struct {
	Package    string         `json:"package"`
	Services   []serviceDoc   `json:"services"`
	HTTPRoutes []httpRouteDoc `json:"httpRoutes"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "connect gen:", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := repoRoot()
	if err != nil {
		return err
	}
	fd, err := protoregistry.GlobalFiles.FindFileByPath("workspace/v1/workspace.proto")
	if err != nil {
		return fmt.Errorf("load workspace.proto descriptor: %w", err)
	}
	protoComments, err := parseProtoComments(filepath.Join(root, "proto", "workspace", "v1", "workspace.proto"))
	if err != nil {
		return err
	}
	adminHeader, adminRPCs, err := parseHandlerAuth(filepath.Join(root, "internal", "connect"))
	if err != nil {
		return err
	}
	services := buildServices(fd, protoComments, adminHeader, adminRPCs)
	if len(services) == 0 {
		return fmt.Errorf("no services found in %s", fd.Path())
	}
	var missingRPCComments []string
	for _, svc := range services {
		for _, rpc := range svc.RPCs {
			if strings.TrimSpace(rpc.Description) == "" {
				missingRPCComments = append(missingRPCComments, svc.Name+"."+rpc.Name)
			}
		}
	}
	if len(missingRPCComments) > 0 {
		return fmt.Errorf("missing proto doc comments for RPCs: %s", strings.Join(missingRPCComments, ", "))
	}
	routes, err := parseHTTPRoutes(root)
	if err != nil {
		return err
	}
	out := filepath.Join(root, "docs-site", "src", "data", "generated", "services.json")
	if dir := os.Getenv("DOCS_GEN_OUT"); dir != "" {
		out = filepath.Join(dir, "services.json")
	}
	return writeJSON(out, payload{
		Package:    string(fd.Package()),
		Services:   services,
		HTTPRoutes: routes,
	})
}

func buildServices(fd protoreflect.FileDescriptor, comments protoCommentMap, adminHeader string, adminRPCs map[string]bool) []serviceDoc {
	svcs := fd.Services()
	out := make([]serviceDoc, 0, svcs.Len())
	for i := range svcs.Len() {
		svc := svcs.Get(i)
		name := string(svc.Name())
		auth := "Service token (Authorization: Bearer <token>)"
		if serviceRequiresAdmin(svc, adminRPCs) {
			auth = fmt.Sprintf("Platform-operator secret (%s header)", adminHeader)
		}
		methods := svc.Methods()
		rpcs := make([]rpcDoc, 0, methods.Len())
		for j := range methods.Len() {
			m := methods.Get(j)
			mName := string(m.Name())
			rpcs = append(rpcs, rpcDoc{
				Name:        mName,
				Procedure:   fmt.Sprintf("/%s/%s", svc.FullName(), mName),
				Request:     string(m.Input().Name()),
				Response:    string(m.Output().Name()),
				Description: comments.rpc[name+"."+mName],
			})
		}
		out = append(out, serviceDoc{
			Name:        name,
			FullName:    string(svc.FullName()),
			Auth:        auth,
			Description: comments.service[name],
			RPCs:        rpcs,
		})
	}
	return out
}

func serviceRequiresAdmin(svc protoreflect.ServiceDescriptor, adminRPCs map[string]bool) bool {
	methods := svc.Methods()
	for i := range methods.Len() {
		if adminRPCs[string(methods.Get(i).Name())] {
			return true
		}
	}
	return false
}

type protoCommentMap struct {
	service map[string]string
	rpc     map[string]string
}

var (
	serviceDeclRE = regexp.MustCompile(`^service\s+([A-Za-z0-9_]+)\s*\{`)
	rpcDeclRE     = regexp.MustCompile(`^rpc\s+([A-Za-z0-9_]+)\s*\(`)
)

func parseProtoComments(path string) (protoCommentMap, error) {
	b, err := os.ReadFile(path) //nolint:gosec // fixed in-repo proto path
	if err != nil {
		return protoCommentMap{}, fmt.Errorf("read %s: %w", path, err)
	}
	out := protoCommentMap{
		service: map[string]string{},
		rpc:     map[string]string{},
	}
	var currentService string
	var buf []string
	for line := range strings.SplitSeq(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			c := strings.TrimSpace(strings.TrimPrefix(trimmed, "//"))
			if isDecorLine(c) {
				continue
			}
			buf = append(buf, c)
			continue
		}
		if trimmed == "" {
			buf = nil
			continue
		}
		if m := serviceDeclRE.FindStringSubmatch(trimmed); m != nil {
			currentService = m[1]
			if len(buf) > 0 {
				out.service[currentService] = oneLine(strings.Join(buf, " "))
			}
			buf = nil
			continue
		}
		if currentService != "" {
			if m := rpcDeclRE.FindStringSubmatch(trimmed); m != nil {
				if len(buf) > 0 {
					out.rpc[currentService+"."+m[1]] = oneLine(strings.Join(buf, " "))
				}
				buf = nil
				continue
			}
			if trimmed == "}" {
				currentService = ""
			}
		}
		buf = nil
	}
	return out, nil
}

func isDecorLine(c string) bool {
	if c == "" {
		return true
	}
	return strings.Trim(c, "═─- ") == ""
}

func parseHandlerAuth(connectDir string) (string, map[string]bool, error) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, connectDir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		return "", nil, fmt.Errorf("parse %s: %w", connectDir, err)
	}
	adminHeader := "X-Admin-Secret"
	adminRPCs := map[string]bool{}
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			if h := findAdminHeaderConst(file); h != "" {
				adminHeader = h
			}
			collectAdminHandlers(file, adminRPCs)
		}
	}
	return adminHeader, adminRPCs, nil
}

func findAdminHeaderConst(file *ast.File) string {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			if vs.Names[0].Name == "adminSecretHeader" {
				if s, ok := stringLit(vs.Values[0]); ok {
					return s
				}
			}
		}
	}
	return ""
}

func collectAdminHandlers(file *ast.File, adminRPCs map[string]bool) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Body == nil {
			continue
		}
		if callsRequireAdmin(fn.Body) {
			adminRPCs[fn.Name.Name] = true
		}
	}
}

func callsRequireAdmin(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if ok && sel.Sel.Name == "requireAdmin" {
			found = true
			return false
		}
		return true
	})
	return found
}

func parseHTTPRoutes(root string) ([]httpRouteDoc, error) {
	healthPaths, err := extractMuxPaths(filepath.Join(root, "internal", "middleware", "http.go"), "mux")
	if err != nil {
		return nil, err
	}
	metricPaths, err := extractMuxPaths(filepath.Join(root, "cmd", "workspace", "main.go"), "metricsMux")
	if err != nil {
		return nil, err
	}
	var routes []httpRouteDoc
	for _, p := range healthPaths {
		desc := "Process health probe (200 OK)."
		if p == "/readyz" {
			desc = "Readiness probe (200 OK when serving traffic)."
		} else if p == "/healthz" {
			desc = "Liveness probe (200 OK while the process is running)."
		}
		routes = append(routes, httpRouteDoc{
			Path:        p,
			Port:        "GATEWAY_CONNECT_PORT (8080)",
			Auth:        "none",
			Description: desc,
		})
	}
	for _, p := range metricPaths {
		routes = append(routes, httpRouteDoc{
			Path:        p,
			Port:        "GATEWAY_METRICS_PORT (9090)",
			Auth:        "none",
			Description: "Prometheus exposition endpoint.",
		})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Path < routes[j].Path })
	return routes, nil
}

func extractMuxPaths(src, muxIdent string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, src, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", src, err)
	}
	seen := map[string]bool{}
	var paths []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || recv.Name != muxIdent {
			return true
		}
		if p, ok := stringLit(call.Args[0]); ok && strings.HasPrefix(p, "/") && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
		return true
	})
	if len(paths) == 0 {
		return nil, fmt.Errorf("no %s routes found in %s", muxIdent, src)
	}
	return paths, nil
}

func stringLit(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", wd)
		}
		dir = parent
	}
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
