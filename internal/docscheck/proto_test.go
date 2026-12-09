package docscheck

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	_ "github.com/elloloop/workspace/gen/go/workspace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

var (
	rpcProcedureRE   = regexp.MustCompile(`/workspace\.v1\.([A-Za-z0-9_]+)/([A-Za-z0-9_]+)`)
	astroCodeBlockRE = regexp.MustCompile(`(?s)code=\{` + "`" + `(.*?)` + "`" + `\}`)
	mdCodeFenceRE    = regexp.MustCompile("(?s)```[^\\n]*\\n(.*?)```")
	curlCallSplitRE  = regexp.MustCompile(`(?m)\bcurl\b`)
	curlDataSingleRE = regexp.MustCompile(`(?s)(?:-d|--data(?:-raw)?)\s+'([^']*)'`)
	conflictMarkerRE = regexp.MustCompile(`(?m)^(<{7}|\|{7}|={7}|>{7})(\s|$)`)
)

func TestGeneratedConfigDescriptionsNonEmpty(t *testing.T) {
	root := repoRoot(t)
	var knobs []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	data := readFile(t, filepath.Join(root, "docs-site", "src", "data", "generated", "config.json"))
	if err := json.Unmarshal([]byte(data), &knobs); err != nil {
		t.Fatalf("parse config.json: %v", err)
	}
	for _, k := range knobs {
		if strings.TrimSpace(k.Description) == "" {
			t.Errorf("config.json: %s has empty description", k.Name)
		}
	}
}

func TestDocsHaveNoConflictMarkers(t *testing.T) {
	root := repoRoot(t)
	var violations []string
	for _, f := range collectDocFiles(t, root) {
		rel, _ := filepath.Rel(root, f)
		text := readFile(t, f)
		for _, loc := range conflictMarkerRE.FindAllStringIndex(text, -1) {
			line := strings.Count(text[:loc[0]], "\n") + 1
			violations = append(violations, rel+":"+strconv.Itoa(line))
		}
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("docs contain merge-conflict markers:\n  - %s", strings.Join(violations, "\n  - "))
	}
}

func TestProtoAndGeneratedDocsCoverage(t *testing.T) {
	root := repoRoot(t)
	fd, err := protoregistry.GlobalFiles.FindFileByPath("workspace/v1/workspace.proto")
	if err != nil {
		t.Fatalf("find proto descriptor: %v", err)
	}

	var svcPayload struct {
		Services []struct {
			Name string `json:"name"`
			RPCs []struct {
				Name      string `json:"name"`
				Procedure string `json:"procedure"`
			} `json:"rpcs"`
		} `json:"services"`
	}
	svcJSON := readFile(t, filepath.Join(root, "docs-site", "src", "data", "generated", "services.json"))
	if err := json.Unmarshal([]byte(svcJSON), &svcPayload); err != nil {
		t.Fatalf("parse services.json: %v", err)
	}

	documented := map[string]bool{}
	documentedSvcs := map[string]bool{}
	for _, s := range svcPayload.Services {
		documentedSvcs[s.Name] = true
		for _, r := range s.RPCs {
			documented[s.Name+"."+r.Name] = true
		}
	}

	overview := readFile(t, filepath.Join(root, "docs-site", "src", "pages", "docs", "api-reference", "overview.astro"))
	if !strings.Contains(overview, "generated/services.json") {
		t.Error("overview.astro must import docs-site/src/data/generated/services.json rather than hand-coding RPC tables")
	}

	protoRaw := readFile(t, filepath.Join(root, "proto", "workspace", "v1", "workspace.proto"))
	publicProtoRaw := readFile(t, filepath.Join(root, "docs-site", "public", "proto", "workspace-v1.proto"))
	if protoRaw != publicProtoRaw {
		t.Error("docs-site/public/proto/workspace-v1.proto is stale — run `make protodoc`")
	}

	genOpenAPI := readFile(t, filepath.Join(root, "gen", "openapi", "workspace", "v1", "workspace.openapi.yaml"))
	pubOpenAPI := readFile(t, filepath.Join(root, "docs-site", "public", "openapi", "workspace-v1.yaml"))
	if genOpenAPI != pubOpenAPI {
		t.Error("docs-site/public/openapi/workspace-v1.yaml is stale — run `make openapi`")
	}
	protoHTML := readFile(t, filepath.Join(root, "docs-site", "public", "proto", "index.html"))

	svcs := fd.Services()
	for i := range svcs.Len() {
		svc := svcs.Get(i)
		sName := string(svc.Name())
		if !documentedSvcs[sName] {
			t.Errorf("proto service %s missing from services.json", sName)
		}
		methods := svc.Methods()
		for j := range methods.Len() {
			mName := string(methods.Get(j).Name())
			key := sName + "." + mName
			if !documented[key] {
				t.Errorf("proto RPC %s missing from services.json", key)
			}
			proc := fmt.Sprintf("/%s/%s:", svc.FullName(), mName)
			if !strings.Contains(genOpenAPI, proc) {
				t.Errorf("gen/openapi/workspace/v1/workspace.openapi.yaml missing %s — run `make openapi`", proc)
			}
			if !strings.Contains(protoHTML, mName) {
				t.Errorf("docs-site/public/proto/index.html missing RPC %s — run `make protodoc`", mName)
			}
		}
	}
}

func TestDocsCurlPayloadsMatchProto(t *testing.T) {
	root := repoRoot(t)
	methods, err := protoMethodIndex("workspace/v1/workspace.proto")
	if err != nil {
		t.Fatal(err)
	}

	var violations []string
	checked := 0
	for _, f := range collectDocFiles(t, root) {
		rel, _ := filepath.Rel(root, f)
		text := readFile(t, f)

		// Validate every /workspace.v1.<Service>/<Method> URL reference.
		for _, m := range rpcProcedureRE.FindAllStringSubmatch(text, -1) {
			key := m[1] + "/" + m[2]
			if _, ok := methods[key]; !ok {
				violations = append(violations, fmt.Sprintf("%s: unknown Connect procedure /workspace.v1.%s", rel, key))
			}
		}

		for _, blk := range extractCodeBlocks(text, filepath.Ext(f) == ".astro") {
			for _, cmd := range splitCurlCommands(blk) {
				pm := rpcProcedureRE.FindStringSubmatch(cmd)
				if pm == nil {
					continue
				}
				key := pm[1] + "/" + pm[2]
				md, ok := methods[key]
				if !ok {
					continue
				}
				dm := curlDataSingleRE.FindStringSubmatch(cmd)
				if dm == nil {
					continue
				}
				checked++
				msg := dynamicpb.NewMessage(md.Input())
				if err := protojson.Unmarshal([]byte(dm[1]), msg); err != nil {
					violations = append(violations, fmt.Sprintf("%s: curl %s JSON fails protojson validation: %v", rel, key, err))
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("checked zero curl JSON payloads; extractor is broken")
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("documented curl payloads diverge from workspace.proto:\n  - %s", strings.Join(violations, "\n  - "))
	}
}

func protoMethodIndex(protoPath string) (map[string]protoreflect.MethodDescriptor, error) {
	fd, err := protoregistry.GlobalFiles.FindFileByPath(protoPath)
	if err != nil {
		return nil, err
	}
	out := map[string]protoreflect.MethodDescriptor{}
	svcs := fd.Services()
	for i := range svcs.Len() {
		svc := svcs.Get(i)
		methods := svc.Methods()
		for j := range methods.Len() {
			m := methods.Get(j)
			out[string(svc.Name())+"/"+string(m.Name())] = m
		}
	}
	return out, nil
}

func extractCodeBlocks(text string, isAstro bool) []string {
	var blocks []string
	if isAstro {
		for _, m := range astroCodeBlockRE.FindAllStringSubmatch(text, -1) {
			s := strings.ReplaceAll(m[1], `\\`, `\`)
			s = strings.ReplaceAll(s, "\\`", "`")
			s = strings.ReplaceAll(s, `\$`, `$`)
			blocks = append(blocks, s)
		}
		return blocks
	}
	for _, m := range mdCodeFenceRE.FindAllStringSubmatch(text, -1) {
		blocks = append(blocks, m[1])
	}
	return blocks
}

func splitCurlCommands(block string) []string {
	locs := curlCallSplitRE.FindAllStringIndex(block, -1)
	if len(locs) == 0 {
		return nil
	}
	cmds := make([]string, 0, len(locs))
	for i, loc := range locs {
		end := len(block)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		cmds = append(cmds, block[loc[0]:end])
	}
	return cmds
}
