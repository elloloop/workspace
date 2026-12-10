package main

import (
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/reflect/protoregistry"
)

func TestBuildServices_CoversAllProtoServicesAndRPCs(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := protoregistry.GlobalFiles.FindFileByPath("workspace/v1/workspace.proto")
	if err != nil {
		t.Fatal(err)
	}
	comments, err := parseProtoComments(filepath.Join(root, "proto", "workspace", "v1", "workspace.proto"))
	if err != nil {
		t.Fatal(err)
	}
	header, adminRPCs, err := parseHandlerAuth(filepath.Join(root, "internal", "connect"))
	if err != nil {
		t.Fatal(err)
	}
	if header != "X-Admin-Secret" {
		t.Fatalf("admin header = %q, want X-Admin-Secret", header)
	}

	svcs := buildServices(fd, comments, header, adminRPCs)
	if len(svcs) != fd.Services().Len() {
		t.Fatalf("service count = %d, want %d", len(svcs), fd.Services().Len())
	}

	authBySvc := map[string]string{}
	for _, s := range svcs {
		authBySvc[s.Name] = s.Auth
		if s.Description == "" {
			t.Errorf("service %s has empty description", s.Name)
		}
		for _, r := range s.RPCs {
			if r.Description == "" {
				t.Errorf("RPC %s.%s has empty proto description", s.Name, r.Name)
			}
		}
	}
	if authBySvc["AdminService"] != "Platform-operator secret (X-Admin-Secret header)" {
		t.Errorf("AdminService auth = %q", authBySvc["AdminService"])
	}
	if authBySvc["WorkspaceService"] != "Service token (Authorization: Bearer <token>)" {
		t.Errorf("WorkspaceService auth = %q", authBySvc["WorkspaceService"])
	}
}

func TestParseProtoComments_ExtractsServiceAndRPCComments(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.proto")
	const src = `syntax = "proto3";
// ═══════════════════
// DemoService — manages demos.
service DemoService {
  // Ping checks liveness.
  rpc Ping(PingReq) returns (PingResp);
}
`
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := parseProtoComments(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.service["DemoService"] != "DemoService — manages demos." {
		t.Fatalf("service comment = %q", got.service["DemoService"])
	}
	if got.rpc["DemoService.Ping"] != "Ping checks liveness." {
		t.Fatalf("rpc comment = %q", got.rpc["DemoService.Ping"])
	}
}
