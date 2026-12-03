package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/internal/config"
)

// TestCredentialRPCsValidateProjectIDs: every credential RPC refuses a
// project id with control characters before it reaches the service, as
// CreateServiceCredential always did.
func TestCredentialRPCsValidateProjectIDs(t *testing.T) {
	const secret = "admin-secret-0123456789abcdef-0123456789"
	h := mustHandlerWith(t, newSeededService(t), config.Config{AdminAPISecret: secret})
	const bad = "acme\nforged"
	ctx := context.Background()
	calls := map[string]func() error{
		"create": func() error {
			r := connect.NewRequest(&workspacev1.CreateServiceCredentialRequest{ProjectId: bad, Name: "x"})
			r.Header().Set(adminSecretHeader, secret)
			_, err := h.CreateServiceCredential(ctx, r)
			return err
		},
		"list": func() error {
			r := connect.NewRequest(&workspacev1.ListServiceCredentialsRequest{ProjectId: bad})
			r.Header().Set(adminSecretHeader, secret)
			_, err := h.ListServiceCredentials(ctx, r)
			return err
		},
		"rotate": func() error {
			r := connect.NewRequest(&workspacev1.RotateServiceCredentialRequest{ProjectId: bad, Id: "x"})
			r.Header().Set(adminSecretHeader, secret)
			_, err := h.RotateServiceCredential(ctx, r)
			return err
		},
		"revoke": func() error {
			r := connect.NewRequest(&workspacev1.RevokeServiceCredentialRequest{ProjectId: bad, Id: "x"})
			r.Header().Set(adminSecretHeader, secret)
			_, err := h.RevokeServiceCredential(ctx, r)
			return err
		},
	}
	for name, call := range calls {
		if code := connect.CodeOf(call()); code != connect.CodeInvalidArgument {
			t.Fatalf("%s with a control character in project_id = %v, want InvalidArgument", name, code)
		}
	}
}
