package connect

import (
	"errors"
	"testing"

	"connectrpc.com/connect"

	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

func TestErrorClassificationAndReasonCodes(t *testing.T) {
	if !isServiceFault(connect.CodeInternal) || !isServiceFault(connect.CodeUnavailable) {
		t.Fatal("expected Internal and Unavailable to classify as service faults")
	}
	if isServiceFault(connect.CodePermissionDenied) || isServiceFault(connect.CodeInvalidArgument) {
		t.Fatal("expected PermissionDenied and InvalidArgument to classify as refusals")
	}

	cases := []struct {
		name string
		code connect.Code
		err  error
		want string
	}{
		{"residency", connect.CodeFailedPrecondition, service.ErrRegionNotServable, "region_not_servable"},
		{"read budget", connect.CodeResourceExhausted, authz.ErrEvalBudgetExceeded, "read_budget_exceeded"},
		{"suspended", connect.CodeFailedPrecondition, errors.New("project suspended"), "project_suspended"},
		{"admin auth", connect.CodeUnauthenticated, errors.New("invalid or missing admin secret"), "admin_auth_required"},
		{"permission", connect.CodePermissionDenied, service.ErrPermissionDenied, "permission_denied"},
		{"invalid arg", connect.CodeInvalidArgument, service.ErrInvalidArgument, "invalid_argument"},
		{"not found", connect.CodeNotFound, service.ErrNotFound, "not_found"},
		{"already exists", connect.CodeAlreadyExists, service.ErrAlreadyExists, "already_exists"},
		{"rate limit", connect.CodeResourceExhausted, errors.New("tenant rate limit exceeded"), "rate_limit_exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := refusalReasonCode(tc.code, tc.err); got != tc.want {
				t.Fatalf("refusalReasonCode(%v, %v) = %q, want %q", tc.code, tc.err, got, tc.want)
			}
		})
	}
}
