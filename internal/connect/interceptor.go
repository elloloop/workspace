package connect

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

// backstopInterceptor installs a fresh engine-backstop collector on the request
// context for EVERY RPC, records the backstops that fired after the handler
// returns, and records the Connect procedure and outcome on request telemetry.
func backstopInterceptor(m *metrics) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			middleware.SetProcedure(ctx, req.Spec().Procedure)
			ctx, backstops := authz.WithBackstops(ctx)
			resp, err := next(ctx, req)
			m.recordBackstops(backstops)
			recordRPCOutcome(ctx, err)
			return resp, err
		}
	}
}

func recordRPCOutcome(ctx context.Context, err error) {
	if err == nil {
		middleware.SetResult(ctx, "ok")
		return
	}
	code := connect.CodeOf(err)
	if isServiceFault(code) {
		middleware.SetFault(ctx, code.String(), err)
		return
	}
	middleware.SetRefusal(ctx, code.String(), refusalReasonCode(code, err))
}

func isServiceFault(code connect.Code) bool {
	switch code {
	case connect.CodeInternal, connect.CodeUnavailable, connect.CodeUnknown, connect.CodeDataLoss:
		return true
	default:
		return false
	}
}

func refusalReasonCode(code connect.Code, err error) string {
	switch {
	case errors.Is(err, service.ErrRegionNotServable):
		return "region_not_servable"
	case service.IsUnregisteredProject(err):
		return "project_not_registered"
	case errors.Is(err, service.ErrPermissionDenied):
		return "permission_denied"
	case errors.Is(err, authz.ErrEvalBudgetExceeded), strings.Contains(err.Error(), "read budget"):
		return "read_budget_exceeded"
	case code == connect.CodeFailedPrecondition && strings.Contains(err.Error(), "suspended"):
		return "project_suspended"
	case code == connect.CodeResourceExhausted:
		return "rate_limit_exceeded"
	case code == connect.CodeUnauthenticated && strings.Contains(err.Error(), "admin"):
		return "admin_auth_required"
	case code == connect.CodeUnauthenticated:
		return "unauthenticated"
	case code == connect.CodeInvalidArgument:
		return "invalid_argument"
	case code == connect.CodeNotFound:
		return "not_found"
	case code == connect.CodeAlreadyExists:
		return "already_exists"
	case code == connect.CodeFailedPrecondition:
		return "failed_precondition"
	case code == connect.CodeUnimplemented:
		return "unimplemented"
	default:
		return code.String()
	}
}

// Interceptors returns the Connect interceptors every service handler installs.
// Exposed so app.New wires them onto each NewXxxServiceHandler via
// connect.WithInterceptors.
func (h *Handler) Interceptors() []connect.Interceptor {
	return []connect.Interceptor{backstopInterceptor(h.metrics)}
}
