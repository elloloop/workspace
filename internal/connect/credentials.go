package connect

import (
	"context"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	workspacev1 "github.com/elloloop/workspace/gen/go/workspace/v1"
	"github.com/elloloop/workspace/internal/service"
)

func credentialToProto(c *service.ProjectCredential) *workspacev1.ServiceCredential {
	pb := &workspacev1.ServiceCredential{
		Id: c.ID, ProjectId: c.ProjectID, Name: c.Name, CreatedAt: timestamppb.New(c.CreatedAt),
	}
	if !c.ExpiresAt.IsZero() {
		pb.ExpiresAt = timestamppb.New(c.ExpiresAt)
	}
	return pb
}

// CreateServiceCredential issues a credential pinned to a project (operator
// only). The token is in this response and nowhere else.
func (h *Handler) CreateServiceCredential(ctx context.Context, req *connect.Request[workspacev1.CreateServiceCredentialRequest]) (*connect.Response[workspacev1.CreateServiceCredentialResponse], error) {
	if err := h.requireAdmin(req); err != nil {
		return nil, err
	}
	if err := validateScopeIDs(req.Msg.ProjectId); err != nil {
		return nil, err
	}
	c, token, err := h.svc.CreateProjectCredential(ctx, req.Msg.ProjectId, req.Msg.Name)
	if err != nil {
		return nil, errToConnect(err)
	}
	return connect.NewResponse(&workspacev1.CreateServiceCredentialResponse{Credential: credentialToProto(c), Token: token}), nil
}

// ListServiceCredentials lists a project's credentials, without tokens
// (operator only).
func (h *Handler) ListServiceCredentials(ctx context.Context, req *connect.Request[workspacev1.ListServiceCredentialsRequest]) (*connect.Response[workspacev1.ListServiceCredentialsResponse], error) {
	if err := h.requireAdmin(req); err != nil {
		return nil, err
	}
	if err := validateScopeIDs(req.Msg.ProjectId); err != nil {
		return nil, err
	}
	creds, err := h.svc.ListProjectCredentials(ctx, req.Msg.ProjectId)
	if err != nil {
		return nil, errToConnect(err)
	}
	out := make([]*workspacev1.ServiceCredential, 0, len(creds))
	for _, c := range creds {
		out = append(out, credentialToProto(c))
	}
	return connect.NewResponse(&workspacev1.ListServiceCredentialsResponse{Credentials: out}), nil
}

// RotateServiceCredential replaces a project's credential, keeping the old one
// working for the requested overlap (operator only).
func (h *Handler) RotateServiceCredential(ctx context.Context, req *connect.Request[workspacev1.RotateServiceCredentialRequest]) (*connect.Response[workspacev1.RotateServiceCredentialResponse], error) {
	if err := h.requireAdmin(req); err != nil {
		return nil, err
	}
	if err := validateScopeIDs(req.Msg.ProjectId); err != nil {
		return nil, err
	}
	overlap := time.Duration(req.Msg.OverlapSeconds) * time.Second
	next, previous, token, err := h.svc.RotateProjectCredential(ctx, req.Msg.ProjectId, req.Msg.Id, overlap)
	if err != nil {
		return nil, errToConnect(err)
	}
	return connect.NewResponse(&workspacev1.RotateServiceCredentialResponse{
		Credential: credentialToProto(next), Token: token, Previous: credentialToProto(previous),
	}), nil
}

// RevokeServiceCredential ends a project's credential now (operator only). It
// stays listed, ended, so its token is still recognised and refused.
func (h *Handler) RevokeServiceCredential(ctx context.Context, req *connect.Request[workspacev1.RevokeServiceCredentialRequest]) (*connect.Response[workspacev1.RevokeServiceCredentialResponse], error) {
	if err := h.requireAdmin(req); err != nil {
		return nil, err
	}
	if err := validateScopeIDs(req.Msg.ProjectId); err != nil {
		return nil, err
	}
	if err := h.svc.RevokeProjectCredential(ctx, req.Msg.ProjectId, req.Msg.Id); err != nil {
		return nil, errToConnect(err)
	}
	return connect.NewResponse(&workspacev1.RevokeServiceCredentialResponse{}), nil
}
