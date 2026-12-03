package app

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/service"
)

// importPinnedCredentials moves the GATEWAY_SERVICE_CREDENTIALS entries pinned
// to a project into the store, once per database, and returns the entries
// configuration still authenticates: the host's, with no project. A project's
// credentials are then managed with the admin API, so a pinned entry left in
// configuration authenticates nothing, and every boot warns until it is gone.
func importPinnedCredentials(ctx context.Context, svc *service.Service, creds []middleware.ServiceCredential, logger *zap.Logger) ([]middleware.ServiceCredential, error) {
	var host []middleware.ServiceCredential
	var imports []service.CredentialImport
	for _, c := range creds {
		if c.ProjectID == "" {
			host = append(host, c)
			continue
		}
		imports = append(imports, service.CredentialImport{ProjectID: c.ProjectID, Name: c.Name, Token: c.Token})
	}
	if err := svc.ImportCredentials(ctx, imports); err != nil {
		return nil, err
	}
	for _, in := range imports {
		logger.Warn("service_credential_pinned_in_config",
			zap.String("caller", in.Name),
			zap.String("pinned_project", in.ProjectID),
			zap.String("impact", "not read from GATEWAY_SERVICE_CREDENTIALS: project credentials are stored, imported once on the first boot that saw them, and managed with the admin API; remove this entry"))
	}
	return host, nil
}

// storedCredentialLookup authenticates a token against the project
// credentials in the store, or, with cacheOnly, against this replica's cache
// of them alone.
func storedCredentialLookup(svc *service.Service) middleware.CredentialLookup {
	return func(ctx context.Context, token string, cacheOnly bool) (middleware.CallerIdentity, middleware.CredentialStatus, error) {
		var (
			c     service.ProjectCredential
			state service.CredentialState
			err   error
		)
		if cacheOnly {
			var ok bool
			if c, state, ok = svc.CachedCredential(token); !ok {
				return middleware.CallerIdentity{}, middleware.CredentialUnresolved, nil
			}
		} else {
			c, state, err = svc.AuthenticateCredential(ctx, token)
		}
		switch {
		case err != nil:
			return middleware.CallerIdentity{}, middleware.CredentialUnknown, err
		case state == service.CredentialActive:
			return middleware.CallerIdentity{Name: c.Name, ProjectID: c.ProjectID}, middleware.CredentialActive, nil
		case state == service.CredentialEnded:
			return middleware.CallerIdentity{}, middleware.CredentialEnded, nil
		default:
			return middleware.CallerIdentity{}, middleware.CredentialUnknown, nil
		}
	}
}
