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
// credentials: from this replica's cache when it can tell (a token too short
// to be one included), otherwise from the store unless cacheOnly. It reports
// whether it read the store.
func storedCredentialLookup(svc *service.Service) middleware.CredentialLookup {
	return func(ctx context.Context, token string, cacheOnly bool) (middleware.CredentialLookupResult, error) {
		if c, state, ok := svc.CachedCredentialCtx(ctx, token); ok {
			return lookupResult(c, state, false), nil
		}
		if cacheOnly {
			return middleware.CredentialLookupResult{Status: middleware.CredentialUnresolved}, nil
		}
		c, state, err := svc.AuthenticateCredential(ctx, token)
		if err != nil {
			return middleware.CredentialLookupResult{ReadStore: true}, err
		}
		return lookupResult(c, state, true), nil
	}
}

func lookupResult(c service.ProjectCredential, state service.CredentialState, readStore bool) middleware.CredentialLookupResult {
	switch state {
	case service.CredentialActive:
		return middleware.CredentialLookupResult{
			Caller: middleware.CallerIdentity{CredentialID: c.ID, Name: c.Name, ProjectID: c.ProjectID}, Status: middleware.CredentialActive, ReadStore: readStore,
		}
	case service.CredentialEnded:
		return middleware.CredentialLookupResult{Status: middleware.CredentialEnded, ReadStore: readStore}
	default:
		return middleware.CredentialLookupResult{Status: middleware.CredentialUnknown, ReadStore: readStore}
	}
}
