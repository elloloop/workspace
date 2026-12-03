package middleware

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// TestServiceAuthStoredCredentialLookup: a token configuration does not hold
// is resolved through the lookup, which carries the stored credential's
// identity; an unknown token is refused, and a lookup that cannot tell fails
// closed.
func TestServiceAuthStoredCredentialLookup(t *testing.T) {
	stored := CallerIdentity{Name: "acme-backend", ProjectID: "acme"}
	errStore := errors.New("store down")
	lookup := func(_ context.Context, token string) (CallerIdentity, bool, error) {
		switch token {
		case "stored-token":
			return stored, true, nil
		case "unreadable":
			return CallerIdentity{}, false, errStore
		default:
			return CallerIdentity{}, false, nil
		}
	}
	mw := ServiceAuth(AuthPolicy{Tokens: []string{"flat-token"}, Lookup: lookup}, nil)
	if code, c := captureCaller(t, mw, "stored-token"); code != http.StatusOK || c != stored {
		t.Fatalf("stored credential: code=%d caller=%+v", code, c)
	}
	if code, c := captureCaller(t, mw, "flat-token"); code != http.StatusOK || c != (CallerIdentity{}) {
		t.Fatalf("flat token: code=%d caller=%+v", code, c)
	}
	if code, _ := captureCaller(t, mw, "unknown"); code != http.StatusUnauthorized {
		t.Fatalf("unknown token: code=%d, want 401", code)
	}
	if code, _ := captureCaller(t, mw, "unreadable"); code != http.StatusServiceUnavailable {
		t.Fatalf("unreadable store: code=%d, want 503", code)
	}
	if code, _ := captureCaller(t, mw, ""); code != http.StatusUnauthorized {
		t.Fatalf("no token: code=%d, want 401", code)
	}
}
