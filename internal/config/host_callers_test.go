package config

import (
	"testing"

	"github.com/elloloop/workspace/internal/middleware"
)

// TestHostCallersInUse: only a configuration whose every credential is pinned
// to a project has no host caller. Flat tokens, an unpinned mapped credential,
// and the no-credential mode all let a host caller in.
func TestHostCallersInUse(t *testing.T) {
	pinned := middleware.ServiceCredential{Token: "t1", Name: "acme", ProjectID: "acme"}
	unpinned := middleware.ServiceCredential{Token: "t2", Name: "ops"}
	cases := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"no credentials at all", Config{}, true},
		{"flat tokens", Config{ServiceAuthTokens: []string{"t"}}, true},
		{"an unpinned credential", Config{ServiceCredentials: []middleware.ServiceCredential{pinned, unpinned}}, true},
		{"flat tokens beside pinned credentials", Config{ServiceAuthTokens: []string{"t"}, ServiceCredentials: []middleware.ServiceCredential{pinned}}, true},
		{"only pinned credentials", Config{ServiceCredentials: []middleware.ServiceCredential{pinned}}, false},
		// The pinned credential matches its own token first, so listing it as
		// a flat token too adds no host caller.
		{"flat tokens that pinned credentials duplicate", Config{ServiceAuthTokens: []string{"t1"}, ServiceCredentials: []middleware.ServiceCredential{pinned}}, false},
		{"one flat token not duplicated", Config{ServiceAuthTokens: []string{"t1", "t"}, ServiceCredentials: []middleware.ServiceCredential{pinned}}, true},
		{"a flat token duplicating an unpinned credential", Config{ServiceAuthTokens: []string{"t2"}, ServiceCredentials: []middleware.ServiceCredential{pinned, unpinned}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.HostCallersInUse(); got != tc.want {
				t.Fatalf("HostCallersInUse = %v, want %v", got, tc.want)
			}
		})
	}
}
