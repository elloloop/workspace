package config

import (
	"strings"
	"testing"

	"github.com/elloloop/workspace/internal/middleware"
)

// TestHostCallersInUse: only a configuration whose every credential is pinned
// to a project has no host caller. Flat tokens, an unpinned mapped credential,
// the insecure no-auth mode, and an empty configuration (which used to trust
// every caller as the host) all count.
func TestHostCallersInUse(t *testing.T) {
	pinned := middleware.ServiceCredential{Token: "t1", Name: "acme", ProjectID: "acme"}
	unpinned := middleware.ServiceCredential{Token: "t2", Name: "ops"}
	cases := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"no credentials at all", Config{}, true},
		{"insecure no-auth", Config{InsecureNoAuth: true, ListenHost: "127.0.0.1"}, true},
		{"flat tokens", Config{ServiceAuthTokens: []string{"t"}}, true},
		{"an unpinned credential", Config{ServiceCredentials: []middleware.ServiceCredential{pinned, unpinned}}, true},
		{"flat tokens beside pinned credentials", Config{ServiceAuthTokens: []string{"t"}, ServiceCredentials: []middleware.ServiceCredential{pinned}}, true},
		{"only pinned credentials", Config{ServiceCredentials: []middleware.ServiceCredential{pinned}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.HostCallersInUse(); got != tc.want {
				t.Fatalf("HostCallersInUse = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestValidateAuthRefusesNoAuthOffLoopback is the regression for no-auth
// running anywhere: it used to switch on by leaving the credentials empty, on
// any listener. It now needs the explicit flag and a loopback listener, and
// refuses credentials it would silently ignore.
func TestValidateAuthRefusesNoAuthOffLoopback(t *testing.T) {
	base := func() Config { return Config{ConnectPort: 8080, MetricsPort: 9090, HTTPMaxBodyBytes: 1} }
	for _, host := range []string{"127.0.0.1", "::1", "localhost", "LOCALHOST", "127.0.0.2"} {
		c := base()
		c.InsecureNoAuth, c.ListenHost = true, host
		if err := c.Validate(); err != nil {
			t.Fatalf("no-auth on loopback %q refused: %v", host, err)
		}
	}
	for _, host := range []string{"", "0.0.0.0", "::", "192.0.2.1", "workspace.example.com"} {
		c := base()
		c.InsecureNoAuth, c.ListenHost = true, host
		if err := c.Validate(); err == nil {
			t.Fatalf("no-auth on listener %q accepted", host)
		}
	}
	withToken := base()
	withToken.InsecureNoAuth, withToken.ListenHost, withToken.ServiceAuthTokens = true, "127.0.0.1", []string{"t"}
	if err := withToken.Validate(); err == nil {
		t.Fatal("no-auth beside a service token accepted")
	}
	withCred := base()
	withCred.InsecureNoAuth, withCred.ListenHost = true, "127.0.0.1"
	withCred.ServiceCredentials = []middleware.ServiceCredential{{Token: "t", Name: "acme", ProjectID: "acme"}}
	if err := withCred.ValidateAuth(); err == nil {
		t.Fatal("no-auth beside a service credential accepted")
	}
	plain := base()
	if err := plain.Validate(); err != nil {
		t.Fatalf("no credentials and no flag must still boot (every RPC refused): %v", err)
	}
}

// TestValidateAuthRefusesSharedPinnedTokens is the regression for a project's
// pinned token also listed as a host token, as an earlier README advised: the
// caller presenting it reached every project that opted in to host
// credentials. Startup now fails, naming the entry and never the token.
func TestValidateAuthRefusesSharedPinnedTokens(t *testing.T) {
	const token = "acme-pinned-token-0123456789abcdef" //nolint:gosec // test-only credential
	pinned := middleware.ServiceCredential{Token: token, Name: "acme-backend", ProjectID: "acme"}
	for name, c := range map[string]Config{
		"also a flat token": {ServiceAuthTokens: []string{token}, ServiceCredentials: []middleware.ServiceCredential{pinned}},
		"also an unpinned entry": {ServiceCredentials: []middleware.ServiceCredential{
			{Token: token, Name: "ops"}, pinned,
		}},
	} {
		err := c.ValidateAuth()
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "acme-backend") {
			t.Fatalf("%s: error %q must name the entry and never the token", name, err)
		}
	}
	ok := Config{
		ServiceAuthTokens:  []string{"host-flat-token-0123456789abcdef"},
		ServiceCredentials: []middleware.ServiceCredential{pinned, {Token: "ops-token-0123456789abcdef0123", Name: "ops"}},
	}
	if err := ok.ValidateAuth(); err != nil {
		t.Fatalf("distinct tokens refused: %v", err)
	}
}
