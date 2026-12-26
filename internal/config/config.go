// Package config loads the workspace service configuration from the
// environment. All knobs use the GATEWAY_ prefix, matching the identity
// service so the two deploy with one consistent convention.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/elloloop/workspace/internal/middleware"
	"github.com/elloloop/workspace/internal/observability"
)

//go:generate go run ./gen

// DefaultProjectIDFallback is used when no default project is configured.
const DefaultProjectIDFallback = "default"

// Config is the fully-resolved service configuration.
type Config struct {
	// ConnectPort is the Connect/HTTP listener serving JSON, gRPC, and
	// gRPC-Web RPCs.
	ConnectPort int
	// MetricsPort serves the Prometheus /metrics endpoint and the health probes.
	MetricsPort int
	// DefaultProjectID is the project shard used for any request whose
	// project_id is empty.
	DefaultProjectID string
	// DefaultTenantID is the host's default tenant: a request that omits
	// tenant_id lands in it only in a project whose default_tenant is
	// host_default (the default project is seeded that way). Other projects use
	// their own default tenant, or the empty conventional one.
	DefaultTenantID string

	// DataRegion is the region this instance serves: it refuses to operate on a
	// project pinned to a different data_region (fail closed). Empty (default)
	// is region-agnostic — serves every project, today's behavior.
	DataRegion string

	// PostgresDSN selects the postgres driver when set; empty uses memory.
	PostgresDSN string
	// PostgresAutoMigrate runs the expand migration on boot when true. It
	// defaults to FALSE: migrations are a deliberate operator step (out-of-band
	// `workspace migrate`, an init container, or a migrate Job), so a large
	// existing DB's first deploy can never livelock on a bounded CONCURRENTLY
	// build inside the boot window. Opt in (true) only for small/dev DBs.
	PostgresAutoMigrate bool
	// PostgresMaxConns caps the connections this replica opens to Postgres.
	// Every tuple read a request needs waits for one, so too few of them, not
	// the CPU, is what slows concurrent checks. Zero (the default) leaves it to
	// the DSN's pool_max_conns, else to 4 or the CPU count, whichever is more.
	PostgresMaxConns int

	// ServiceAuthTokens are the accepted service credentials presented by
	// calling backends as `Authorization: Bearer <token>`. This is an
	// internal service authenticated service-to-service (not by end-user
	// tokens); the user is passed as data in the request. With no token and no
	// credential configured, every RPC is refused.
	ServiceAuthTokens []string

	// ServiceCredentials is the optional typed mapping (from
	// GATEWAY_SERVICE_CREDENTIALS, a JSON list of {token, name, project}) of a
	// service credential to a named calling-service identity with an optional
	// project pin. ServiceAuthTokens keep working as host credentials.
	ServiceCredentials []middleware.ServiceCredential

	// AdminAPISecret gates the AdminService (project configuration), presented
	// as the `X-Admin-Secret` header. Empty disables the admin RPCs entirely.
	AdminAPISecret string

	// InsecureNoAuth turns service authentication off: every loopback caller is
	// trusted as the host, with no credential. Local development only: refused
	// unless ListenHost is a loopback address and no credential is configured.
	InsecureNoAuth bool
	// ListenHost is the address the Connect and metrics listeners bind. Empty
	// binds every interface.
	ListenHost string
	// HTTPMaxBodyBytes is the maximum accepted request body, in bytes. Must be
	// positive.
	HTTPMaxBodyBytes int64

	// MaxListObjects caps the candidate set a single ListObjects call scans,
	// bounding its full-scan + per-object Check cost.
	MaxListObjects int
	// MaxExpandNodes caps the size of an Expand result tree, bounding the
	// response a single cheap request can amplify into.
	MaxExpandNodes int
	// MaxBatchCheckItems caps the number of items in a single BatchCheck
	// request, bounding per-request cost.
	MaxBatchCheckItems int
	// MaxCheckReads caps the number of store reads (tuple lookups) a single
	// Check/CheckSet/Expand/ListObjects evaluation may perform, bounding the
	// per-request cost a pathological cyclic/branching graph can inflict.
	// Non-positive uses the service default.
	MaxCheckReads int
	// AdminRateLimitPerMinute throttles the admin API per caller (online
	// brute-force protection); non-positive disables the limiter.
	AdminRateLimitPerMinute int
	// TenantRateLimitPerMinute throttles authz data-plane RPCs per
	// (project, tenant); non-positive (the default) disables the limiter.
	TenantRateLimitPerMinute int
	// ProjectRateLimitPerMinute throttles authz data-plane RPCs per project,
	// across all of its tenants, before the per-tenant limit applies. Tenant ids
	// are request data, so without it a project escapes the per-tenant limit by
	// spreading requests over new tenant ids and takes capacity every other
	// project shares. Non-positive (the default) disables it; when both are on
	// it must be at least the per-tenant limit.
	ProjectRateLimitPerMinute int
	// RefusedRequestLimitPerMinute caps refused requests per minute, so a
	// refused caller cannot reach the store without limit. Two budgets use it:
	// per client address, the store reads for tokens that turn out unknown
	// (past it, a token neither configured nor cached gets 429 without a
	// lookup; valid configured or cached tokens always pass); and per caller
	// (its credential, or its address with none) and project, the requests a
	// project refuses, with every project id never registered sharing one
	// budget per caller (past it, ResourceExhausted before the project is
	// resolved). Non-positive disables both.
	RefusedRequestLimitPerMinute int
	// TrustedProxyCIDRs lists the proxies, as CIDR prefixes, whose
	// X-Forwarded-For header the admin rate limiter believes. Empty (the
	// default) keys every admin caller by its peer address and ignores the
	// header, which any client can set to anything. It holds only the
	// proxies' addresses; a catch-all prefix is refused.
	TrustedProxyCIDRs []string
	// DecisionLog enables an async, append-only audit log of every Check/
	// CheckSet decision (to the structured logger). Default false.
	DecisionLog bool
	// AuditLog enables an async, append-only audit log of every relation-tuple
	// change and admin mutation (to the structured logger). Default false.
	AuditLog bool
	// TraceTrustedCallers lists verified service-credential names or IDs whose
	// inbound W3C traceparent header is joined as parent; all other callers get
	// a new trace linked to theirs.
	TraceTrustedCallers []string
	// TraceTrustAllCallers joins every caller's valid inbound traceparent as
	// parent when true (for private networks); off by default.
	TraceTrustAllCallers bool
}

// maxPostgresConns is the most connections a Postgres server can be set to take
// (its max_connections limit), so a larger pool can only be a mistake.
const maxPostgresConns = 262143

// DefaultMaxListObjects bounds a ListObjects request when not overridden.
const DefaultMaxListObjects = 1000

// DefaultRefusedRequestLimitPerMinute is how many refused requests a caller
// may make per minute when GATEWAY_REFUSED_REQUEST_LIMIT_PER_MINUTE is unset.
const DefaultRefusedRequestLimitPerMinute = 60

// DefaultAdminRateLimitPerMinute throttles the admin API per caller when not
// overridden.
const DefaultAdminRateLimitPerMinute = 30

// DefaultMaxExpandNodes bounds an Expand result tree when not overridden.
const DefaultMaxExpandNodes = 10000

// DefaultMaxBatchCheckItems bounds a BatchCheck request when not overridden.
const DefaultMaxBatchCheckItems = 1000

// DefaultMaxCheckReads bounds the store reads one Check/CheckSet/Expand/
// ListObjects evaluation may perform when not overridden. Generous on purpose:
// legitimate deep folder/group hierarchies read far fewer tuples than this, so
// the budget only trips on a pathological cyclic/branching graph.
const DefaultMaxCheckReads = 5000

// Load reads configuration from the environment, applying defaults.
func Load() (*Config, error) {
	c := &Config{
		ConnectPort:                  envInt("GATEWAY_CONNECT_PORT", 8080),
		MetricsPort:                  envInt("GATEWAY_METRICS_PORT", 9090),
		DefaultProjectID:             envStr("GATEWAY_DEFAULT_PROJECT_ID", DefaultProjectIDFallback),
		DefaultTenantID:              envStr("GATEWAY_DEFAULT_TENANT_ID", ""),
		DataRegion:                   envStr("GATEWAY_DATA_REGION", ""),
		PostgresDSN:                  envStr("GATEWAY_POSTGRES_DSN", ""),
		PostgresAutoMigrate:          envBool("GATEWAY_POSTGRES_AUTO_MIGRATE", false),
		PostgresMaxConns:             envInt("GATEWAY_POSTGRES_MAX_CONNS", 0),
		ServiceAuthTokens:            envCSV("GATEWAY_SERVICE_AUTH_TOKENS"),
		AdminAPISecret:               envStr("GATEWAY_ADMIN_API_SECRET", ""),
		InsecureNoAuth:               envBool("GATEWAY_INSECURE_NO_AUTH", false),
		ListenHost:                   envStr("GATEWAY_LISTEN_HOST", ""),
		HTTPMaxBodyBytes:             int64(envInt("GATEWAY_HTTP_MAX_BODY_BYTES", 1<<20)),
		MaxListObjects:               envInt("GATEWAY_MAX_LIST_OBJECTS", DefaultMaxListObjects),
		MaxExpandNodes:               envInt("GATEWAY_MAX_EXPAND_NODES", DefaultMaxExpandNodes),
		MaxBatchCheckItems:           envInt("GATEWAY_MAX_BATCH_CHECK_ITEMS", DefaultMaxBatchCheckItems),
		MaxCheckReads:                envInt("GATEWAY_MAX_CHECK_READS", DefaultMaxCheckReads),
		AdminRateLimitPerMinute:      envInt("GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE", DefaultAdminRateLimitPerMinute),
		TenantRateLimitPerMinute:     envInt("GATEWAY_TENANT_RATE_LIMIT_PER_MINUTE", 0),
		ProjectRateLimitPerMinute:    envInt("GATEWAY_PROJECT_RATE_LIMIT_PER_MINUTE", 0),
		RefusedRequestLimitPerMinute: envInt("GATEWAY_REFUSED_REQUEST_LIMIT_PER_MINUTE", DefaultRefusedRequestLimitPerMinute),
		TrustedProxyCIDRs:            envCSV("GATEWAY_TRUSTED_PROXY_CIDRS"),
		DecisionLog:                  envBool("GATEWAY_DECISION_LOG", false),
		AuditLog:                     envBool("GATEWAY_AUDIT_LOG", false),
		TraceTrustedCallers:          envCSV("GATEWAY_TRACE_TRUSTED_CALLERS"),
		TraceTrustAllCallers:         envBool("GATEWAY_TRACE_TRUST_ALL_CALLERS", false),
	}
	if err := observability.ValidateEnv(); err != nil {
		return nil, err
	}
	creds, err := parseServiceCredentials(os.Getenv("GATEWAY_SERVICE_CREDENTIALS"))
	if err != nil {
		return nil, fmt.Errorf("GATEWAY_SERVICE_CREDENTIALS: %w", err)
	}
	c.ServiceCredentials = creds
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// parseServiceCredentials decodes the optional GATEWAY_SERVICE_CREDENTIALS JSON
// (a list of {token, name, project}); empty/unset yields no credentials. Each
// entry must carry a non-empty token and name.
func parseServiceCredentials(raw string) ([]middleware.ServiceCredential, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var creds []middleware.ServiceCredential
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&creds); err != nil {
		// Do NOT wrap the decoder error verbatim — the raw JSON (and thus token
		// bytes) can appear in it. Report only that the value is malformed.
		return nil, errors.New("GATEWAY_SERVICE_CREDENTIALS is not valid JSON")
	}
	for i, c := range creds {
		// Identify a bad entry by INDEX (and at most its non-secret name), never
		// by token value, so a credential secret can never reach a log.
		if strings.TrimSpace(c.Token) == "" {
			return nil, fmt.Errorf("credential %d: token is required", i)
		}
		if len(c.Token) < minServiceCredentialLen {
			return nil, fmt.Errorf("credential %d (%q): token must be a high-entropy value of at least %d characters", i, c.Name, minServiceCredentialLen)
		}
		if strings.TrimSpace(c.Name) == "" {
			return nil, fmt.Errorf("credential %d: name is required", i)
		}
	}
	return creds, nil
}

// HostCallersInUse reports whether this configuration's callers act as the
// host: a flat service token, a mapped credential with no project pin, or, with
// no mapped credential at all, every caller. The last case covers insecure
// no-auth mode (which ValidateAuth allows only without credentials) and an
// empty configuration: that one now refuses every RPC, but before service auth
// was always on it trusted every caller as the host, so the one-time
// host-credentials upgrade must count it: the projects those callers reached
// stay reachable once a host token is configured. A pinned credential's token
// cannot also be a flat token: ValidateAuth refuses that configuration.
func (c *Config) HostCallersInUse() bool {
	if len(c.ServiceAuthTokens) > 0 || len(c.ServiceCredentials) == 0 {
		return true
	}
	for _, cred := range c.ServiceCredentials {
		if cred.ProjectID == "" {
			return true
		}
	}
	return false
}

// minServiceCredentialLen floors a mapped service credential's token: it both
// authenticates AND authorizes (via its project pin), so it must not be
// brute-forceable. Mirrors minAdminSecretLen.
const minServiceCredentialLen = minAdminSecretLen

// Validate checks invariants that defaults cannot express.
func (c *Config) Validate() error {
	if c.ConnectPort <= 0 || c.ConnectPort > 65535 {
		return fmt.Errorf("GATEWAY_CONNECT_PORT out of range: %d", c.ConnectPort)
	}
	if c.MetricsPort <= 0 || c.MetricsPort > 65535 {
		return fmt.Errorf("GATEWAY_METRICS_PORT out of range: %d", c.MetricsPort)
	}
	if c.PostgresMaxConns < 0 || c.PostgresMaxConns > maxPostgresConns {
		return fmt.Errorf("GATEWAY_POSTGRES_MAX_CONNS must be between 0 and %d", maxPostgresConns)
	}
	if c.HTTPMaxBodyBytes <= 0 {
		return errors.New("GATEWAY_HTTP_MAX_BODY_BYTES must be positive")
	}
	// The admin secret guards the project-model-takeover surface; reject a weak
	// one outright rather than serving a brute-forceable credential. Empty is
	// allowed (it disables the admin API entirely).
	if c.AdminAPISecret != "" && len(c.AdminAPISecret) < minAdminSecretLen {
		return fmt.Errorf("GATEWAY_ADMIN_API_SECRET must be a high-entropy value of at least %d characters", minAdminSecretLen)
	}
	// A small positive per-minute cap would silently throttle the authz data
	// plane to a near-zero rate; require a sane floor when enabled (0 disables).
	if c.TenantRateLimitPerMinute > 0 && c.TenantRateLimitPerMinute < minTenantRateLimitPerMinute {
		return fmt.Errorf("GATEWAY_TENANT_RATE_LIMIT_PER_MINUTE, when enabled, must be >= %d (use 0 to disable)", minTenantRateLimitPerMinute)
	}
	if c.ProjectRateLimitPerMinute > 0 && c.ProjectRateLimitPerMinute < minTenantRateLimitPerMinute {
		return fmt.Errorf("GATEWAY_PROJECT_RATE_LIMIT_PER_MINUTE, when enabled, must be >= %d (use 0 to disable)", minTenantRateLimitPerMinute)
	}
	// A project limit below the per-tenant one would make the tenant limit
	// unreachable and throttle a single-tenant project below what it was given.
	if c.ProjectRateLimitPerMinute > 0 && c.ProjectRateLimitPerMinute < c.TenantRateLimitPerMinute {
		return errors.New("GATEWAY_PROJECT_RATE_LIMIT_PER_MINUTE must be >= GATEWAY_TENANT_RATE_LIMIT_PER_MINUTE when both are enabled")
	}
	if _, err := ParseTrustedProxies(c.TrustedProxyCIDRs); err != nil {
		return fmt.Errorf("GATEWAY_TRUSTED_PROXY_CIDRS: %w", err)
	}
	if err := c.ValidateAuth(); err != nil {
		return err
	}
	// A small-positive MaxCheckReads would silently fail authz CLOSED fleet-wide
	// (every non-trivial Check trips the budget → ResourceExhausted). Require a
	// sane floor when set; 0/negative keeps the generous service default.
	if c.MaxCheckReads > 0 && c.MaxCheckReads < MinMaxCheckReads {
		return fmt.Errorf("GATEWAY_MAX_CHECK_READS, when set, must be >= %d (use 0/negative for the default)", MinMaxCheckReads)
	}
	// The instance region is compared char-for-char against a project's pinned
	// data_region (same lowercase [a-z0-9_-], <=64 charset). Reject a malformed
	// value at startup, otherwise a case/charset typo would silently fail closed
	// for every project it should match.
	if err := validateDataRegion(c.DataRegion); err != nil {
		return err
	}
	return nil
}

// localhostName is the one host name accepted as a loopback listener.
const localhostName = "localhost"

// ValidateAuth refuses a credential configuration that would hand a project's
// caller the host's access, and insecure no-auth mode outside local
// development. A token pinned to a project may not also be a host token (a
// flat token or an entry with no project). No-auth needs a loopback listener,
// so nothing off the machine can reach a service that trusts every caller,
// and no credential beside it, since the mode would silently ignore it.
func (c *Config) ValidateAuth() error {
	if err := c.validatePinnedTokensUnshared(); err != nil {
		return err
	}
	if !c.InsecureNoAuth {
		return nil
	}
	if len(c.ServiceAuthTokens) > 0 || len(c.ServiceCredentials) > 0 {
		return errors.New("GATEWAY_INSECURE_NO_AUTH cannot be combined with GATEWAY_SERVICE_AUTH_TOKENS or GATEWAY_SERVICE_CREDENTIALS")
	}
	if !isLoopbackHost(c.ListenHost) {
		return fmt.Errorf("GATEWAY_INSECURE_NO_AUTH needs GATEWAY_LISTEN_HOST set to a loopback address (127.0.0.1, ::1 or %s), got %q", localhostName, c.ListenHost)
	}
	return nil
}

// validatePinnedTokensUnshared refuses a GATEWAY_SERVICE_CREDENTIALS entry
// pinned to a project whose token is also a host token. An earlier README
// advised listing every mapped token in GATEWAY_SERVICE_AUTH_TOKENS too; such
// a token reached every project that opted in to host credentials. The error
// names the entry, never the token.
func (c *Config) validatePinnedTokensUnshared() error {
	host := make(map[string]bool, len(c.ServiceAuthTokens)+len(c.ServiceCredentials))
	for _, t := range c.ServiceAuthTokens {
		host[t] = true
	}
	for _, cred := range c.ServiceCredentials {
		if cred.ProjectID == "" {
			host[cred.Token] = true
		}
	}
	for i, cred := range c.ServiceCredentials {
		if cred.ProjectID != "" && host[cred.Token] {
			return fmt.Errorf("GATEWAY_SERVICE_CREDENTIALS entry %d (%q, pinned to project %q) reuses a host token from GATEWAY_SERVICE_AUTH_TOKENS or an entry with no project; remove it from there",
				i, cred.Name, cred.ProjectID)
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, localhostName) {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// ParseTrustedProxies parses the trusted-proxy CIDR prefixes. The list holds
// only the addresses of the proxies in front of this service. A bare address is
// refused: a proxy list is written as prefixes (a /32 or /128 for one host), so
// a typo can never widen or narrow it silently. A catch-all prefix (0.0.0.0/0,
// ::/0) is refused too: it would trust every peer, so any client could choose
// its own key by sending X-Forwarded-For.
func ParseTrustedProxies(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for i, c := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, fmt.Errorf("entry %d (%q) is not a CIDR prefix", i, c)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("entry %d (%q) trusts every address; list only your proxies' addresses", i, c)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// maxDataRegionLen bounds the instance data-region identifier; it MUST match the
// service's project-side validateRegion rule so the two compare cleanly.
const maxDataRegionLen = 64

// validateDataRegion enforces the same charset as a project's data_region: empty
// (region-agnostic) or lowercase [a-z0-9_-], at most maxDataRegionLen chars.
func validateDataRegion(region string) error {
	if region == "" {
		return nil
	}
	if len(region) > maxDataRegionLen {
		return fmt.Errorf("GATEWAY_DATA_REGION must be at most %d characters", maxDataRegionLen)
	}
	for _, ch := range region {
		ok := ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_'
		if !ok {
			return errors.New("GATEWAY_DATA_REGION must be lowercase [a-z0-9_-]")
		}
	}
	return nil
}

// minAdminSecretLen is the minimum length for a configured admin secret.
const minAdminSecretLen = 32

// minTenantRateLimitPerMinute is the floor for an enabled per-tenant rate limit,
// above any plausible single-tenant burst, so a misconfigured small value cannot
// throttle the authz data plane to a near-zero cap.
const minTenantRateLimitPerMinute = 60

// MinMaxCheckReads floors a configured per-request read budget — both the global
// GATEWAY_MAX_CHECK_READS and a per-project override (service.CreateProject /
// UpdateProject reuse this same floor). Well below DefaultMaxCheckReads but above
// any real single-evaluation read count, so a small-positive typo (e.g. 5) is
// rejected rather than silently failing authz closed; 0/negative selects the
// default.
const MinMaxCheckReads = 100

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v, ok := os.LookupEnv(key); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	}
	return def
}

func envCSV(key string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
