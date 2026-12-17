# Upgrading

Each section lists what an operator must know, or do, when moving to that
release. The newest release is first.

## Next

### OpenTelemetry logs, traces, and metrics export

**Structured logs now write to `stdout`.** Service JSON logs previously wrote
to `stderr`. Deployments routing logs from standard streams should capture
`stdout` (critical startup/shutdown errors and buffered flush failures still
surface locally cleanly).

**Standard `OTEL_*` variables configure opt-in export (off by default).**
Setting `OTEL_EXPORTER_OTLP_ENDPOINT` (or per-signal
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`,
`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`) turns on OTLP export over `http/protobuf`
or `grpc` (`OTEL_EXPORTER_OTLP_PROTOCOL`, `OTEL_EXPORTER_OTLP_*_PROTOCOL`).
Any configured OTLP endpoint must begin with `http://` or `https://`; any
other value stops the service at startup with an error naming the setting.
The Prometheus `/metrics` endpoint stays active alongside opt-in OTLP push of
the same metrics (`OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG` configure
trace sampling; `GATEWAY_*` settings continue to take precedence where both
apply).

**Inbound trace context is linked, not joined, by default.** Set
`GATEWAY_TRACE_TRUSTED_CALLERS` (comma-separated verified service credential
names or IDs) or `GATEWAY_TRACE_TRUST_ALL_CALLERS=true` (private-network
deployments only) to join incoming `traceparent` headers. Unlisted callers
receive a new root trace with a span link to their span context and record
`caller_trace_id` on the finished request log.

### Host credentials reach only projects that opt in

Every project belongs to a different customer, so projects now share nothing by
default. Before this release, a host credential reached every project, and any
project id at all, just by naming it in `project_id`. A host credential is any
of these:

- a `GATEWAY_SERVICE_AUTH_TOKENS` token;
- a `GATEWAY_SERVICE_CREDENTIALS` entry with no `project`;
- any caller at all, when no credential is configured (before this release,
  that turned authentication off).

A host credential now reaches a project only when the project's
`host_credentials` is `HOST_DEFAULT_SOURCE_HOST_DEFAULT`. Any other project, and
any project id that was never registered, returns `PermissionDenied`. A
credential pinned to a project is unchanged: it reaches its own project.

**What happens on upgrade.** The first boot of this release runs a one-time
upgrade, recorded in the `upgrade_markers` table as `host_credentials_opt_in`:

- If the configuration has a host credential (any of the three cases above),
  every project id that holds data but has no project row is registered first,
  named after its id. Then every existing project is set to
  `HOST_DEFAULT_SOURCE_HOST_DEFAULT`, so every caller that worked before keeps
  working.
- If every credential is pinned to a project, no host caller ever reached a
  project, so existing projects are set to `HOST_DEFAULT_SOURCE_NONE` and
  nothing is registered. A flat token that is also the token of a pinned
  credential counts as pinned here.
- Either way, the deployment's default project (`GATEWAY_DEFAULT_PROJECT_ID`)
  is set to `HOST_DEFAULT_SOURCE_HOST_DEFAULT`, because it is the host's own.

The upgrade writes one `upgrade_host_defaults` audit record per project it
changed (with `GATEWAY_AUDIT_LOG=true`) and logs `host_defaults_upgrade_applied`
with the count. It runs once per database: later boots, and replicas booting at
the same time, skip it. If it fails, the service does not start.

**After the upgrade:**

- A project created afterwards starts at `HOST_DEFAULT_SOURCE_NONE`. To let host
  credentials reach it, set `host_credentials` on `CreateProject` or
  `UpdateProject` (admin API, operator only).
- The deployment's default project (`GATEWAY_DEFAULT_PROJECT_ID`) is seeded at
  `HOST_DEFAULT_SOURCE_HOST_DEFAULT`, because it is the host's own.
- Review the projects the upgrade opted in. Give each customer's backend a
  credential pinned to its project, then set the project to
  `HOST_DEFAULT_SOURCE_NONE`.

**Steps:**

1. Run the expand migration (`workspace migrate`, or
   `GATEWAY_POSTGRES_AUTO_MIGRATE=true`) before the new binary serves traffic.
   It creates the `upgrade_markers` table.
2. Do not create or update projects through the admin API while old and new
   replicas serve side by side. An old replica rewrites a project without the
   new setting, which leaves the project at no value, so host credentials
   cannot reach it.

### Project credentials are stored, not configured

A credential pinned to a project used to live in `GATEWAY_SERVICE_CREDENTIALS`,
so changing one meant a configuration change and a restart. Project credentials
now live in the store, as a SHA-256 digest of the token, and the platform
operator manages them with the admin API: `CreateServiceCredential`,
`ListServiceCredentials`, `RotateServiceCredential` (with an overlap of up to 7
days) and `RevokeServiceCredential`. Every change is audited without the
token.

**What happens on upgrade.** The first boot imports every
`GATEWAY_SERVICE_CREDENTIALS` entry that has a `project` into the store, once,
recorded in `upgrade_markers` as `service_credentials_import`, with one
`import_credential` audit record each. Callers keep working with the same
tokens.

**Before upgrading, check for shared tokens.** An earlier README advised
listing every mapped token in `GATEWAY_SERVICE_AUTH_TOKENS` too, so a rollback
would degrade to an anonymous caller. That advice is withdrawn: the flat token
made the project's backend a host caller, which reaches every project that
opted in to host credentials. This release refuses to start while an entry
pinned to a project shares its token with `GATEWAY_SERVICE_AUTH_TOKENS` or with
an entry that has no `project`; the error names the entry, never the token.
Remove the token from the host list before upgrading.

**After the upgrade:**

- Pinned entries in `GATEWAY_SERVICE_CREDENTIALS` are no longer read. Each boot
  logs `service_credential_pinned_in_config` for each one still there; remove
  them. An entry added later is not imported: issue the credential with
  `CreateServiceCredential` instead.
- A credential revoked through the admin API stays revoked, even while its
  entry is still configured. A revoked credential is kept, ended, rather than
  deleted, so its token is recognised and refused even if it is later listed
  as a host token. A rotation can never bring a revoked or expired credential
  back, nor extend its end.
- A presented token is looked up in the stored project credentials before the
  host's tokens, so the store is read for host tokens too (once per token per
  30 seconds per replica). If the store cannot be read, every caller is
  refused with 503, as before for project credentials.
- Refused requests now have a budget,
  `GATEWAY_REFUSED_REQUEST_LIMIT_PER_MINUTE` a minute (default 60), so a
  refused caller cannot reach the store without limit. Set it to `0` to turn
  both budgets off.
  - **Unknown tokens, per client address.** Each store read for a token that
    turns out unknown spends one; a token shorter than 32 characters, or one
    the replica has cached, reads nothing and spends nothing. Past the budget,
    a token from that address that the replica cannot resolve without the
    store gets 429 with `Retry-After`, and one known to be unknown or revoked
    gets 401, both without a store lookup. Configured tokens and project
    credentials the replica has cached (seen in the last 30 seconds) always
    pass; a project credential the replica has not cached gets 429 until the
    address's budget refills.
  - **Behind a proxy, set `GATEWAY_TRUSTED_PROXY_CIDRS`.** The client address
    is read from `X-Forwarded-For` only through the proxies listed there.
    Without it, every caller behind the proxy shares the proxy's budget, so
    one client presenting bad tokens delays the uncached project credentials
    of every other client behind it.
  - **Admission refusals, per caller and project.** A caller a project keeps
    refusing gets `ResourceExhausted` in that project only; one naming
    project ids that were never registered gets it for every such id. Store
    and resolver errors never spend it.
- Entries with no `project` are host credentials and are unchanged.
- The import refuses a pinned token shorter than 32 characters and stops the
  boot. The environment loader already refused these; an embedder that builds
  its own configuration may need to fix one.
- Rolling back to an earlier release reads the pinned entries from
  configuration again, so keep them in `GATEWAY_SERVICE_CREDENTIALS` until you
  no longer need to roll back. Do not copy them into
  `GATEWAY_SERVICE_AUTH_TOKENS`.
- **Rolling back revives revoked credentials.** An earlier release does not
  read the store, so a credential revoked through the admin API works again
  after a rollback for as long as its pinned entry is still configured. When
  you revoke a credential that came from `GATEWAY_SERVICE_CREDENTIALS`, remove
  its entry from configuration at once.

### Service auth is always on, and there is no CORS

**Breaking.** Leaving `GATEWAY_SERVICE_AUTH_TOKENS` and
`GATEWAY_SERVICE_CREDENTIALS` empty used to turn authentication off and trust
every caller, on any listener. Now:

- With no token and no credential configured, the service starts, logs
  `service_auth_no_credentials`, and refuses every RPC with 401. Health and
  metrics still answer.
- The only unauthenticated mode is local development:
  `GATEWAY_INSECURE_NO_AUTH=true` with `GATEWAY_LISTEN_HOST` set to a loopback
  address (`127.0.0.1`, `::1` or `localhost`). Startup fails if the listener is
  not loopback, or if a token or credential is also set. In that mode a request
  whose peer is not loopback gets 401, even when the service is embedded, and so
  does one whose `Host` is not `localhost` or a loopback address, or that
  carries `Forwarded`, `X-Forwarded-*` or `X-Real-IP`. Never put a proxy in
  front of this mode.
- `GATEWAY_LISTEN_HOST` now applies to the metrics listener too. The
  docker-compose files publish their ports on `127.0.0.1` only.
- A deployment that relied on a mesh or mTLS with no tokens must now set
  `GATEWAY_SERVICE_AUTH_TOKENS` (or pinned `GATEWAY_SERVICE_CREDENTIALS`). The
  host-credentials upgrade above counts an empty configuration as host
  callers, because every caller was one, so a host token added afterwards
  reaches the projects that existed.

`GATEWAY_ALLOWED_ORIGINS` and the CORS middleware are removed. Browsers do not
call this service; your backend does. The variable is no longer read, and a
preflight `OPTIONS` request is unauthenticated like any other request.

The bundled `docker-compose.yml` now sets a fixed local token,
`local-dev-service-token-not-for-deployment`; send it as
`Authorization: Bearer …`.

### The default tenant is set per project

`GATEWAY_DEFAULT_TENANT_ID` used to decide where every project's requests with
no `tenant_id` landed. It is now only the host's default: a project uses it
only when its new `default_tenant` setting is `HOST_DEFAULT_SOURCE_HOST_DEFAULT`.
A project can instead name its own default tenant (`HOST_DEFAULT_SOURCE_PROJECT`
with `default_tenant_id`), or use the empty tenant (`HOST_DEFAULT_SOURCE_NONE`,
the default for a new project). The admin API refuses a `default_tenant_id`
with any source other than `PROJECT`, and `PROJECT` without one.

**What happens on upgrade.** The first boot runs a one-time upgrade, recorded
in `upgrade_markers` as `default_tenant_opt_in`:

- If `GATEWAY_DEFAULT_TENANT_ID` is set, every project id that holds data but
  has no project row is registered first, then every existing project is set
  to `HOST_DEFAULT_SOURCE_HOST_DEFAULT`, so its requests keep landing where they
  did.
- Otherwise every existing project is set to `HOST_DEFAULT_SOURCE_NONE`, which
  is where its requests already landed.
- Either way, the default project (`GATEWAY_DEFAULT_PROJECT_ID`) is set to
  `HOST_DEFAULT_SOURCE_HOST_DEFAULT`, because it is the host's own. With the
  variable unset that lands in the empty tenant, as before, and setting it
  later takes effect there.
- Each project changed gets one `upgrade_host_defaults` audit record with
  `default_tenant`.

**After the upgrade:**

- The default project (`GATEWAY_DEFAULT_PROJECT_ID`) is seeded at
  `HOST_DEFAULT_SOURCE_HOST_DEFAULT`.
- Review the projects the upgrade opted in, and move each customer's project to
  its own default tenant, or to `NONE`.
- The same rolling-upgrade caution as for host credentials applies: an old
  replica that rewrites a project drops the setting, which leaves it at no
  value (the empty tenant).

### Shared per-process state is bounded per project

- **Decision metric labels.** `authz_check_decisions_total` now labels
  `namespace` and `relation` only with names the project's model declares. Any
  other name is caller data, and is counted under `namespace="_undeclared",
  relation="_undeclared"`. Before, any caller could add series without bound to
  the registry every project shares. Dashboards keyed on ad-hoc names should
  move to declared names, or to the `_undeclared` series.
- **Per-project rate limit.** The new `GATEWAY_PROJECT_RATE_LIMIT_PER_MINUTE`
  caps a project across all of its tenants. It is off by default. If you run
  `GATEWAY_TENANT_RATE_LIMIT_PER_MINUTE`, set it too, at least as high as the
  per-tenant cap; otherwise a project can mint tenant ids to escape the
  per-tenant cap.
- **Admin rate limiter and `X-Forwarded-For`.** The admin limiter now keys on
  the peer address and believes `X-Forwarded-For` only from proxies listed in
  the new `GATEWAY_TRUSTED_PROXY_CIDRS`. Before, it took the header's first hop
  from anyone, so a client could set a new value on every guess. **Behind a load
  balancer or ingress**, list its addresses there to keep a separate budget per
  client; without it, every admin caller behind the proxy shares the proxy's
  one budget. List only the proxies' addresses: a catch-all prefix
  (`0.0.0.0/0`, `::/0`) fails startup. An IPv6 client is keyed by its /64.
- **Rate limits apply after admission.** The per-project and per-tenant limits
  are spent only by requests the project admits, so a caller refused in a
  project can no longer use up that project's budget. The read RPCs
  (`ReadRelationTuples`, `GetSeatUsage`, `ListSeats`) now spend them too, and
  `DeprovisionUser` and `ExportSubjectGrants` are limited at the per-project
  rate when only that limit is on.
