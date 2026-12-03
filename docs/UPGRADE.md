# Upgrading

Each section lists what an operator must know, or do, when moving to that
release. The newest release is first.

## Next

### Host credentials reach only projects that opt in

Every project belongs to a different customer, so projects now share nothing by
default. Before this release, a host credential reached every project, and any
project id at all, just by naming it in `project_id`. A host credential is any
of these:

- a `GATEWAY_SERVICE_AUTH_TOKENS` token;
- a `GATEWAY_SERVICE_CREDENTIALS` entry with no `project`;
- any caller at all, when no credential is configured.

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
