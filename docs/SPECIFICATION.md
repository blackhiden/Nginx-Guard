# nginx-guard Specification

**Status:** Draft for brainstorming  
**Version:** 0.1  
**Implementation target:** Go daemon + CLI + WebUI, Linux, Nginx, nftables  
**Initial operating model:** Single host, CLI and authenticated WebUI, local daemon

## 1. Product summary

`nginx-guard` monitors structured Nginx access events, evaluates configurable policies, and mitigates abusive source addresses by maintaining temporary or manual blocks in dedicated nftables sets.

The product is designed for near-real-time mitigation. It does not inspect packets at the HTTP layer and cannot block the request that has already completed and been written to the access log.

## 2. Goals

- Provide a CLI and WebUI to inspect Nginx traffic signals and manage blocks.
- Support multiple Nginx access logs and virtual hosts on one Linux host.
- Detect suspicious behavior using transparent, explainable, configurable rules.
- Support IPv4 and IPv6.
- Apply expiring blocks through nftables sets rather than one rule per IP.
- Provide safe dry-run, observe-only, and manual modes before automatic enforcement.
- Avoid disrupting unrelated firewall rules and trusted infrastructure.
- Continue operating safely through Nginx log rotation, daemon restart, and temporary nftables errors.
- Provide a versioned HTTP API and authenticated WebUI in v1, backed by the same application services as the CLI.

## 3. Non-goals

- HTTP challenge pages, CAPTCHA, JavaScript challenges, or bot fingerprinting.
- URL-level enforcement in nftables.
- Full WAF functionality or request-body inspection.
- Automatic CDN / cloud firewall updates in v1.
- Distributed fleet management in v1.
- Container or Kubernetes enforcement in v1.
- Remote threat-intelligence feed fetching, credentials, and automatic blocking from feed presence.
- Raw packet capture or deep packet inspection.
- Permanent bans generated automatically.

## 4. Personas

| Persona | Needs |
|---|---|
| Linux administrator | Safe installation, firewall visibility, clear recovery, no collateral rule deletion |
| Nginx administrator | Per-vhost visibility, Nginx-aware signals, log-source diagnostics |
| Security operator | Explainable decisions, temporary blocks, allowlists, audit trail, WebUI workflows |
| Platform administrator | Manage local users, roles, sessions, policies, and system settings through the WebUI |

## 5. Operating modes

| Mode | Detect | Recommend | Apply manual block | Apply automatic block |
|---|---:|---:|---:|---:|
| `observe` | Yes | Yes | Yes, with explicit CLI action | No |
| `manual` | Yes | Yes | Yes | No |
| `enforce` | Yes | Yes | Yes | Yes, only for enabled policy rules |

Fresh installs and fresh SQLite databases must default to durable `observe`. The daemon restores the effective mode from SQLite; the stored configuration `runtime.mode` is advisory for startup and cannot implicitly enable `enforce`. Changing to `manual` or `enforce` requires an explicit administrator-authorized CLI or WebUI action and is recorded in the audit log. `enforce` preview must report direct-source eligibility, ownership, and exact-plan authorization before a transition is accepted.

## 6. Functional requirements

### FR-001: Nginx log sources

- The daemon must support multiple configured access-log paths.
- Each source must have a unique source ID and optional default vhost / environment metadata.
- The daemon must support JSON lines with a documented field mapping.
- The daemon must survive rename-based rotation and `copytruncate` without terminating.
- Malformed or oversized records must be rejected and counted, not fatal.
- Each source must expose health state, last-event time, read offset / identity, and error counters.

### FR-002: Event normalization

- Parse IPv4 and IPv6 using a strict IP parser.
- Canonicalize address representation before aggregation or persistence.
- Normalize IPv4-mapped IPv6 addresses to IPv4 where semantically correct.
- Validate status as an integer in the valid HTTP status range.
- Treat Nginx `-` placeholders and comma/semicolon-separated upstream values safely.
- Store path without query string by default.
- Reject a record that cannot provide a valid source address for a source configured as enforceable.
- Preserve the distinction between the Nginx-observed client address and the network peer address.

### FR-003: Source and topology safety

- Each source must declare its enforcement mode: `direct`, `proxied`, or `observe_only`.
- Only `direct` sources may be eligible for automatic origin-host IP bans by default.
- `proxied` sources must be observe-only unless a future integration explicitly targets the proxy / CDN enforcement point.
- The daemon must support configured trusted proxies and protected CIDRs.
- Arbitrary forwarded headers must never be used as a trusted IP source by the application.
- A configuration that enables enforcement for a proxied source without an explicit override must fail validation.

### FR-004: Aggregation

- Aggregate by normalized client IP and configurable host or vhost scope. Host scope combines configured sources and vhosts; a vhost override isolates its key.
- Support fixed or rolling windows; a rolling window is preferred for v1.
- Bound the number of tracked address keys and memory per key.
- Expire inactive source state.
- Expose event-lag and queue-drop metrics.
- Avoid blocking log ingestion on slow database or firewall operations.

### FR-005: Detection policies

- Support request-rate, status-code ratio, 404/path-diversity, method, and connection-burst signals.
- Allow a policy to combine multiple signals using weights and threshold conditions.
- A single low-confidence signal must not trigger an automatic block by default.
- Every detection result must explain the contributing signals and thresholds.
- Policies must be testable against recorded sample events without applying firewall changes.
- Support per-vhost overrides and global defaults.
- Do not use 5xx responses as a standalone automatic-ban signal.

### FR-006: Blocks

- Support temporary manual blocks in M4; automatic blocks remain M5 work.
- M4 supports normalized IPv4/IPv6 host addresses and their explicit `/32`/`/128` forms. Wider manual block CIDRs are rejected until the owned firewall sets are deliberately migrated to a tested interval-set design.
- Require a reason for manual blocks.
- Store source, origin, creation time, expiration, reason, and policy reference.
- Enforce configured minimum and maximum manual durations.
- Support immediate unblock and bulk expiry cleanup.
- Prevent duplicate active entries for the same normalized CIDR.
- Do not automatically create permanent bans.

### FR-007: Allowlists and protected addresses

- Support IPv4 and IPv6 addresses and CIDRs.
- Allowlist / protected entries must be evaluated before a manual or future automatic ban creation.
- Protect loopback, link-local, multicast, unspecified, private/internal, shared-address, configured management, trusted-proxy, monitoring, and health-check networks.
- The system must refuse a manual or automatic ban that overlaps a protected/allowlisted CIDR.
- Removing an allowlist entry must not silently create a ban; a new detection or manual action is required.
- Allowlists must be visible through CLI and included in diagnostic output.

### FR-008: nftables integration

- Use an owned table, sets, and chain with stable names.
- Support separate IPv4 and IPv6 timeout sets.
- Prefer batched netlink set-element updates.
- Create only an absent, explicitly reviewed owned foundation; never flush the complete ruleset.
- Check for conflicting tables, chains, hook priorities, or unsupported capabilities before applying.
- Support a `plan` / `dry-run` mode that makes no kernel changes.
- Support status inspection and safe reconciliation.
- Never delete unowned firewall objects. M4 emergency disable may delete only the whole dedicated table after a fresh exact structural-ownership check and explicit plan authorization.
- Record operation result and error details.

### FR-009: Persistence

- Use SQLite for durable control-plane state.
- Enable foreign keys and WAL mode.
- Store active / historical bans, decisions, policy versions, and audit records.
- Do not persist every raw Nginx request by default.
- Use versioned migrations.
- The database must be backed up before a destructive schema migration.

### FR-010: CLI

The CLI must provide the commands defined in section 7. Mutating commands must return a clear success or failure result and a stable exit code. Commands that modify policy mode, allowlists, blocks, or firewall resources must be audited.

#### M4 status

The CLI retains the M1–M3 inspection and offline commands and adds Unix-socket-only `firewall provision --fingerprint … --yes`, `firewall authorize`, `firewall emergency-disable --yes`, `block add/remove/list`, `allow add/remove/list`, and local `user bootstrap/create/list/disable/password-reset` commands. Passwords are accepted only through `--password-stdin`; they are never command arguments, output, logs, or audit values. All mutation commands return typed daemon results, and direct CLI mutation requires a configured `runtime.control_uids` peer credential.

### FR-011: Local control API

- CLI commands should use a local daemon API over a Unix domain socket.
- The daemon must check Unix socket permissions and peer credentials for privileged operations.
- The local API must use versioned request / response schemas.
- The API must never accept raw nftables rule text or arbitrary shell commands.
- The application service layer must remain independent from the transport.

#### M4 status

The Unix socket retains all M3 bounded read routes and adds typed routes for users, sessions, firewall provisioning/authorization/emergency disable, blocks, and allowlists. Socket paths must be absolute, are created with mode `0660`, and stale paths are removed only when verified as Unix sockets. `SO_PEERCRED` is required for M4 mutations: `runtime.control_uids` allows direct local control, and distinct `runtime.web_uids` identifies the unprivileged WebUI forwarder. Browser-forwarded operations additionally require a validated daemon-side session, CSRF token, and role. Requests are JSON/content-type/size constrained and return stable non-sensitive error payloads. The API never accepts raw nftables syntax, shell fragments, arbitrary routes, or database data structures. The Debian systemd installer creates distinct locked daemon, CLI, and WebUI accounts; it uses the CLI and WebUI account UIDs in their respective peer allowlists and never grants the WebUI or CLI nftables capability.

#### M5 status

The Unix socket adds `/v1/policy/mode` for server-side mode preview and administrator-only transitions and `/v1/audit` for bounded immutable audit inspection. Automatic recommendations are submitted to a bounded daemon queue and typed firewall batch mutator only in durable `enforce` mode. The daemon records eligibility, duration, ban linkage, and confirmed firewall result in durable decision state. `GET /v1/automatic` provides side-effect-free simulation, `GET /v1/firewall/reconcile` exposes cached bounded drift state, `POST /v1/firewall/reconcile` performs a fresh administrator-authorized inspection, and `POST /v1/automatic/rollback` removes only active automatic blocks after typed kernel confirmation. The unprivileged WebUI forwards these fixed routes through the same authenticated bridge.

#### M3 firewall foundation status

`nftables.enabled` enables a daemon-owned, read-only netlink adapter. It builds a typed plan constrained to the `inet nginx_guard` table, a configured chain, exactly two distinct timeout sets (one `ipv4` and one `ipv6`), and exactly two fixed rules. Each fixed rule first guards the network family, then loads the matching source address, looks it up only in the matching family set, and drops a match. Plan validation restricts the managed-base-chain hook to `input`, bounds its priority to `-1000..1000`, requires positive timeout and element caps, and rejects a table name other than `nginx_guard`. `manual_jump` creates a regular chain plan with no hook or priority, leaving the external jump solely to the operator.

`firewall status` reports inspection results: netlink availability, dedicated-table absence or structural ownership candidate/conflict, set timeout metadata and element counts, hook/priority collisions, manager indicators, and direct-source eligibility. `firewall plan` remains dry-run-only (`dry_run: true`, `mutation_allowed: false`) and exposes the fingerprint that an administrator reviews. Structural ownership alone never grants mutation permission. M4 may create only an absent `inet nginx_guard` foundation after exact fingerprint confirmation, then requires a separate explicit authorization record before typed host-element batches. The adapter confirms additions/removals before reporting success. Emergency disable is an administrator-confirmed deletion of the freshly verified owned table only; it never flushes the ruleset or deletes an unverified object.

### FR-012: Observability

- Provide structured logs.
- Expose health, source, queue, detection, block, and firewall metrics.
- Avoid high-cardinality metric labels such as IP, URI, or user-agent.
- Provide a doctor command that checks configuration, log readability, kernel capabilities, nftables resources, database access, and topology assumptions.
- The ingestion diagnostic names each degraded source with its stable error code, bounded error detail, and last error time. Source read failures are classified as `source_not_found`, `source_permission_denied`, or `source_read_error`; the detail is single-line and bounded and is cleared when the source recovers.
- Provide loopback-only `/livez`, `/readyz`, and Prometheus-compatible `/metrics` endpoints when metrics are enabled. Liveness must not imply readiness or enforceability.
- Readiness must return stable reason codes and remain unavailable when SQLite is unhealthy, ingestion is not running, topology is ineligible, nftables ownership is ambiguous/unavailable, the current plan is unauthorized, or reconciliation is degraded.
- Metric labels must be bounded configured identifiers or fixed enums. They must not contain addresses, paths, user agents, credentials, cookies, session values, CSRF values, or raw request data.

### FR-014: Optional threat-intelligence enrichment

- The daemon may load one operator-configured local JSONL feed when `threat_intelligence.enabled` is true.
- Each non-empty record must contain only `indicator`, `source`, and `expires_at`; unknown fields are rejected.
- `indicator` must parse as an IP address or CIDR with `net/netip`; host addresses are canonicalized to `/32` or `/128`.
- `source` is bounded to 128 characters and cannot contain control characters. `expires_at` must be an absolute timestamp after the load time.
- The feed is bounded by configured maximum indicators and record size. A complete reload is required before swapping the current in-memory snapshot.
- A failed reload retains the last valid snapshot and reports feed state as degraded. An enabled feed with no valid snapshot is not considered ready enrichment.
- Matching is containment-based and returns at most eight active indicators per decision. Matches expose only source, canonical indicator, and expiry.
- Threat-intelligence matches are explanatory metadata only. They must not change score, action, policy thresholds, multiple-signal requirements, topology eligibility, protected/allowlist precedence, automatic queueing, block duration, audit authorization, operating mode, or nftables state.
- Feed records and configured filesystem paths must not be persisted or returned through logs, metrics, or browser responses. Only bounded match metadata and feed health may be returned.

### FR-013: WebUI and HTTP API (v1)

- Deliver the WebUI as part of v1, alongside the CLI; it is not deferred to a later release.
- Provide a versioned HTTP API backed by the same application services used by the Unix-socket API and CLI.
- Run the browser-facing HTTP server as a separate unprivileged `nginx-guard-web` process. It must not access SQLite or nftables directly and must not hold `CAP_NET_ADMIN`.
- Default to `0.0.0.0:8080`, serving plaintext HTTP on all IPv4 interfaces. Restrict port 8080 to trusted networks. For TLS reverse-proxy deployments, configure the WebUI backend to bind to loopback and block direct access to its listener. `--listen` may bind to `localhost` or a valid IP address.
- Require authenticated local user accounts and enforce `admin`, `operator`, and `viewer` roles on the server for every protected operation.
- Use Argon2id password hashes and opaque server-side sessions. Store only session-token hashes. Support logout, expiry, revocation, and invalidation after password reset or user disablement.
- Set browser cookies to `HttpOnly` and `SameSite`; set `Secure` whenever served over HTTPS. Protect state-changing requests with CSRF tokens and origin validation.
- Bound login attempts by the direct loopback peer address; never use forwarded headers for this limit.
- Provide an initial administrator bootstrap path that does not ship default credentials.
- Provide an overview dashboard for daemon health, Nginx source health, event throughput / lag, detection counts, active bans, expiring bans, and firewall status.
- Provide filtered event / decision views and operator workflows for temporary manual blocks, block revocation, allowlist management, and policy / mode visibility.
- Require validation and preview before policy or operating-mode changes. Automatic enforcement must remain explicitly opt-in.
- Provide bounded near-real-time dashboard updates through SSE or polling; do not stream an unbounded raw-request history.
- Audit login outcomes, account / session administration, policy changes, and every state-changing operation. Never log credentials, session tokens, or CSRF tokens.
- The frontend must not contain detection or firewall business logic and must communicate only through the versioned HTTP API.

#### M4 status

`nginx-guard-web` is a separate unprivileged process with an authenticated HTTP-to-daemon bridge. Its default listener is `0.0.0.0:8080`, and the CLI `--listen` flag accepts IP addresses or `localhost`. Its public operational entry point is login; all other forwarded `/api/v1` routes first validate the daemon-backed browser session. The bridge uses a fixed route allowlist, `HttpOnly`/`SameSite=Strict` session cookie, independent `SameSite=Strict` CSRF cookie, same-origin validation, JSON content-type checks, and bounded request/response bodies. The frontend provides real sign-in, dashboard, decision, system, temporary block, and allowlist views with loading, empty, error, unauthenticated, and role-limited states. The daemon remains authoritative for all authorization and audit decisions.

### FR-015: Self-update and release lifecycle

- The daemon may check, download, verify, and stage a signed release when `update.enabled` is true. The feature is disabled by default.
- A release is described by a signed manifest (Ed25519) plus SHA-256 checksums. Checksum-only verification is insufficient.
- The daemon verifies the manifest signature and every artifact checksum before staging. Unsigned, tampered, truncated, oversized, wrong-architecture, or path-traversing bundles are refused.
- The daemon never applies an update itself. An authorized administrator requests an apply through the CLI or WebUI; the daemon writes a bounded signed authorization marker, and a root-owned `nginx-guard-update` helper re-verifies the marker and bundle before replacing files and restarting services.
- Apply is health-gated: the helper backs up the database and current binaries/assets, stops the WebUI then the daemon, swaps the versioned layout, restarts the daemon, waits for readiness, then starts the WebUI. A failed readiness check triggers automatic rollback.
- Apply and rollback require the `admin` role, CSRF, and explicit confirmation, and are audited.
- The daemon may download the release bundle itself from the conventional location next to the manifest source (`nginx-guard-<version>-<arch>.tar.gz`) when an administrator requests an automatic update. The download uses the same HTTPS-only, host-restricted redirect policy as the manifest, is bounded by `update.max_bundle_bytes`, and is verified against the signed manifest before staging. `POST /v1/update/auto` requires the `admin` role, CSRF for browser peers, and `confirm: true`; it runs in the background and moves the durable state through `checking`, `downloading`, `staged`, and `applying`.
- The daemon may also offer an opt-in fetch-and-build update mode (`update.source_build.enabled: false` by default). When enabled, `POST /v1/update/source` requires the `admin` role, CSRF for browser peers, and `confirm: true`; the daemon fetches the configured HTTPS repository and branch (default `https://github.com/blackhiden/Nginx-Guard.git`, branch `main`), builds the three binaries and WebUI assets with fixed commands and fixed arguments, stages the result under `update.staging_dir/versions/<version>` with a `source-build.json` manifest and artifact checksums, and authorizes the privileged helper with a `source_apply` marker. The durable state moves through `fetching`, `building`, `staged`, and `applying`. This mode is a separate, explicitly opt-in trust path: it does not use the signed release manifest and trusts the configured repository, branch, and host build toolchain (git, Go, Node.js, pnpm) instead of the release signing key. The helper still verifies the marker, the source-build manifest hash, and every artifact checksum before installing, and the same backup, versioned-layout, readiness-gated apply, and rollback procedure applies. The WebUI shows both update methods and a bounded progress bar derived from the durable state and the active build stage.
- The WebUI process never gains root or `CAP_NET_ADMIN`; the daemon never accepts arbitrary shell commands or filesystem paths.
- Migrations are forward-only; rollback restores binaries only, never the schema.

### FR-016: Runtime settings and service restart

- The complete effective configuration is stored in the daemon-owned SQLite row `runtime_configuration` (migration `0008_runtime_configuration`) and is validated with the same rules as `config validate`. On a fresh database the daemon imports the validated legacy YAML configuration plus any pre-migration `runtime_settings` overrides once, stores the complete configuration, and records a `configuration.import` audit entry. After import, SQLite is authoritative and later YAML edits are ignored except the bootstrap database path locator in this release; YAML is deprecated for removal in the next release.
- `GET /v1/settings` returns the effective stored configuration view and whether a restart is required to apply it; `nftables_source` reports `sqlite`. It is readable by any authenticated role. `POST /v1/settings` edits `nftables.enabled`, the bounded `ingestion` values, the configured sources, the optional `ai` section, and the detection policy (`policy`) within the complete stored configuration, preserving unrelated fields; it requires the `admin` role, CSRF for browser peers, rejects invalid requests without writing, and records a bounded `settings.update` audit entry with the complete configuration stored in one transaction.
- Configuration changes take effect on the next daemon start. The running daemon never mutates its startup configuration, and the settings view reports `restart_required` while the stored configuration differs from the applied one (runtime mode changes continue through the durable `operating_mode`).
- The `policy` section of `GET /v1/settings` returns the effective detection policy (`id`, `version`, `source` = `sqlite`/`rules_file`/`builtin`, `scope`, `window_seconds`, request-rate/path-diversity/connection-burst thresholds and weights, status ratios, method bursts, `observe_score`, `recommendation_score`, `require_multiple_signals`, `vhost_overrides`) plus mitigation bounds (`minimum_ban_duration_seconds`, `default_ban_duration_seconds`, `maximum_ban_duration_seconds`, `cooldown_seconds`, `maximum_active_bans`). `POST /v1/settings` with a `policy` object replaces the default rules and mitigation bounds, preserves the policy ID, limits, and per-vhost overrides, increments the document `version` only when rules change, stores the document inline as `policy.rules` in `runtime_configuration`, and validates it through the same `policy.Document.Validate()` used for policy files. Omitting `policy` leaves the stored policy unchanged. A count signal with threshold `0` and weight `0` is disabled; status-ratio entries are rejected unless they use 401/403/404/429 with thresholds in `(0,1]`; method bursts require a valid HTTP method. When `policy.rules` is unset the daemon loads `policy.rules_file` or the built-in default as before. Policy changes apply after the next daemon start.
- `POST /v1/system/restart` requires the `admin` role, CSRF for browser peers, and an explicit `confirm: true` body. It records a `system.restart` audit entry and asks the daemon to exit cleanly so the service manager restarts it. The daemon never invokes `systemctl` or a shell, and the WebUI process never gains privilege.
- Enabling `nftables.enabled` from the WebUI never enables automatic enforcement: the durable operating mode remains authoritative and `enforce` still requires an explicit administrator transition and plan authorization.
- The WebUI System view shows the typed firewall plan, the preflight state, the plan authorization state, and each conflict, and for administrators a control that creates the owned nftables foundation when the dedicated table is absent and preflight has no error conflicts (`ready` or `review_required`), plus an "Authorize firewall plan" control when the foundation is a verified structural candidate and the current plan is not yet authorized. `POST /v1/firewall/provision` requires the `admin` role, CSRF for browser peers, and the exact current plan fingerprint; the daemon refuses `conflict` and `unavailable` preflights and never modifies existing nftables tables, chains, or rules. `POST /v1/firewall/authorize` requires the `admin` role, CSRF for browser peers, and records a `firewall.authorize` audit entry bound to the exact plan fingerprint. Provisioning failures return stable codes (`firewall_disabled`, `firewall_plan_mismatch`, `firewall_not_provisionable`, `firewall_provision_failed`, `firewall_signature_unconfirmed`) and record the adapter failure detail in the `firewall.provision.failed` audit record.
- The WebUI System view exposes the settings form and restart control to administrators and a read-only summary to other roles. The administrator form includes a "Detection policy" fieldset for the policy scope, window, count signals, status ratios, method bursts, decision thresholds, and mitigation bounds; the read-only summary reports the effective policy ID/version/source, window, decision scores, ban bounds, cooldown, and maximum active bans. The server remains authoritative for authorization.
- The optional `ai` section configures an OpenAI-compatible chat completions endpoint (`base_url`, `api_key`, `model`, `timeout`, `max_tokens`, `trigger_score`) and is disabled by default. `base_url` is the API root including the version prefix (for example `https://api.openai.com/v1`) and the daemon appends `/chat/completions`; a URL that already ends in `/chat/completions` is accepted as-is rather than doubled. It must be HTTPS, or HTTP only when the host is loopback. `timeout` is bounded to `1s..2m` (default `30s`), `max_tokens` to `1..8192` (default `512`), and `trigger_score` to `1..1000` (default `70`); when enabled, `base_url` and `model` are required. The API key is write-only over the control API and WebUI: `GET /v1/settings` returns only `api_key_set`, an empty `api_key` on update keeps the stored key, and `clear_api_key: true` removes it. The key is never returned to clients, logged, or written to audit records.
- `POST /v1/ai/test` requires the `admin` role, CSRF for browser peers, and uses the stored AI configuration to send one bounded chat completion request with a fixed prompt. It records an `ai.test` audit entry containing the outcome, model, and latency — plus `error_code` and a bounded `error_detail` when the attempt fails — returns a bounded reply preview with latency, and reports stable codes. `ai_disabled` (409) means the section is disabled; failure codes are `ai_endpoint_unreachable`, `ai_endpoint_timeout`, `ai_endpoint_unauthorized`, `ai_endpoint_not_found`, `ai_endpoint_rejected`, `ai_endpoint_rate_limited`, `ai_endpoint_error`, `ai_endpoint_invalid_response`, and `ai_invalid_configuration`, returned as `502` with a bounded, key-redacted detail taken from the upstream error message when the endpoint supplied one (`ai_request_failed` remains the fallback). The diagnostic detail never contains the API key, which is replaced with `[redacted]`, and upstream text is capped at 240 characters. The route never mutates firewall state, policy, or the stored configuration; the AI integration has no policy, mitigation, or enforcement authority. The WebUI System view lets administrators edit the AI URL, key, model, timeout, token bound, and trigger score freely and run the saved connection test, showing the failure code and detail when it fails.
- When the AI integration is enabled, a decision whose weighted `score` is at least `ai.trigger_score` (default `70`, matching the example recommendation score) and whose action is not `allow` receives advisory AI guidance asynchronously. A bounded queue (`64`) and the configured `policy.cooldown` (default `5m`) per client address bound outbound requests; when the queue is full or capacity is reached the decision is annotated as `failed`/`skipped` instead of blocking ingestion. The prompt contains only the policy ID/version, source ID, vhost, scope, action, score, reason code, explanation, and signal evidence — never client or peer addresses, raw log lines, query strings, headers, cookies, credentials, or the API key. Recent decisions expose `ai_advice_status` (`pending`, `ready`, `failed`, `skipped`), a bounded `ai_advice` (at most 600 characters), and `ai_advice_error_code` (`ai_advice_queue_full`, `ai_advice_cooldown`, `ai_advice_capacity`, `ai_invalid_configuration`, or an `ai_endpoint_*`/`ai_endpoint_invalid_response` code). Advice is informational only and is not persisted to SQLite; it never changes the decision action, policy, mode, bans, allowlists, authorization, or firewall state. The decision explorer renders it escaped with an explicit advisory-only note.

### M2 policy document

M2 policy files are one strict YAML document. The top-level document contains `id`, positive `version`, `limits.max_tracked_keys`, `limits.max_events_per_key`, `limits.max_paths`, default `rules`, and optional lower-case `vhosts` overrides. Each rule declares a `host` or `vhost` scope, a window between one second and one hour, one or more supported signals, and `observe_score`, `recommendation_score`, and `require_multiple_signals` decision settings. Count signal thresholds and weights are positive; status-ratio thresholds are greater than zero and no more than one; only 401, 403, 404, and 429 ratio signals are accepted. Existing policy files with unknown YAML fields or invalid bounds are rejected before daemon start.

M2 decision actions are `allow`, `observe`, and `recommend_block`. `recommend_block` is informational in `observe` and `manual`; in `enforce`, only eligible direct-source recommendations may enter automatic mitigation. Each decision includes policy ID/version, normalized client and optional peer address, source, vhost, scope, score, stable reason code, explanation, contributing signals with observed value, threshold, window, and weight, and durable automatic eligibility/enforcement metadata. It contains no raw log line, query string, cookie, authorization field, request body, or connection identifier.

## 7. CLI command design

Proposed command grammar:

```text
nginx-guard version
nginx-guard status
nginx-guard doctor
nginx-guard config validate [--file PATH]
nginx-guard config show [--effective]
nginx-guard sources list
nginx-guard sources status
nginx-guard events tail [--source ID] [--limit N]
nginx-guard detections list [--since DURATION] [--source-ip IP]
nginx-guard policy list
nginx-guard policy test --file POLICY --input EVENTS.jsonl
nginx-guard policy calibrate --policy POLICY --input EVENTS.jsonl --traffic-classification benign|mixed|unknown
nginx-guard policy mode show
nginx-guard policy mode set observe|manual|enforce
nginx-guard block list [--active|--expired]
nginx-guard block add IP_OR_CIDR --duration DURATION --reason TEXT
nginx-guard block remove IP_OR_CIDR [--reason TEXT]
nginx-guard allow list
nginx-guard allow add IP_OR_CIDR --reason TEXT
nginx-guard allow remove IP_OR_CIDR --reason TEXT
nginx-guard firewall status
nginx-guard firewall plan
nginx-guard firewall provision --fingerprint FINGERPRINT --yes
nginx-guard firewall authorize
nginx-guard firewall emergency-disable --yes
nginx-guard audit list [--since DURATION]
nginx-guard user bootstrap --username USER --password-stdin
nginx-guard user create --username USER --role admin|operator|viewer
nginx-guard user list
nginx-guard user disable USER
nginx-guard user password-reset USER --password-stdin
nginx-guard update status [--output text|json]
nginx-guard update check [--output text|json]
nginx-guard update download [--output text|json]
nginx-guard update apply --yes [--output text|json]
nginx-guard update rollback --yes [--output text|json]
```

CLI requirements:

- Read-only commands should work without `CAP_NET_ADMIN` when the daemon is available.
- The daemon alone performs firewall writes.
- `block add` requires a duration; M4 permits only normalized host addresses (`/32`/`/128`), not wider block CIDRs.
- Commands must show normalized IP/CIDR, expiry, reason, source, and enforcement status.
- JSON output (`--output json`) should be supported for automation.
- Destructive or broad CIDR actions must require explicit confirmation unless `--yes` is supplied in a non-interactive workflow.

## 8. Configuration contract

Authoritative configuration: the SQLite `runtime_configuration` row (migration `0008_runtime_configuration`). The legacy YAML document below is a one-time import/bootstrap file, deprecated for removal in the next release; `nginx-guard config validate --file` validates that import file.

Illustrative shape (not a frozen schema):

```yaml
version: 1

runtime:
  socket: /run/nginx-guard/daemon.sock
  database: /var/lib/nginx-guard/guard.db
  log_level: info
  mode: observe

sources:
  - id: nginx-main
    type: file
    path: /var/log/nginx/nginx-guard.json
    format: nginx_guard_json
    topology: direct
    enabled: true
    default_vhost: example.test

ingestion:
  queue_capacity: 4096
  max_record_bytes: 65536
  poll_interval: 250ms
  recent_events: 512

network:
  protected_cidrs:
    - 127.0.0.0/8
    - ::1/128
    - 192.0.2.10/32 # replace with an actual management address
  trusted_proxies: []
  enforce_client_ip_only_when_peer_matches: true

aggregation:
  window: 60s
  cleanup_interval: 10s
  max_tracked_sources: 100000
  max_events_per_source_window: 10000

policy:
  default_action: observe
  minimum_ban_duration: 1m
  default_ban_duration: 10m
  maximum_ban_duration: 24h
  maximum_active_bans: 50000
  cooldown: 5m
  automatic_queue_capacity: 256
  automatic_batch_size: 32
  rules_file: /etc/nginx-guard/policies.d/web-abuse-default.yaml
  recent_decisions: 512

nftables:
  enabled: true
  family: inet
  table: nginx_guard
  chain: input
  hook: input
  priority: -10
  integration: managed_base_chain
  ipv4_set: blocked_v4
  ipv6_set: blocked_v6

metrics:
  enabled: true
  listen: 127.0.0.1:9817

update:
  enabled: false
  manifest_url: https://releases.example.test/nginx-guard/release.json
  channel: stable
  pinned_version: ""
  staging_dir: /var/lib/nginx-guard/updates
  max_bundle_bytes: 268435456
  check_interval: 6h
  public_key: "" # base64 Ed25519 release public key
  allow_prerelease: false

ai:
  enabled: false
  base_url: https://api.openai.com/v1
  api_key: "" # write-only over the control API and WebUI
  model: gpt-4o-mini
  timeout: 30s
  max_tokens: 512
  trigger_score: 70
```

The example management CIDR is documentation-only and must be replaced. A production config validator should warn if no management network is protected. The selected hook, priority, and topology must be verified against the host's actual firewall before apply.

## 9. Detection policy example and recommended settings

The policy document accepted by `policy.LoadFile`, `policy.Document.Validate()`, and the WebUI/API `policy` settings section is:

```yaml
id: web-abuse-default
version: 1

limits:
  max_tracked_keys: 100000
  max_events_per_key: 10000
  max_paths: 256

rules:
  scope: host
  window: 60s
  signals:
    request_rate:
      threshold: 180
      weight: 30
    status_ratios:
      - status: 401
        threshold: 0.50
        weight: 25
      - status: 403
        threshold: 0.50
        weight: 25
      - status: 404
        threshold: 0.50
        weight: 25
      - status: 429
        threshold: 0.25
        weight: 10
    path_diversity:
      threshold: 25
      weight: 25
  decision:
    observe_score: 25
    recommendation_score: 70
    require_multiple_signals: true
```

Optional per-vhost overrides use an independent vhost aggregation key under `vhosts`. The same document can be edited from the WebUI System view ("Detection policy" fieldset) or `POST /v1/settings`; the daemon stores it inline as `policy.rules` in `runtime_configuration` and applies it after a restart.

### Recommended starting profiles

These values are starting points only. Calibrate them against observe-mode traffic (`nginx-guard policy calibrate`) before enabling automatic enforcement. With `require_multiple_signals: true` and `recommendation_score: 70`, a single signal remains `observe`; a `recommend_block` requires at least two contributing signals whose weights sum to 70 or more.

#### Bot / crawler mitigation (recommended)

Goal: catch aggressive crawlers and scanners that request many distinct paths and produce 404/401/403 noise, without blocking a polite crawler that reads a few pages.

```yaml
scope: host
window: 60s
signals:
  request_rate: {threshold: 120, weight: 35}
  path_diversity: {threshold: 30, weight: 25}
  status_ratios:
    - {status: 404, threshold: 0.40, weight: 25}
    - {status: 401, threshold: 0.35, weight: 25}
    - {status: 403, threshold: 0.35, weight: 25}
    - {status: 429, threshold: 0.20, weight: 10}
decision:
  observe_score: 25
  recommendation_score: 70
  require_multiple_signals: true
```

`policy` configuration mitigation bounds: `minimum_ban_duration: 1m`, `default_ban_duration: 10m`, `maximum_ban_duration: 1h`, `cooldown: 5m`, `maximum_active_bans: 50000` (the WebUI exposes these as seconds).

Why: request rate + path diversity = 60 (observe only); request rate + 404 ratio = 60; path diversity + 404 ratio = 50; all three = 85 (`recommend_block`). A crawler that hits the rate threshold and sprays unique 404 paths is recommended for a 10-minute block, while a polite crawler that stays under 120 requests/min or reads a small path set stays in observe. To act earlier on known-bad crawlers, raise `request_rate.weight` to 45 (rate + path diversity = 70) or lower the thresholds after reviewing observe-mode data.

#### Credential stuffing / auth abuse

Use `request_rate` threshold `90` weight `25`, `path_diversity` threshold `20` weight `15`, `status_ratios` 401/403 threshold `0.30` weight `35`, and `method_bursts` `POST` threshold `40` weight `25`; keep `recommendation_score: 70` and `require_multiple_signals: true`. Auth ratio + POST burst = 60; adding request rate = 85 (`recommend_block`).

#### High-rate flood

Use `request_rate` threshold `60` weight `45`, `connection_burst` threshold `100` weight `25`, and `path_diversity` threshold `20` weight `15`; keep `recommendation_score: 70` and `require_multiple_signals: true`. Rate + connection burst = 70 (`recommend_block`); rate alone = 45 (`observe`).

These thresholds are examples only. They must be calibrated using observe-mode data from the target environment. Policy validation must reject unknown fields, invalid durations, negative thresholds, and rules that could ban protected addresses.

## 10. Non-functional requirements

### Performance

Initial design targets, to be validated by benchmark rather than assumed:

- Normal event ingestion should not block on firewall writes.
- The event queue must be bounded.
- Detection should be amortized over aggregated windows rather than performing a database write per request.
- Set updates should be batched.
- Event-to-decision latency target: under a few seconds under normal host load, depending on Nginx log flush configuration.
- Memory use must be bounded by configured source and window limits.

### Reliability

- Daemon restart must recover active desired blocks from SQLite.
- nftables restart or table loss must be detected and reconciled.
- Log rotation must not require daemon restart.
- Database errors must prevent new automatic enforcement until the state is safe.
- A queue overflow must be observable and must not cause unbounded memory growth.

### Security

- Privileged operations are daemon-only.
- Local control API is Unix-socket-only in v1.
- Input log values are untrusted.
- No shell interpolation of IPs, CIDRs, paths, or reasons.
- Firewall rules are produced from typed application data, not operator-supplied expressions.
- Secrets and query strings are excluded from default event storage.
- Every policy-mode change and manual firewall operation is audited.
- Browser passwords, opaque session tokens, and CSRF values are never logged or persisted in plaintext.
- The WebUI bridge bounds direct-peer login attempts, request bodies, response bodies, and its in-memory peer-attempt map.

### Compatibility

- Linux only.
- nftables must be installed and active.
- IPv4 and IPv6 behavior must be feature-detected.
- First supported deployment is native Nginx on the host, traffic entering the host input hook.
- Distribution and kernel support matrix is finalized during prototype validation.

## 11. Safety invariants

The implementation must enforce these invariants:

1. Fresh install starts in `observe` mode.
2. No automatic block for a source configured as `proxied` or `observe_only`.
3. No automatic ban for an allowlisted / protected address.
4. M4 manual blocks are exact host addresses only; no broader prefix reaches the owned exact-address timeout sets.
5. No unbounded ban duration or active set size.
6. No global `flush ruleset` operation.
7. No deletion of unowned nftables objects.
8. Firewall failure never gets reported as a successful block.
9. The operator can inspect the exact intended firewall plan before apply.
10. A request log's client IP is not assumed to be the kernel-visible packet source without topology validation.
11. M4 provisioning and emergency disable require a reviewed exact plan fingerprint, explicit authorization, a fresh verified structural signature, and an audit record.
12. `runtime.control_uids` and `runtime.web_uids` must be distinct; WebUI forwarding additionally requires server-side session, CSRF, and role validation.
13. Automatic enforcement uses only enabled `direct` sources with a validated client/peer mapping, multiple independent signals, bounded duration/queue/capacity, and a verified authorized owned firewall foundation.
14. Threat-intelligence presence is never a standalone automatic-ban criterion and never authorizes a firewall mutation.

## 12. Acceptance criteria for v1

- Can read at least two configured Nginx JSON access-log sources concurrently.
- Handles file rotation, malformed JSON, missing optional fields, `-` placeholders, and oversized lines.
- Correctly parses IPv4 and IPv6 and canonicalizes addresses.
- Can replay an event fixture and produce deterministic detection decisions.
- Fresh install remains observe-only and does not change nftables.
- Can manually add and remove temporary IPv4 and IPv6 blocks.
- Can apply and expire set elements without creating one firewall rule per address.
- Can restart daemon and restore active blocks from SQLite.
- Can inspect nftables drift without deleting unknown resources.
- Can refuse automatic enforcement when Nginx is behind an unconfigured proxy.
- Can show an auditable reason for each decision and block.
- Can run integration tests in a disposable network namespace or VM.
- CLI status and diagnostics remain useful when enforcement is degraded.
- WebUI is available with authenticated sessions and all three roles.
- Dashboard, decision explorer, block / allowlist workflows, and policy / mode views work through the versioned HTTP API.
- The WebUI process runs without `CAP_NET_ADMIN` and cannot access the database or nftables directly.
- Browser state-changing actions are protected by CSRF controls and are recorded in the audit log.

## 13. Risks and unresolved product questions

- What distributions and minimum kernel versions must be supported?
- Is Nginx always directly exposed, or are CDN / proxy deployments common?
- Is the main goal protection from abusive HTTP clients, scanners, credential stuffing, or volumetric traffic? The control strategy differs.
- Is a per-vhost policy required, or should a host-level ban affect every vhost?
- Should local Nginx rate-limit signals be imported, or should the product simply observe the final status codes?
- What is the expected peak requests per second and number of distinct source IPs?
- Should persistent manual blocks survive reboot? Proposed answer: yes, via SQLite reconciliation.
- Should auto-blocks survive reboot? Proposed answer: only while their expiry has not passed.
- Which frontend framework should be used for the v1 WebUI? Keep this choice independent of the Go backend and HTTP API.
- Should v1 use SSE or bounded polling for live dashboard updates? Prefer SSE if operational simplicity and reconnect behavior are validated.

## 14. References

- [NGINX access log module](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- [Linux nftables netlink specification](https://docs.kernel.org/netlink/specs/nftables.html)
- [Go nftables package](https://pkg.go.dev/github.com/google/nftables)

## 15. Release manifest schema

A release is described by a signed JSON manifest (`release.json`) and a detached Ed25519 signature (`release.json.sig`). The manifest is the signed payload; the signature is over the canonical manifest bytes with the `signature` field omitted.

```json
{
  "schema_version": 1,
  "version": "v1.2.3",
  "commit": "0123456789abcdef",
  "build_date": "2026-12-13T00:00:00Z",
  "channel": "stable",
  "min_schema_version": 1,
  "max_schema_version": 5,
  "arch": "linux/amd64",
  "artifacts": [
    {"name": "bin/nginx-guard", "sha256": "…", "size": 1024}
  ],
  "signature": "base64-ed25519-signature"
}
```

- `schema_version` must be `1`.
- `version` is a semantic version; `channel` is `stable` or `prerelease`.
- `min_schema_version`/`max_schema_version` bound the compatible database schema.
- `arch` is the target architecture (for example `linux/amd64`).
- `artifacts[]` lists every file in the bundle with its SHA-256 and size. Names are safe relative paths; absolute paths, `..`, and duplicates are rejected.
- `signature` is a base64 Ed25519 signature over the canonical manifest bytes (the manifest with `signature` omitted). Artifacts are sorted by name before encoding so the canonical bytes are deterministic.

`release.json` includes the `signature` field and `release.json.sig` holds the same detached signature. A verifier rejects a bundle when the two signatures differ, when the signature does not verify against the pinned public key, when an artifact checksum or size does not match, or when the bundle layout is not the expected allowlisted set. The manifest and signature are excluded from the artifact list so the manifest never describes itself.

The daemon pins the release public key in `update.public_key`. Key rotation uses a transition window: publish a manifest signed by the new key, distribute the new public key, then retire the old key. The private key never enters the repository; it is held only in CI secrets.
## 16. Update state machine and configuration

The update lifecycle is a single durable state machine:

```text
disabled -> idle -> checking -> available -> downloading -> staged -> applying -> applied
                    |                          ^
                    +-> fetching -> building --+
                                                                          |
                                                                          +-> failed -> rolled_back
```

- `disabled`: the feature is off (`update.enabled: false`).
- `idle`: enabled and waiting for the next check.
- `checking`: a manifest check is in flight.
- `available`: a newer compatible release is available.
- `fetching`: a source build is fetching the configured repository and branch.
- `building`: a source build is building and packaging the release.
- `downloading`: a verified bundle is being downloaded and staged.
- `staged`: a verified bundle is staged and ready to apply.
- `applying`: an admin-confirmed apply is in progress.
- `applied`: the new version is running and ready.
- `failed`: the apply failed; the previous version is restored.
- `rolled_back`: an admin-confirmed rollback restored the previous version.

The `update:` configuration section is opt-in and disabled by default:

```yaml
update:
  enabled: false
  manifest_url: https://releases.example.test/nginx-guard/release.json
  channel: stable
  pinned_version: ""
  staging_dir: /var/lib/nginx-guard/updates
  max_bundle_bytes: 268435456
  max_manifest_bytes: 1048576
  check_interval: 6h
  public_key: "" # base64 Ed25519 release public key
  allow_prerelease: false
  source_build:
    enabled: false
    repository_url: https://github.com/blackhiden/Nginx-Guard.git
    branch: main
    build_timeout: 30m
```

Validation rejects `enabled: true` without an HTTPS (or absolute local) manifest source and a base64 Ed25519 public key, a non-absolute staging directory, a non-positive or oversized bundle bound, a non-positive or oversized manifest response bound, a check interval outside `1m..24h`, and an unsupported channel. When `update.source_build.enabled` is true, the manifest source and public key may be omitted (source-only mode); when either is present, both are validated. Source build validation requires an HTTPS repository URL without embedded credentials, a safe branch name, and a build timeout between `1m` and `2h`. The durable `update_state` row and append-only `update_history` table are defined in `docs/SCHEMA.md`; migration `0007_update_source_build` expands the state constraint with `fetching` and `building`.

Staging is atomic and bounded. The daemon streams the bundle archive to a temporary file under `update.staging_dir`, bounded by `update.max_bundle_bytes`, validates the archive layout, extracts it into a temporary versioned directory, verifies every extracted file against the manifest artifacts, writes a `staged.json` marker containing the canonical manifest hash and artifact hashes, and renames the directory into `update.staging_dir/versions/<version>`. A failed download or verification removes all partial state, and concurrent staging is serialized. Staging never applies an update.

The daemon exposes the update lifecycle through the versioned control API. `GET /v1/update` returns the durable lifecycle state and is readable by any authenticated role. `POST /v1/update/check` runs the bounded manifest check, and `POST /v1/update/download` verifies and stages a bundle; both require the `admin` role through `PermissionManageUpdates`, record `update.check`/`update.download` audit entries and append-only `update_history` rows, and never return the manifest URL, staging path, or raw artifact bytes. `POST /v1/update/auto` runs the online update in the background, and `POST /v1/update/source` runs the opt-in fetch-and-build update in the background; both require the `admin` role, CSRF for browser peers, and `confirm: true`, and return the initial durable state. `GET /v1/update` includes a bounded `progress` object (`stage`, `percent`, `message`, `updated_at`) derived from the durable state or the active source build, plus `online_available` and `source_build_available` flags. The routes are part of the WebUI forwarding allowlist. The daemon reuses the `internal/update` `Checker`, `Stager`, `SourceBuilder`, `Manifest`, and `UpdateRepository` primitives and never applies an update.

The CLI exposes the same lifecycle through `nginx-guard update status|check|download|apply|rollback [--socket PATH] [--output text|json]`. `status` reads `GET /v1/update`; `check` calls `POST /v1/update/check`; `download` reads the release bundle from standard input and calls `POST /v1/update/download`; `apply --yes` calls `POST /v1/update/apply` with `confirm: true`; and `rollback --yes` calls `POST /v1/update/rollback` with `confirm: true`. The commands print the current version, channel, availability, staged version, and last error, never print the manifest URL or staging path, and never execute an apply or rollback themselves; the daemon authorizes the operation and the root-owned helper performs it.

The WebUI exposes the same lifecycle through a dedicated `update` route. It shows the current version, staged version, channel, last check, last result, availability detail, and bounded durable history. Administrators can choose between the online update (signed bundle download) and the opt-in fetch-and-build update, check the manifest, stage a selected release bundle, apply the staged release, and roll back the installed version; each action requires explicit confirmation and is authorized and audited by the daemon. Non-admins see a read-only status. The WebUI forwards `GET /v1/update`, `POST /v1/update/check`, `POST /v1/update/download`, `POST /v1/update/apply`, `POST /v1/update/rollback`, `POST /v1/update/auto`, and `POST /v1/update/source` through the existing authenticated bridge. The bundle upload is streamed to the daemon as `application/octet-stream` with the browser session and CSRF headers; the WebUI process never buffers the bundle, never gains root or `CAP_NET_ADMIN`, and never applies or rolls back an update itself.

The WebUI renders every durable lifecycle state (`checking`, `fetching`, `building`, `downloading`, `staged`, `applying`, `applied`, `failed`, `rolled_back`) with a state banner and a bounded progress bar. While an update is in flight it polls `GET /v1/update` on a bounded interval and stops when the state settles; a poll failure during an in-flight state keeps the last known state and shows a waiting notice instead of a hard error, so a daemon restart during apply never shows a stale success. Apply, check, stage, and rollback controls are disabled while an update is in flight. `GET /v1/update` includes a stable, non-sensitive `last_error_code` derived from the durable last error, and the daemon sanitizes `last_error` before it leaves the daemon so no staging or install path reaches the browser. A failed apply shows the restored version and the durable rollback result in the history.

On daemon start, the daemon reads the bounded `update.staging_dir/result.json` written by the privileged helper and records the outcome. A result with state `applied`, `failed`, or `rolled_back` is recorded as one append-only `update_history` row and one `update.result` audit record, and `update_state` is updated with the current version and last result. The recording is atomic and idempotent: the history ID is a stable hash of the result content, so a restart cannot duplicate the history or audit rows. The daemon removes the result file after recording and quarantines a malformed file as `result.json.invalid`. The result file never contains the manifest URL, staging path, or artifact bytes, and the audit record stores only the version, state, and detail. `GET /v1/update` includes a bounded `history` list (newest first) so operators can review the durable lifecycle without a separate route.

### Authorization marker

The daemon writes a bounded JSON authorization marker to `update.staging_dir/authorization.json` after an admin-confirmed apply or rollback request. The marker is the only input the root helper trusts:

```json
{
  "schema_version": 1,
  "operation": "apply",
  "version": "v1.2.3",
  "manifest_hash": "64-lowercase-hex",
  "nonce": "opaque-random-value",
  "issued_at": "2026-12-13T00:00:00Z",
  "actor": "admin"
}
```

- `schema_version` must be `1`; `operation` is `apply` or `rollback`.
- `version` is the target semantic version; `manifest_hash` is the canonical manifest hash recorded in `staged.json`. For `operation: rollback`, `version` is the currently installed version being rolled back from and `manifest_hash` is that version's staged bundle hash; the helper restores the immediately previous versioned install and never accepts a filesystem path from the daemon.
- `nonce` is a bounded opaque value; `issued_at` is RFC3339; `actor` is the requesting administrator.
- The helper rejects unknown fields, a stale marker (older than 15 minutes by default), a future-dated marker (beyond one minute of clock skew), a version or hash that does not match the staged bundle, a manifest signature that does not verify against the pinned public key, an artifact checksum mismatch, and any unexpected staged file.
- The helper reads the pinned Ed25519 release public key from the fixed root-owned `/etc/nginx-guard/update-public-key`. It never accepts an arbitrary key path, command, or shell fragment.
- The helper validates the pinned key file: it must be a regular file, must not be group- or world-writable, and, when the helper runs as root, must be owned by root. After copying the verified bundle into the versioned layout, the helper re-verifies the installed binaries, WebUI assets, and systemd units against the signed manifest before flipping the `current` symlinks and running `systemctl daemon-reload`, closing the TOCTOU window between the initial verification and the copy from the daemon-writable staging directory.
- UPD-030 implements the marker schema and the helper verification gate. UPD-031 implements the apply procedure: after re-verification the helper stops the WebUI then the daemon, backs up the SQLite database and its sidecars into `/var/backups/nginx-guard/<timestamp>/`, installs the verified bundle into `versions/<version>`, atomically flips the `current` symlinks, installs changed units, runs `systemctl daemon-reload`, starts the daemon, polls `/readyz` with a bounded timeout, then starts the WebUI. A failed readiness check restores the previous version, restarts both services, and writes a bounded `result.json`; applying the already-current version is a no-op. The helper never opens SQLite, never invokes a shell, and never flushes firewall state. UPD-032 implements the daemon apply authorization route and marker writer: `POST /v1/update/apply` requires `admin`, CSRF for browser peers, and an explicit `confirm: true` body; the daemon re-verifies the staged bundle, writes the bounded marker atomically, records `update.apply` audit and history, and moves the durable state to `applying`. UPD-034 implements admin rollback and bounded retention: `POST /v1/update/rollback` requires `admin`, CSRF for browser peers, and `confirm: true`; the daemon requires durable state `applied`, re-verifies the staged bundle for the currently installed version, writes a bounded `operation: rollback` marker, records `update.rollback` audit and history, and moves the durable state to `applying`. The helper's `Applier.Rollback` restores the immediately previous versioned install, backs up the database, flips the `current` symlinks, restarts the daemon, waits for readiness, then starts the WebUI; a failed readiness check restores the version it rolled back from. `Applier.pruneVersions` retains the current and one previous version under the binary, asset, and staging roots and removes older safe version directories, bounded to 16 removals per root. `nginx-guard update rollback --yes` is the typed CLI client. Migrations remain forward-only; rollback restores binaries only.
