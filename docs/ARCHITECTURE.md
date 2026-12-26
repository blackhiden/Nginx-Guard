# nginx-guard Architecture

**Status:** Brainstorm / proposed architecture  
**Working name:** `nginx-guard`  
**Primary implementation language:** Go  
**Target:** Linux hosts running Nginx and nftables  
**Interfaces:** CLI and WebUI delivered together in v1  
**Control plane:** Local daemon API over a Unix domain socket; unprivileged HTTP/WebUI process

## 1. Purpose

`nginx-guard` is a host-level traffic observation and mitigation agent. It consumes structured Nginx request events, identifies suspicious source behavior, evaluates configurable policies, and applies temporary or manual IP/CIDR blocks through nftables.

It is not an HTTP proxy, a WAF, an IDS sensor for arbitrary network protocols, or a replacement for Nginx's native rate limiting. Nginx understands HTTP semantics; nftables enforces network-layer decisions. The agent connects those two layers.

### Core design principles

1. **Observe before enforce.** Initial installation must not create automatic bans.
2. **Near-real-time, not inline.** A request is normally logged after Nginx has processed it. Detection can block subsequent packets, not retroactively reject the triggering request.
3. **Fail safe.** Agent failure must not flush the host firewall or make unrelated traffic unavailable.
4. **Own only what the application creates.** Never flush the global ruleset, an administrator's table, or another firewall manager's chains.
5. **Make every automatic decision explainable.** Store the policy, signals, score, and resulting action.
6. **Keep policy separate from enforcement.** Detection logic must not generate arbitrary nftables expressions.
7. **One application core, multiple clients.** CLI and WebUI use the same application services through versioned APIs; neither contains policy or firewall logic.
8. **Minimize retained request data.** Do not collect cookies, authorization headers, request bodies, or query strings by default.

## 2. Scope and boundaries

### In scope for the initial product

- Read JSON-formatted Nginx access logs.
- Handle multiple log files and virtual hosts.
- Normalize IPv4 and IPv6 addresses.
- Maintain short-lived bounded per-address rolling windows with host and vhost scope.
- Evaluate configurable detection policies.
- Support observe-only, manual enforcement, and automatic enforcement modes.
- Manage temporary blocks and persistent allowlists.
- Add and remove elements from dedicated nftables sets.
- Reconcile daemon state with the managed nftables resources.
- Expose status, decisions, blocks, configuration validation, and diagnostics through the CLI.
- Persist policy snapshots, bans, decisions, and audit events in SQLite.
- Export operational metrics for monitoring.
- Provide a WebUI in the first release for live status, event and decision visibility, block / allowlist management, policy visibility, and controlled operator actions.
- Provide authenticated users, role-based authorization, browser sessions, and audited WebUI operations.
- Optionally enrich bounded decisions with expiring, provenance-bearing threat-intelligence indicators loaded from a daemon-readable local JSONL file.

### Explicitly out of scope for v1

- Inspecting HTTP request bodies or TLS payloads.
- Replacing ModSecurity, Coraza, CrowdSec, Fail2ban, or Nginx rate limiting.
- Blocking by URL, header, user-agent, cookie, or HTTP method directly in nftables. Those are detection signals; nftables ultimately blocks an IP or network.
- Automatically updating Cloudflare, AWS WAF, or other CDN/firewall APIs.
- Container-network / Kubernetes enforcement. The first target is Nginx traffic delivered to the host's `input` hook.
- Multi-host central management.
- Advanced visual analytics beyond the operational dashboards and filters defined in `SPECIFICATION.md`.

## 3. Language and implementation decision

### Decision: Go

Go is the recommended choice for the daemon, CLI, and WebUI backend. The system is primarily an event-processing and control-plane service: file tailing, bounded queues, rolling counters, policy evaluation, SQLite persistence, metrics, Unix-socket and HTTP APIs, authentication, and netlink operations. Go offers a compact implementation model for this type of Linux service. The frontend remains a separate static client of the versioned HTTP API; its framework can be selected without changing the backend boundaries.

The `github.com/google/nftables` package provides a pure-Go netlink client, batched command submission, set operations, and timeout-aware set elements. Its documentation also warns that the package is early-stage and not an official Google product. Therefore:

- Hide the library behind an internal `Firewall` interface.
- Pin and review the dependency version.
- Test create, update, delete, timeout, IPv4, IPv6, restart, and drift-recovery behavior in disposable network namespaces or VMs.
- Do not expose library data types outside the nftables adapter.
- Keep a diagnostic path using the `nft` executable for inspection and test comparison.

Rust remains a valid alternative if the project later requires a Rust-only stack or has a strong preference for compile-time memory guarantees. Current Rust options include a JSON API abstraction (`nftables` crate) and lower-level netlink implementations such as `rustables`; their API, dependency, and licensing trade-offs should be re-evaluated before choosing them. Do not mix languages in v1 merely to gain a small performance advantage: the kernel performs the packet filtering, while userspace mainly processes events and updates sets.

## 4. High-level architecture

```mermaid
flowchart TD
    N[Nginx workers] --> L[JSON access log]
    L --> T[File tailer]
    T --> P[Parser and normalizer]
    P --> Q[Bounded event queue]
    Q --> A[Bounded scope aggregator]
    A --> D[Detection engine]
    D --> E[Policy evaluator]
    E --> B[Ban manager]
    B --> R[Firewall reconciler]
    R --> F[nftables managed table and sets]
    B --> DB[(SQLite state and audit)]
    E --> DB
    CLI[CLI] --> U[Unix socket API]
    U --> S[Application services]
    WEB[WebUI browser] --> HTTP[Unprivileged HTTP server]
    HTTP --> U
    S --> DB
    S --> B
    S --> R
    S --> M[Metrics and health]
```

### Main runtime components

| Component | Responsibility | Must not do |
|---|---|---|
| Nginx log source | Read configured access-log files | Change Nginx configuration automatically in v1 |
| Parser | Decode JSON and validate field types | Assume untrusted input is well-formed |
| Normalizer | Parse IPs, canonicalize fields, map vhost/source metadata | Trust arbitrary forwarded headers |
| Event queue | Bound memory and isolate ingestion from evaluation | Grow without limit under load |
| Aggregator | Maintain rolling counters by source and scope | Persist every raw request by default |
| Detector | Produce signals such as rate, status ratios, scan patterns | Directly change nftables |
| Policy evaluator | Turn signals into a decision and explanation | Generate firewall expressions |
| Ban manager | Apply exemptions, duration caps, deduplication, and state transitions | Block protected networks |
| Firewall adapter | Apply only approved set element changes | Flush unrelated firewall resources |
| Reconciler | Compare desired state with managed kernel state | Delete unknown tables, chains, or sets |
| Control API | Serve versioned local operations over the Unix socket | Accept raw firewall expressions or arbitrary shell commands |
| Web server | Serve static UI and authenticated HTTP API; proxy application calls to the daemon socket | Access SQLite or nftables directly; hold `CAP_NET_ADMIN` |
| CLI | Present operator commands and results through the local API | Require `CAP_NET_ADMIN` itself |
| Threat-intelligence store | Atomically reload a bounded local indicator snapshot and provide expiry/provenance matches | Fetch remote feeds, persist raw indicators, alter policy scores, or authorize enforcement |

## 5. Nginx event ingestion

### Recommended initial integration

Use a dedicated JSON access log. Nginx's `log_format` supports JSON escaping, and access-log buffering supports a configurable `flush` interval. A low flush interval reduces detection delay but increases log writes. An initial target of approximately one second is a tunable starting point, not a hard real-time guarantee.

Example configuration (adapt paths, permissions, and variables to the installed Nginx build):

```nginx
http {
    log_format nginx_guard escape=json
        '{'
          '"time":"$time_iso8601",'
          '"client_ip":"$remote_addr",'
          '"peer_ip":"$realip_remote_addr",'
          '"server_name":"$server_name",'
          '"host":"$host",'
          '"method":"$request_method",'
          '"uri":"$uri",'
          '"status":$status,'
          '"request_length":$request_length,'
          '"bytes_sent":$bytes_sent,'
          '"request_time":"$request_time",'
          '"upstream_status":"$upstream_status",'
          '"connection":"$connection",'
          '"connection_requests":"$connection_requests"'
        '}';

    server {
        access_log /var/log/nginx/nginx-guard.json nginx_guard
                   buffer=32k flush=1s;
    }
}
```

Notes:

- `$uri` is used instead of `$request_uri` to avoid recording query strings by default. Query strings often contain tokens or personal data.
- `$request_time` and upstream-related values are strings because Nginx may emit `-` or multiple values.
- `$remote_addr` is the normalized client address when the real-IP module is configured. `$realip_remote_addr` can retain the original peer address when real-IP rewriting is in use. The parser must accept `-` for unavailable fields.
- Do not add cookies, `Authorization`, request bodies, or arbitrary headers to this log.
- File permissions must allow the dedicated agent account to read the file without granting it write access to Nginx configuration or logs.
- Validate the final format with `nginx -t` and sample log records before enabling the source.

### Source interface

The initial source is a file tailer. Design the source abstraction so that syslog, journald, a Unix datagram socket, or a future Nginx module can be added without changing detection logic.

File tailer requirements:

- Track file identity and offset, not only filename.
- Support rename-based rotation and reopen behavior.
- Detect truncation / `copytruncate` and recover safely.
- Preserve incomplete trailing lines until the next read.
- Enforce a maximum line size.
- Use polling as a fallback if filesystem notifications are lost.
- Count malformed JSON, dropped events, read errors, and rotation events.
- Use a bounded channel and explicit backpressure policy.
- Never let a malformed line terminate the daemon.

### Trusting client addresses

This is a deployment gate, not a minor implementation detail.

- If Nginx is directly exposed to the client, `$remote_addr` normally corresponds to the source IP that reaches the host's input hook (subject to NAT).
- If Nginx is behind a CDN, load balancer, or reverse proxy, `$remote_addr` may be rewritten to the client IP while the kernel sees the proxy's IP.
- `X-Forwarded-For` and similar headers are attacker-controlled unless Nginx is configured to trust only known proxy addresses.
- If the host sees only a CDN/proxy source address, do not install automatic blocks for the logged client IP in the origin's nftables input chain. That will not block that client and risks blocking shared proxy infrastructure.
- In proxied deployments, enforcement belongs at the upstream edge/CDN/WAF, or at a network device that actually sees the client's source address. The origin agent should default to observe-only until the topology is verified.

## 6. Detection and policy pipeline

### Event pipeline

1. **Parse:** decode JSON and reject invalid or oversized records.
2. **Normalize:** parse IP addresses with `net/netip`, canonicalize IPv4-mapped IPv6, normalize hostnames, and classify missing values.
3. **Scope:** map the event to a configured Nginx source, vhost, listener, and enforcement zone.
4. **Exempt:** ignore explicitly trusted addresses, health checks, monitoring sources, and configured internal networks.
5. **Aggregate:** update bounded rolling windows keyed by normalized client IP in host or vhost policy scope.
6. **Detect:** calculate independent signals.
7. **Evaluate:** apply thresholds, confidence, suppression, and allowlist rules.
8. **Decide:** observe, allow, or request a temporary block.
9. **Enrich:** attach bounded, active threat-intelligence matches without changing the decision. When AI is enabled and a non-allow decision reaches `ai.trigger_score`, a bounded asynchronous worker requests advisory guidance from the configured OpenAI-compatible endpoint and attaches it to the in-memory recent decision; the guidance is informational only, excludes client/peer addresses and raw request data from its prompt, and never changes the decision, policy, mode, authorization, or firewall state.
10. **Persist:** store the decision and audit metadata. Advisory AI text is held only in the bounded recent-decision ring and is not written to SQLite.
11. **Enforce:** submit a bounded set update to nftables and record success or failure.

### Candidate detection signals

| Signal | Example use | Caution |
|---|---|---|
| Request rate | Detect unusually high requests per source in a rolling window | NAT gateways can aggregate many legitimate users |
| 401 / 403 ratio | Repeated authentication failures or forbidden-resource probing | Legitimate clients can have stale credentials |
| 404 rate and path diversity | Identify path scanning and enumeration | Broken links and crawlers can generate 404s |
| 429 frequency | Identify clients repeatedly exceeding Nginx limits | Prefer Nginx rate limiting for immediate control |
| Method anomalies | Unusual methods or method bursts | Method is a signal, not a standalone ban reason |
| Request size | Identify unusually large headers / request lines where logged | Nginx rejection may occur before a useful access event |
| Request duration | Detect abnormal behavior for investigation | Slow requests can be caused by the application or upstream |
| Connection reuse / burst | Identify request floods over keep-alive connections | Not sufficient as a sole ban condition |
| Sensitive path categories | Detect repeated probes of well-known admin or secret paths | Store path category, not query strings or full secret-bearing URLs |

Avoid automatic bans based on one 404, one 5xx response, a missing user-agent, or a single request. Server-side 5xx responses often indicate an application or upstream problem rather than hostile clients.

### Scoring model

Start with transparent weighted rules rather than opaque machine learning. Every signal should include:

- signal identifier;
- observed count / ratio;
- window duration;
- threshold;
- score contribution;
- policy identifier;
- reason displayed to the operator.

Example concept (values are illustrative and must be calibrated with real traffic):

```text
score = 0
if requests_per_minute exceeds threshold:       score += 30
if 401/403 ratio exceeds threshold:              score += 25
if 404 path diversity exceeds threshold:         score += 20
if repeated Nginx 429 responses:                 score += 10
if source is allowlisted or trusted proxy:       decision = ALLOW
if score >= observe_threshold:                   decision = LOG
if score >= ban_threshold and not exempt:        decision = TEMPORARY_BLOCK
```

A policy should support an observe threshold and a higher enforcement threshold. Repeated bans should have bounded escalation and a maximum duration. Add cooldown and deduplication to avoid writing the same block continuously.

### Policy modes

- `observe`: calculate and record decisions but never update nftables.
- `manual`: automatic detection creates recommendations; an operator explicitly blocks.
- `enforce`: approved policy rules can create temporary automatic blocks.

The default for a fresh installation is `observe`.

## 7. nftables enforcement design

### Dedicated resources

Use a dedicated `inet` table, provisionally named `nginx_guard`, and separate IPv4 / IPv6 sets. Do not modify the system's default `filter` table or flush the whole ruleset.

Conceptual ruleset:

```nft
 table inet nginx_guard {
     set allow_v4 {
         type ipv4_addr
         flags interval
     }

     set allow_v6 {
         type ipv6_addr
         flags interval
     }

     set blocked_v4 {
         type ipv4_addr
         flags timeout
         timeout 1h
     }

     set blocked_v6 {
         type ipv6_addr
         flags timeout
         timeout 1h
     }

     chain input {
         type filter hook input priority -10; policy accept;
         ip  saddr @allow_v4   accept
         ip  saddr @blocked_v4 drop
         ip6 saddr @allow_v6   accept
         ip6 saddr @blocked_v6 drop
     }
 }
```

This is a design sketch, not an installation-ready ruleset. The installer / doctor command must check kernel support, table ownership, hook availability, existing base chains, and priority conflicts. The priority is configurable and must be selected after inspecting the host's firewall. A `policy accept` in this dedicated chain does not make the host firewall globally permissive; other base chains and existing rules still apply.

### Enforcement rules

- Prefer timeout-aware set elements over generating one rule per IP.
- Use a dedicated base chain only when the operator approves the integration and the hook / priority is safe for the host.
- Offer a manual-jump integration mode for complex environments where the administrator wants to add the jump to an existing chain.
- Never remove objects the agent cannot prove it owns.
- Mark managed resources with stable names and comments / userdata where supported.
- Apply batches atomically through nftables netlink transactions.
- Keep the number of active elements bounded and configurable.
- Use exact host addresses (`/32` and `/128`) for automatic bans initially. Wider prefixes require manual action or an explicit advanced policy.
- Normalize IPv4-mapped IPv6 addresses before selecting the set.
- Keep IPv4 and IPv6 behavior symmetric and test both.
- Validate all addresses and CIDRs before persistence or enforcement.
- Exempt local management access, loopback, health checks, trusted proxies, and explicitly protected networks.

### Reconciliation and ownership

SQLite holds desired ban state and audit information. nftables is the live enforcement surface. At startup and periodically:

1. Inspect only the configured `inet nginx_guard` resources.
2. Verify their structural signature and ownership markers.
3. Compare active desired blocks with current set elements.
4. Add missing elements and remove only expired / revoked elements owned by the application.
5. Report unknown or modified objects as drift; do not silently destroy them.
6. If the table or chain is owned by another application, stop enforcement and report a conflict.

Batched set updates are required for burst handling. If a backend cannot guarantee a safe batch, it must fail rather than partially applying a plan without reporting the state.

### Failure behavior

- A daemon crash must not flush nftables.
- Existing timed set elements remain in the kernel until their timeout expires.
- On daemon restart, restore desired active blocks from SQLite and reconcile.
- If the database is unavailable, keep the existing kernel state, disable new automatic blocks, and raise a health error.
- If nftables is unavailable or permissions are insufficient, continue observing where safe but report enforcement as degraded.
- Uninstall must remove only verified `nginx_guard` resources after explicit confirmation.
- The M4 emergency-disable command may delete only the whole dedicated `inet nginx_guard` table after a fresh complete ownership check and exact plan authorization. It must not flush a general firewall table or remove a drifted/unowned resource.

## 8. Process and privilege model

Run one long-lived daemon. The CLI should not need `CAP_NET_ADMIN`; it sends requests to the daemon over a Unix domain socket. The daemon may expose a separate loopback-only operational listener for `/livez`, `/readyz`, and `/metrics`; this listener does not accept mutations.

Recommended deployment:

- Dedicated daemon account: `nginx-guard`; the Debian installer also creates locked `nginx-guard-cli` and `nginx-guard-web` accounts.
- Daemon access to read Nginx access logs through a read-only group.
- `CAP_NET_ADMIN` granted only to the daemon service, using systemd capability restrictions where practical.
- Unix socket under `/run/nginx-guard/daemon.sock` with restrictive ownership and mode `0660`; CLI and WebUI accounts receive group access but are independently checked by UID.
- Peer credential checks (`SO_PEERCRED` on Linux) in addition to filesystem permissions for privileged commands.
- Distinct configured UID allowlists: direct CLI mutations require the reserved CLI UID in `runtime.control_uids`; browser forwarding requires the WebUI UID in `runtime.web_uids`; the allowlists must not overlap.
- Configuration under `/etc/nginx-guard/` and state under `/var/lib/nginx-guard/`.
- The separate WebUI HTTP process defaults to `0.0.0.0:8080`, exposing plaintext HTTP on all IPv4 interfaces. Restrict the port to trusted networks. For remote administration through a TLS-terminating reverse proxy, bind the backend to loopback and block direct access to the WebUI port.
- Structured logs to journald / stderr.
- Install the daemon as `nginx-guard` with only `CAP_NET_ADMIN`; install the WebUI as a distinct `nginx-guard-web` identity with an empty capability bounding set. Use tmpfiles for `/run/nginx-guard`, `/var/lib/nginx-guard`, and `/etc/nginx-guard` with restrictive modes.

The exact systemd sandbox directives and capability set must be validated on target distributions. Avoid granting the CLI, WebUI process, Nginx worker, or log parser direct firewall capabilities.

## 9. Persistence and state

Use SQLite in WAL mode for small, durable control-plane state. It stores active / historical bans, decisions, policy snapshots, migration state, and audit events. It is not the raw access-log warehouse.

High-frequency rolling counters stay in memory in v1. Raw request events are not persisted by default. This reduces disk writes and privacy exposure. If long-term analytics becomes a requirement, add a dedicated event backend or an opt-in retention feature rather than silently turning SQLite into a high-volume log store.

The M7 threat-intelligence slice adds a separate in-memory store for an optional local JSONL feed. The daemon reads a complete regular file into a bounded immutable snapshot, validates each address/source/expiry, and swaps the snapshot only after the whole file succeeds. The previous snapshot remains available after a failed reload. Matches are copied into bounded decision explanations and transport DTOs, while the feed path and raw feed records stay out of API and logs. The feed is an observation aid, not a policy input with enforcement authority.

State model:

- SQLite stores the complete effective configuration (`runtime_configuration`, migration `0008_runtime_configuration`) including sources, topology, policies, protected CIDRs, nftables integration, logging, peer UIDs, and update settings. The detection policy document can be stored inline as `policy.rules` and edited through the WebUI/API; when present it takes precedence over `policy.rules_file` and is validated with the same `policy.Document.Validate()` rules.
- SQLite also stores policy versions / hashes, the effective operating mode, decisions, active ban records, and audit history.
- Legacy YAML under `/etc/nginx-guard/` is imported once into `runtime_configuration` on a fresh database, together with any pre-migration `runtime_settings` overrides. After import, SQLite is authoritative; later YAML edits are ignored except the bootstrap database path used to locate the database file in this release. YAML is deprecated for removal in the next release. The running daemon keeps its startup configuration until restarted.
- The optional OpenAI-compatible AI integration (`ai` section: base URL, model, timeout, token bound, trigger score, and API key) lives in the same stored configuration. The daemon calls the configured `/chat/completions` endpoint through a bounded standard-library client; the API key is write-only over the control API and WebUI and is never logged, returned, or audited. When enabled, a daemon-owned bounded queue and worker request advisory guidance for decisions whose weighted score reaches `ai.trigger_score` (default `70`), rate-limited by the configured `policy.cooldown` per client address; queue-full and cooldown outcomes annotate the decision as failed/skipped without blocking ingestion. The worker prompt contains sanitized decision metadata and signal evidence only — no client or peer address, raw log line, query string, header, cookie, credential, or API key — and the response is bounded display text (at most 600 characters) in the in-memory recent-decision ring. The AI integration has no policy, mitigation, or firewall authority, writes no SQLite state, and the WebUI process never contacts the AI endpoint itself.
- nftables sets are the live kernel enforcement representation.
- The daemon reconciler keeps SQLite desired state and nftables state aligned.

## 10. Control plane and WebUI (v1)

The CLI and WebUI are both part of the first release. They are clients of the same application services and must not implement detection, policy evaluation, ban-state transitions, or firewall operations independently.

The WebUI is developed incrementally alongside the daemon and CLI: establish the frontend foundation during M1, build read-only operational views during M2, integrate authentication and production APIs during M4, and complete operator workflows during M5. It is not a post-v1 enhancement.

### Process boundary

Run the privileged `nginx-guardd` daemon with only the capabilities required for nftables operations. It exposes a versioned JSON control API over a permission-restricted Unix domain socket. The CLI connects directly to that socket.

Run `nginx-guard-web` as a separate, unprivileged process. It serves the WebUI static assets, exposes a versioned HTTP API, authenticates browser sessions through the daemon's application services, and forwards authorized operations over the Unix socket. It must not open the SQLite database or interact with netlink / nftables directly. The daemon validates the web process peer credentials and the authenticated user / role for each operation.

This keeps the browser-facing attack surface outside the process that holds `CAP_NET_ADMIN`. The HTTP listener defaults to `0.0.0.0:8080` and serves plaintext HTTP on all IPv4 interfaces. Restrict this port to trusted networks. For remote administration through a TLS-terminating reverse proxy, configure `--listen 127.0.0.1:8080` and block direct access to the backend port; do not expose plaintext HTTP to an untrusted network.

### Foundation implementation status

The current M1 implementation includes the three documented Go entry points, strict YAML configuration validation, daemon lifecycle management, structured JSON logging, daemon-owned SQLite connection and migration infrastructure, structured Nginx JSON parsing, polling file tailers, bounded queueing, and a read-only `v1` Unix-socket API for status, sources, recent canonical events, and diagnostics. The CLI calls that local API for daemon state and validates configuration locally.

Each enabled file source has a polling tailer. It begins at the live end-of-file so startup does not replay an unbounded historical log; offline JSONL replay is the explicit historical-inspection path. The tailer identifies files by device and inode, preserves partial lines, detects rename rotation and truncation, bounds record size, reports temporary read failures, and continues until cancellation. Complete lines are offered to a fixed-capacity nonblocking queue. One parser worker normalizes accepted records into a bounded in-memory recent-event buffer. Queue drops, parser failures, reader failures, rotations, truncations, offsets, and last-event timestamps are exposed through source health. Raw access-log lines are never persisted or returned by the API.

`nginx-guard-web` serves static assets and an authenticated HTTP bridge. Its default listener is `0.0.0.0:8080`; use `--listen 127.0.0.1:8080` when the service should only accept local connections. It forwards a fixed allowlist of versioned contracts to the daemon's Unix socket; it neither opens SQLite nor imports or interacts with nftables. The bridge stores the opaque session in an `HttpOnly`, `SameSite=Strict` cookie and the independent CSRF value in a `SameSite=Strict` cookie. It validates request origin, JSON content type, request size, and a bounded direct-peer login-attempt window before forwarding. The daemon independently validates the WebUI peer UID, session, CSRF value, and role, so the WebUI cannot confer authority by hiding or exposing controls.

M5 adds fixed mode-preview, mode-transition, and audit forwarding routes to this bridge; they remain daemon-authorized and do not give the WebUI direct storage or firewall access.

The System view also exposes administrator-only runtime settings and a daemon restart control. `GET /v1/settings` returns the effective stored configuration view (`nftables_source` is `sqlite`) and whether a restart is required; `POST /v1/settings` validates changes against the complete stored SQLite configuration, preserves unrelated fields, saves the complete document in `runtime_configuration`, and records a bounded `settings.update` audit entry. The settings form includes a "Detection policy" fieldset for the default policy scope, window, count signals, status ratios, method bursts, decision thresholds, and mitigation bounds; the daemon preserves the policy ID, limits, and per-vhost overrides, increments the policy version only when rules change, and applies the policy after the next daemon start. `POST /v1/system/restart` records a `system.restart` audit entry and asks the daemon to exit cleanly; the packaged `nginx-guardd.service` uses `Restart=always` so systemd starts it again. The daemon never invokes `systemctl` or a shell, the WebUI never opens SQLite or writes the bootstrap YAML, and enabling `nftables.enabled` never enables automatic enforcement.

The System view also shows the typed firewall plan and, for administrators, a control that creates the owned `inet nginx_guard` foundation when the dedicated table is absent and preflight is ready; the daemon re-checks the exact plan fingerprint and never modifies existing nftables resources. The Updates view offers an "Update now" action that checks the manifest, downloads the bundle from the conventional location next to the manifest source, verifies and stages it, and authorizes the helper; manual bundle staging remains available.

The daemon restores a durable effective operating mode from SQLite; fresh state is `observe`, and YAML cannot implicitly enable `enforce`. M4's narrow typed mutation boundary remains the only firewall write path. M5 adds a bounded automatic decision queue and batch worker that is active only in explicitly transitioned `enforce` mode. Each automatic request rechecks direct topology, client/peer mapping, protected and allowlist ranges, signal count, cooldown, duplicate and active-cap bounds, plan authorization, and the complete structural signature. The adapter confirms kernel state before the durable automatic ban becomes active. A structural match is necessary but insufficient without explicit authorization. Automatic simulation uses the same eligibility checks but never persists or mutates. Periodic reconciliation persists bounded desired/observed/missing/unknown counts and marks drift/conflict as non-authorizing; rollback removes only active automatic elements through the typed mutator and records confirmed revocations.

M3 constructs one validated `inet nginx_guard` plan with separate bounded IPv4 and IPv6 timeout sets, exactly two family-guarded source-address set-lookup/drop rules, and either an `input` hook managed base chain or a regular manual-jump chain. M4 preserves the plan's `dry_run: true` and `mutation_allowed: false` fields: mutation is represented separately as typed host-address element changes. Wider block prefixes are refused because the owned M3 sets are not interval sets. `proxied` and `observe_only` sources remain ineligible; M4 requires an enabled `direct` source before a manual host block. The only destructive adapter operation is administrator-confirmed emergency disable, which deletes the dedicated table only after a fresh complete ownership check and never touches another table or calls `flush ruleset`.

M2 policy evaluation remains bounded and explainable: accepted canonical events enter an in-memory evaluator with bounded per-address windows, deterministic key eviction, weighted signals, and a fixed-capacity recent-decision ring. Each outcome is `allow`, `observe`, or `recommend_block`. In `observe` and `manual`, recommendations are informational; in explicitly transitioned `enforce`, eligible recommendations enter the bounded automatic mitigation queue. M4/M5 persist bounded explanations, immutable policy snapshots, eligibility, and confirmed enforcement results without making ingestion wait for SQLite. Raw log lines, query strings, credentials, and connection identifiers are not retained.

The control API exposes read-only `GET /v1/policy` and bounded/filter-validated `GET /v1/decisions`, plus authenticated mode preview/transition, audit, automatic-plan, cached reconciliation, administrator fresh-reconcile, and automatic rollback routes. The offline `policy test` CLI parses JSONL through the production parser and evaluates the strict policy YAML with the same aggregation and evaluator. The offline `policy calibrate` path uses those same components but emits only aggregate action/reason counts and an input SHA-256 fingerprint for an operator-reviewed traffic sample. Both commands remain deterministic for input timestamps and write no SQLite records.

### Initial WebUI scope

1. Overview dashboard: daemon health, Nginx source health, event throughput / lag, detection counts, active and expiring blocks, and firewall status.
2. Traffic and decision explorer: filter recent decisions by time, source IP, vhost, action, and reason; raw access-log lines are not stored by default.
3. Blocks and allowlists: search, inspect, add temporary manual blocks, revoke blocks, and manage protected entries subject to permissions.
4. Policy and mode: view active policy and operating mode; show validation / preview before permitted policy changes. Automatic enforcement remains explicitly opt-in.
5. System views: source configuration status, diagnostics, audit history, and user / session administration for authorized administrators.
6. Near-real-time refresh: use Server-Sent Events (SSE) or bounded polling for dashboard updates. Do not stream unbounded raw request data.

### Authentication and authorization

- Use local accounts with password hashes (Argon2id recommended), not plaintext or reversible passwords.
- Use server-side sessions with opaque random tokens; persist only token hashes. Browser cookies must be `HttpOnly`, `SameSite`, and `Secure` when served over HTTPS.
- Protect state-changing browser requests against CSRF and validate the `Origin` where appropriate.
- Provide at least `admin`, `operator`, and `viewer` roles. `viewer` is read-only; `operator` can perform bounded block / allowlist operations; `admin` can manage users, sessions, policy, and enforcement mode.
- Create the initial administrator through a local CLI bootstrap command or a one-time local setup flow. Do not ship default credentials.
- Record login outcomes, user-management actions, policy changes, and all state-changing operations in the audit log. Never log passwords, session tokens, or CSRF tokens.
- Bind to `0.0.0.0:8080` by default, apply request-size and rate limits, and do not expose shell or raw nftables endpoints. Since the WebUI serves plaintext HTTP, restrict the port to trusted networks; for TLS reverse-proxy deployments, bind the backend to loopback and block direct access.

The HTTP API is a transport adapter only. It should call the same application services as the Unix-socket API and must not connect directly to nftables or the database. Multi-host control remains out of scope for v1.

## 11. Observability

Expose Prometheus-compatible metrics over the daemon's optional loopback listener (`metrics.enabled: true`, default `127.0.0.1:9817`). The daemon serves `/livez`, `/readyz`, and `/metrics`; the unprivileged WebUI exposes its own liveness/readiness and a bounded process/daemon-health metric view. Readiness is separate from liveness and refuses to claim enforceability when SQLite, topology, nftables ownership, plan authorization, or reconciliation safety is unavailable.

- `nginx_guard_events_total{source}`
- `nginx_guard_events_invalid_total{source,reason}`
- `nginx_guard_queue_dropped_total`
- `nginx_guard_detection_signals_total{signal}`
- `nginx_guard_decisions_total{action,reason}`
- `nginx_guard_active_blocks{family}`
- `nginx_guard_firewall_operations_total{operation,result}`
- `nginx_guard_firewall_reconcile_errors_total`
- `nginx_guard_event_lag_seconds`
- `nginx_guard_source_last_event_timestamp_seconds`
- `nginx_guard_database_health{state}`
- `nginx_guard_ready{state,reason_code}`
- `nginx_guard_source_health{source,state}`
- `nginx_guard_automatic_enforcement_total{result}`
- `nginx_guard_webui_up`

Avoid labels containing IP addresses, full URIs, user-agent strings, or other unbounded values. Those belong in bounded/audited records, not Prometheus labels.

## 12. Deployment modes

| Mode | Nginx topology | Enforcement target | v1 support |
|---|---|---|---|
| Direct host | Client connects to this Nginx host | Host `input` hook | Primary target |
| Local reverse proxy | Local proxy forwards to Nginx | Usually proxy host / upstream layer | Observe-only on Nginx host unless source identity is available at the enforcement point |
| CDN / remote load balancer | Client connects to CDN / LB | CDN / edge firewall | Observe-only at origin; external integration is future work |
| Container Nginx | Traffic may traverse `forward` / bridge hooks | Namespace / host forward path | Future design |

## 13. Architecture decisions to validate in a prototype

1. Confirm which Nginx variables expose the actual client and peer IP for every supported deployment topology.
2. Confirm the selected netlink library can safely create tables/chains/sets and update timeout elements on supported kernels.
3. Test base-chain priority interactions with firewalld, UFW, and hand-managed nftables rules.
4. Measure end-to-end delay from Nginx log write to active set element under normal and burst load.
5. Measure memory use of rolling windows at expected request rates and unique source counts.
6. Test daemon crash, reboot, database failure, file rotation, and firewall restart recovery.
7. Verify whether `input` is correct for the actual Nginx deployment; containerized or bridged deployments may require a different hook.

## 14. External references

- [NGINX access log module](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- [NGINX logging guide](https://docs.nginx.com/nginx/admin-guide/monitoring/logging/)
- [Linux nftables netlink specification](https://docs.kernel.org/netlink/specs/nftables.html)
- [Go nftables package](https://pkg.go.dev/github.com/google/nftables)
- [Rust nftables JSON API crate](https://docs.rs/nftables/latest/nftables/)
- [Rust rustables crate](https://docs.rs/crate/rustables/latest)

## 15. Self-update and release lifecycle

The self-update feature is a bounded domain (`internal/update`, `cmd/nginx-guard-update`, `deploy/update/`, migrations `0005_update_state` and `0007_update_source_build`) that lets an authorized administrator check for, download, verify, stage, apply, and roll back a complete signed release without manually reinstalling. It preserves the daemon-only privilege model and the safe-defaults rule (`update.enabled: false`).

### Trust boundary

- The daemon performs check, download, verification, and staging because it owns `/var/lib/nginx-guard` and the audit trail. It gains an outbound HTTPS client only for the configured manifest URL; this is a new, explicitly configured trust boundary.
- File replacement and service restart require root and run in a separate `nginx-guard-update` helper invoked by a root-owned systemd oneshot unit. The daemon authorizes the apply and writes a bounded authorization marker; the helper re-verifies the marker and bundle before acting.
- The WebUI process never gains root or `CAP_NET_ADMIN`. The CLI and WebUI request an apply through the daemon; the daemon never executes the apply itself and never accepts arbitrary shell commands or filesystem paths.

### Source build mode (opt-in)

`update.source_build.enabled` adds a second, explicitly opt-in update method. The daemon fetches the configured HTTPS repository and branch (default `https://github.com/blackhiden/Nginx-Guard.git`, branch `main`), builds the three binaries and WebUI assets with fixed commands and fixed arguments (`git`, `go`, `pnpm`), packages the release layout, writes a `source-build.json` manifest with every artifact checksum, and stages the result under `update.staging_dir/versions/<version>`. It then writes a `source_apply` authorization marker and the root helper installs the staged bundle through the same backup, versioned-layout, readiness-gated apply, and rollback procedure.

This mode is a separate trust path from the signed release manifest. It does not verify an Ed25519 release signature; it trusts the configured repository, branch, and host build toolchain instead. The helper still verifies the marker freshness, the source-build manifest hash, and every artifact checksum, and it still refuses unexpected files, symlinks, and oversized bundles. Enabling the mode is an explicit operator decision and is disabled by default. The daemon runs the build as its unprivileged user under its existing systemd sandbox; the WebUI never runs build tools and never gains privilege. The build environment sets `NODE_OPTIONS=--jitless` so the WebUI build works under `MemoryDenyWriteExecute=yes`, and keeps all caches under the staging directory.

### Authorization marker

The daemon writes a bounded JSON marker to the staging directory after an admin-confirmed apply request. The marker contains the bundle hash, target version, a random nonce, a timestamp, and the actor. The marker is the only input the root helper trusts; the helper re-verifies the marker, the manifest signature, and every artifact checksum immediately before swapping.

### systemd units

- `nginx-guard-update.path` watches the daemon-written authorization marker.
- `nginx-guard-update.service` is `Type=oneshot`, `User=root`, `ProtectSystem=strict`, with `ReadWritePaths` limited to the install and staging directories. It runs the helper with fixed arguments only.

### Versioned install layout

Each release installs under `/usr/libexec/nginx-guard/versions/<version>/` and `/usr/share/nginx-guard/web/versions/<version>/`, with a `current` symlink that the helper flips atomically. The systemd units point at `current`. A crash mid-swap leaves the previous `current` pointer intact, and rollback is a single symlink flip plus a restart.

### Rejected alternatives

- In-process updater in the daemon: rejected because it would require the daemon to hold root or replace its own running binary.
- WebUI-triggered `systemctl`/shell: rejected because it would give the browser-facing process a privileged execution path.
- Checksum-only verification: rejected because a checksum fetched from the same untrusted source does not prove authenticity.
- Flat install layout with snapshot/restore: rejected in favor of the versioned layout for atomic apply/rollback.

### Implementation status

UPD-030 implements the helper verification gate and the systemd units. `cmd/nginx-guard-update` accepts only `--staging-dir` and `--marker`, reads the pinned release public key from the fixed root-owned `/etc/nginx-guard/update-public-key`, and never invokes a shell. `internal/update.Executor` strictly parses the bounded authorization marker, rejects stale or future-dated markers, binds the marker to the staged `staged.json` marker and canonical manifest hash, verifies the detached manifest signature with the pinned key, re-verifies every artifact checksum, and validates the staged directory. `deploy/update/nginx-guard-update.path` watches the marker; `deploy/update/nginx-guard-update.service` is `Type=oneshot`, `User=root`, `ProtectSystem=strict`, with `ReadWritePaths` limited to the install, staging, backup, and systemd unit directories. UPD-031 adds `internal/update.Applier`: after verification it stops the WebUI then the daemon, backs up the SQLite database and its sidecars into `/var/backups/nginx-guard/<timestamp>/`, installs the verified bundle into `versions/<version>`, atomically flips the `current` symlinks, installs changed units, runs `systemctl daemon-reload`, starts the daemon, polls `/readyz` with a bounded timeout, then starts the WebUI. A failed readiness check restores the previous `current` target, restarts both services, and writes a bounded `result.json`; applying the already-current version is a no-op. The helper never opens SQLite, never invokes a shell, and never touches nftables. UPD-032 adds the daemon apply authorization route and marker writer: `POST /v1/update/apply` requires `admin`, CSRF for browser peers, and an explicit `confirm: true` body; the daemon re-verifies the staged bundle, writes the bounded `authorization.json` marker atomically, records `update.apply` audit and history, and moves the durable state to `applying`. UPD-033 adds `UpdateService.Recover`, which reads the helper's bounded `result.json` on daemon start and records the outcome atomically in `update_history`, `audit_log`, and `update_state`. UPD-034 adds admin rollback and bounded retention: `POST /v1/update/rollback` requires `admin`, CSRF for browser peers, and `confirm: true`; the daemon requires durable state `applied`, re-verifies the staged bundle for the currently installed version, writes a bounded `operation: rollback` marker, records `update.rollback` audit and history, and moves the durable state to `applying`. `Applier.Rollback` restores the immediately previous versioned install with a readiness gate, and `Applier.pruneVersions` retains the current and one previous version under the binary, asset, and staging roots. UPD-023 adds `GET /v1/update`, `POST /v1/update/check`, and `POST /v1/update/download`; UPD-024 adds `nginx-guard update status|check|download`; UPD-040 adds `nginx-guard update apply --yes`; UPD-041 adds the WebUI update view and API client; and UPD-042 adds the WebUI progress, error, and degraded states. UPD-050 adds the remaining security-critical tests, UPD-051 records the security review above, and UPD-052 proves the lifecycle end to end in a disposable namespace.

### Preserved security invariants

- The daemon remains the only privileged application process.
- The WebUI never gains root or `CAP_NET_ADMIN`.
- The helper never accepts arbitrary shell commands or filesystem paths.
- Apply requires the `admin` role, CSRF, and explicit confirmation, and is audited.
- Migrations are forward-only; rollback is binary-only.

### Security review (UPD-051)

The self-update trust boundaries were reviewed before release against the checklist below. The review covered the daemon-side check/download/stage path, the root helper verification gate, the apply/rollback procedure, the systemd units, and the release pipeline. Findings and fixes are recorded here; this section is the authoritative record for UPD-051.

#### Review checklist

| Area | Result | Evidence |
|---|---|---|
| Signature verification | Pass | `Manifest.VerifySignature` verifies a detached Ed25519 signature over canonical bytes (fixed field order, name-sorted artifacts, HTML escaping disabled). `ParseManifest` rejects unknown fields and trailing content. The checker, the daemon re-verification, and the helper all call `VerifyManifest`; checksum-only verification is never accepted. |
| Key custody | Pass (hardened) | The private key is supplied only through `NGINX_GUARD_SIGNING_KEY_FILE` in CI and never enters the repository. The daemon pins the public key in `update.public_key`; the helper reads the fixed root-owned `/etc/nginx-guard/update-public-key`. `update.ReadPublicKeyFile` rejects a non-regular, group/world-writable, or (when running as root) non-root-owned key file. |
| HTTPS / redirect policy | Pass | `validateSource` accepts only `https://` or an absolute local path. The checker's redirect policy rejects non-HTTPS redirects, redirects to a different host, and an over-long redirect chain. Responses are bounded by `update.max_manifest_bytes` and a request timeout. |
| Path traversal | Pass | Manifest artifact names reject absolute paths, `..`, backslashes, and control characters. Archive validation and extraction reject absolute paths, `..`, links, devices, and unexpected entries, and re-check that the resolved path stays inside the root. |
| Symlink / TOCTOU | Pass (fixed) | Extraction and directory validation reject symlinks; `readBoundedFile` uses `Lstat` and rejects symlinks/non-regular files. The helper re-verifies the installed binaries, assets, and units against the signed manifest after the copy and before the symlink flip and `daemon-reload`, closing the window where a compromised daemon could swap a staged file after verification. |
| Disk exhaustion | Pass (bounded) | Staging enforces `update.max_bundle_bytes`, a per-file cap, and a free-space check before streaming. Retention keeps the current and one previous version, bounded to 16 removals per root. |
| Marker forgery | Pass | The marker is written atomically with mode `0600`, strictly parsed (unknown fields rejected), and validated for schema, operation, version, hash, nonce, actor, and RFC3339 timestamp. The helper rejects stale and future-dated markers and binds the marker to `staged.json`, the signed `release.json`, the canonical manifest hash, and every artifact checksum. A forged marker cannot install an unsigned bundle. |
| Root helper input surface | Pass (fixed) | The helper accepts only `--staging-dir` and `--marker` (both absolute), reads the fixed public-key path, and never invokes a shell. The unit is `Type=oneshot`, `User=root`, `ProtectSystem=strict`, with `ReadWritePaths` limited to the install, staging, backup, and unit directories. `RestrictAddressFamilies` allows `AF_UNIX AF_INET AF_INET6` so the loopback readiness gate can connect; the helper makes no outbound connection. |
| Audit completeness | Pass with residual gap | Check, download, apply, rollback, and helper results are audited and recorded in append-only history. Failed verification attempts (for example a tampered bundle rejected during download) are returned to the caller but are not written to the audit log; this is recorded as a residual gap below. |
| No arbitrary shell / paths | Pass | The daemon never executes the apply; the helper runs `systemctl` with fixed arguments and never accepts operator-supplied commands or paths. The daemon never returns the manifest URL, staging path, or artifact bytes. |

#### Findings and fixes

1. **TOCTOU between helper verification and install (high, fixed).** The helper verified the staged bundle, then `Applier.Apply` copied from the daemon-writable staging directory without re-verifying the copied files. A compromised daemon could swap a staged file after verification and before the copy. `Applier.verifyInstalledBundle` now re-verifies the installed binaries, WebUI assets, and systemd units against the signed manifest after the copy and before the symlink flip and `daemon-reload`. Covered by `TestApplierRejectsTamperedInstalledBundle`.
2. **Readiness gate blocked by the helper sandbox (high, fixed).** `RestrictAddressFamilies=AF_UNIX` blocked the loopback TCP readiness request to `http://127.0.0.1:9817/readyz`, so every apply would have failed the readiness gate and rolled back. The unit now allows `AF_UNIX AF_INET AF_INET6`; the helper still makes no outbound connection.
3. **Public-key file ownership not enforced (medium, fixed).** The helper trusted `/etc/nginx-guard/update-public-key` without checking its ownership or mode. `update.ReadPublicKeyFile` now rejects a non-regular, group/world-writable, or (when running as root) non-root-owned key file. Covered by `internal/update/keyfile_test.go`.
4. **Symlinked staged metadata (low, fixed).** The helper read `staged.json`, `release.json`, and `release.json.sig` with `os.Stat`, which follows symlinks. `readBoundedFile` now uses `Lstat` and rejects symlinks and non-regular files.

#### Residual risks and recommendations

- **Failed verification is not audited (medium).** A rejected tampered bundle is returned to the caller but not written to the audit log. Recommend recording an `update.download.failed`/`update.apply.failed` audit entry on verification failure in a follow-up task.
- **Release pipeline and installer do not package the helper (medium).** `deploy/release/build.sh` does not build `nginx-guard-update` or copy `deploy/update/*` into `dist/`, and `deploy/debian/install.sh` does not install the helper, the update units, or the public-key file. The feature cannot be deployed end-to-end from a release until this is addressed. This is a packaging/completeness gap, not a trust-boundary defect; it is tracked for the documentation and runbook tasks (UPD-053/UPD-054).
- **The applier does not install tmpfiles or configuration templates (low).** `Applier.install` copies only `bin/` and `web/`, and `installUnits` copies only the two units. A bundle that changes `nginx-guard.tmpfiles` or a configuration template does not apply those changes. Recommend documenting this or extending the applier.
- **Database backups are not pruned (low).** Each apply writes a timestamped backup under `/var/backups/nginx-guard/`; repeated updates accumulate backups. Recommend a bounded backup retention policy.
- **The authorization marker is not removed after processing (low).** The helper does not delete the marker, so a later apply relies on the atomic rename to re-trigger the `.path` unit. The freshness check bounds replay. Recommend removing the marker after processing.
