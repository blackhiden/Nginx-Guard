# nginx-guard Code Graph

**Status:** M5 automatic-mitigation first vertical slice, authenticated Unix-socket control, and authenticated WebUI forwarding
**Language:** Go  
**Layout:** Daemon, CLI, and unprivileged WebUI process with explicit boundaries; avoid premature microservices  
**Audience:** Developers and coding agents navigating the repository

## 1. Repository structure

### Implemented foundation

```text
nginx-guard/
├── cmd/
│   ├── nginx-guard/                 # Unix-socket CLI client
│   ├── nginx-guardd/                # Daemon with durable observe/manual/enforce modes
│   ├── nginx-guard-release/         # Release manifest signing/verification build tool
│   ├── nginx-guard-update/          # Root-owned apply/rollback verification helper
│   └── nginx-guard-web/             # Static-asset server; defaults to 0.0.0.0:8080
├── configs/config.example.yaml       # Safe observe-only example
├── internal/
│   ├── ai/                           # Bounded stdlib OpenAI-compatible chat completions client
│   ├── aggregate/                    # Bounded rolling per-address windows and expiry
│   ├── app/                          # Lifecycle, ingestion composition, health, recent events/decisions
│   ├── build/                        # Version metadata
│   ├── cli/                          # Thin CLI presentation adapter
│   ├── config/                       # Strict YAML decoding and semantic validation
│   ├── control/                      # Read-only v1 Unix-socket JSON API and client
│   ├── detect/                       # Pure request/status/path/method/connection signals
│   ├── event/                        # Canonical event type, address normalization, bounded buffer
│   ├── firewall/                     # Typed plans, ownership, confirmed element mutations, emergency disable
│   │   └── nftables/                 # Only nftables-library import site
│   ├── logging/                      # Structured JSON logging
│   ├── metrics/                      # Loopback liveness/readiness and bounded Prometheus output
│   ├── pipeline/                     # Bounded nonblocking raw-record queue
│   ├── policy/                       # Strict policy YAML, evaluator, decision buffer, replay
│   ├── source/                       # Source contracts and Nginx JSON/tailer implementation
│   │   ├── threatintel/                  # Bounded local JSONL indicators with expiry/provenance
│   ├── store/                        # Domain repository contracts
│   │   └── sqlite/                   # Driver, migrations, and SQLite adapters
│   ├── auth/                         # Argon2id accounts, roles, sessions, CSRF validation
│   ├── mitigation/                   # Manual and bounded automatic block validation/transitions/recovery
│   ├── update/                       # Signed manifest, verification, checker, staging, and apply gate
│   └── web/                          # Authenticated HTTP-to-daemon bridge and assets; configurable IP listener
├── web/                              # Vite TypeScript authenticated WebUI and typed HTTP API client
├── README.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── session.md
├── go.mod
└── Makefile
```

M2 implements a polling Nginx file tailer, strict parser, parser-only JSONL replay, bounded raw-record pipeline, bounded in-memory aggregation, pure detection, strict YAML policy validation, deterministic policy replay, aggregate policy calibration, and fixed-capacity recent decisions. The database migration establishes the later durable schema, but M2 adds no repository methods or domain-table writes; user/session flows remain M4. `policy calibrate` aggregates action/reason counts and an input fingerprint without retaining individual decisions or raw input.

M4 adds domain repositories, `internal/auth`, and `internal/mitigation`. M5 adds durable mode/reconciliation schema, automatic decision batching, simulation, typed rollback, mode/audit/reconcile control contracts, bounded authenticated polling, and authenticated WebUI mode/audit/firewall-posture workflows. `internal/firewall/nftables` remains the sole nftables-library import site. Automatic requests still use only typed timeout-element batches and verified kernel results; the unprivileged WebUI forwards fixed contracts and never accesses SQLite/netlink.

M7 adds `internal/threatintel`, a daemon-owned in-memory local JSONL feed adapter. It validates canonical addresses, source provenance, and expiry under configured cardinality/record bounds, atomically replaces snapshots, and returns at most eight matches per decision. It has no storage, network, firewall, policy-score, or authorization dependency.

M8 adds `internal/update`, the self-update domain. It parses and verifies the signed release manifest, validates the bundle layout, checks a configured HTTPS or local manifest source for a newer compatible release (UPD-020), and stages a verified bundle atomically (UPD-021). The checker injects an `*http.Client`, a clock, and the manifest source; it enforces HTTPS, a bounded response size, host-restricted redirects, and a request timeout, and returns a typed `Availability` result without mutating state or auto-applying. The `Stager` streams the bundle to a bounded temporary file, validates and extracts the archive, verifies every extracted file against the manifest artifacts, writes a `staged.json` marker, and atomically renames the directory into `staging_dir/versions/<version>`; it serializes concurrent staging and never applies an update. The package may import `internal/build` and `internal/config`; it must not import `internal/firewall`, `internal/policy`, `internal/detect`, `internal/cli`, or `internal/web`. UPD-030 adds `cmd/nginx-guard-update`, a root-owned helper that accepts only a staging directory and an authorization marker path. `internal/update.Executor` strictly parses the bounded marker, rejects stale or future-dated markers, binds the marker to the staged `staged.json` marker and canonical manifest hash, verifies the detached manifest signature with the pinned public key, re-verifies every artifact checksum, and validates the staged directory. The helper reads the pinned key from the fixed root-owned `/etc/nginx-guard/update-public-key`, never invokes a shell, and dispatches the verified apply or rollback procedure. UPD-031 adds `internal/update.Applier`, which stops the WebUI then the daemon, backs up the SQLite database and its sidecars into `/var/backups/nginx-guard/<timestamp>/`, installs the verified bundle into `versions/<version>`, atomically flips the `current` symlinks, installs changed units, runs `systemctl daemon-reload`, starts the daemon, polls `/readyz` with a bounded timeout, then starts the WebUI. A failed readiness check restores the previous version, restarts both services, and writes a bounded `result.json`; applying the already-current version is a no-op. The helper never opens SQLite and never touches nftables. UPD-032 adds the daemon apply authorization route and marker writer in `internal/app/update.go`: it re-verifies the staged bundle, writes the bounded `authorization.json` marker atomically, records `update.apply` audit and history, and never executes the apply procedure. UPD-033 adds `UpdateService.Recover`, which reads the helper's bounded `result.json` on daemon start and records the outcome atomically in `update_history`, `audit_log`, and `update_state` through `UpdateRepository.RecordResult`. UPD-034 adds the admin rollback route and marker writer, which re-verifies the applied bundle, writes a bounded `operation: rollback` marker, records `update.rollback` audit and history, and never executes the rollback procedure; `Applier.Rollback` restores the immediately previous versioned install with a readiness gate, and `Applier.pruneVersions` retains the current and one previous version. UPD-041 adds the WebUI `update` route and API client; the WebUI streams a selected bundle to `POST /v1/update/download` through `control.Client.ForwardStream` without buffering it, and the daemon remains authoritative for authorization, CSRF, and confirmation. `deploy/update/` holds the `.path`/`.service` units. The opt-in fetch-and-build mode adds `internal/update/source.go` (`SourceBuilder`, `SourceBuildManifest`, `VerifySourceStagedBundle`), the `source_apply` helper operation, and `POST /v1/update/source`; the daemon runs fixed `git`, `go`, and `pnpm` commands with fixed arguments and stages a `source-build.json` manifest, and the helper verifies the marker, manifest hash, and every artifact checksum before the same apply procedure.

### Planned layout

```text
nginx-guard/
├── AGENTS.md                       # Repository-wide instructions for coding agents
├── cmd/
│   ├── nginx-guard/
│   │   └── main.go                 # CLI entry point
│   ├── nginx-guardd/
│   │   └── main.go                 # Privileged daemon entry point
│   ├── nginx-guard-release/
│   │   └── main.go                 # Release manifest signing/verification build tool
│   └── nginx-guard-web/
│       └── main.go                 # Unprivileged WebUI / HTTP entry point
├── internal/
│   ├── app/
│   │   ├── daemon.go               # Lifecycle and dependency wiring
│   │   ├── health.go               # Readiness / liveness status
│   │   ├── policy_settings.go      # Detection policy and mitigation-bound settings view/update
│   │   └── settings.go             # Durable runtime settings and restart requests
│   ├── config/
│   │   ├── config.go               # Typed config model
│   │   ├── load.go                 # YAML loading
│   │   ├── overrides.go            # Legacy runtime_settings import overrides
│   │   ├── storage.go              # Bounded complete-config JSON storage
│   │   ├── validate.go             # Semantic validation
│   │   └── reload.go               # Safe config reload (planned)
│   ├── source/
│   │   ├── source.go               # EventSource interface
│   │   └── nginx/
│   │       ├── file_tailer.go       # Rotation-aware tailer
│   │       ├── json_parser.go       # Nginx JSON parser
│   │       └── fixtures/            # Sample log fixtures
│   ├── event/
│   │   ├── model.go                 # Canonical event type
│   │   ├── normalize.go             # IP / field normalization
│   │   └── validate.go              # Input validation
│   ├── pipeline/
│   │   ├── queue.go                 # Bounded ingestion queue
│   │   ├── worker.go                # Event processing workers
│   │   └── backpressure.go          # Queue overflow behavior
│   ├── aggregate/
│   │   ├── aggregator.go            # Source / vhost counters
│   │   ├── window.go                # Rolling time buckets
│   │   ├── cardinality.go           # Bounded path diversity
│   │   └── cleanup.go               # Expire inactive keys
│   ├── detect/
│   │   ├── detector.go              # Signal generation interface
│   │   ├── rate.go                  # Request-rate detector
│   │   ├── status_ratio.go          # 401/403/404/429 signals
│   │   ├── path_scan.go             # Path diversity signal
│   │   └── connection_burst.go      # Connection pattern signal
│   ├── policy/
│   │   ├── model.go                 # Policy schema
│   │   ├── evaluator.go             # Weighted / threshold evaluation
│   │   ├── explanation.go           # Decision explanation model
│   │   └── test_runner.go           # Offline replay / policy test
│   ├── mitigation/
│   │   ├── manager.go               # Ban / allowlist state transitions
│   │   ├── protection.go            # Protected networks and proxy safety
│   │   ├── duration.go              # Duration caps and escalation
│   │   └── reconcile.go             # Desired-state reconciliation
│   ├── firewall/
│   │   ├── firewall.go              # Read-only inspection and internal provisioner interfaces
│   │   ├── plan.go                  # Typed M3 dry-run plan and set definitions
│   │   ├── status.go                # Ownership and preflight conflict model
│   │   └── nftables/
│   │       └── backend.go            # Netlink inspection and isolated-test provisioner
│   ├── store/
│   │   └── sqlite/
│   │       ├── db.go                 # Connection and pragmas
│   │       ├── migrations/
│   │       ├── bans.go               # Ban repository
│   │       ├── decisions.go          # Decision repository
│   │       ├── policies.go           # Policy snapshots
│   │       ├── users.go              # Local user accounts and roles
│   │       ├── sessions.go           # Hashed browser sessions
│   │       └── audit.go              # Audit repository
│   ├── auth/
│   │   ├── service.go                # Login, password verification, sessions
│   │   ├── roles.go                  # Admin / operator / viewer permissions
│   │   └── tokens.go                 # Opaque session token generation / hashing
│   ├── control/
│   │   ├── server.go                 # Unix domain socket server
│   │   ├── routes.go                 # Versioned local API routes
│   │   ├── authz.go                  # Peer credentials and user authorization
│   │   └── dto.go                    # Transport request / response types
│   ├── web/
│   │   ├── server.go                 # Unprivileged HTTP server and static assets
│   │   ├── routes.go                 # Versioned HTTP API and UI routes
│   │   ├── client.go                 # Unix-socket client for daemon API
│   │   ├── session.go                # Cookie and session middleware
│   │   ├── csrf.go                   # CSRF / Origin validation
│   │   └── stream.go                 # SSE or bounded live updates
│   ├── cli/
│   │   ├── root.go                   # Root command and flags
│   │   ├── client.go                 # Unix socket API client
│   │   ├── status.go
│   │   ├── sources.go
│   │   ├── policy.go
│   │   ├── blocks.go
│   │   ├── allowlist.go
│   │   └── firewall.go
│   ├── metrics/
│   │   ├── metrics.go
│   │   └── http.go
│   └── logging/
│       └── logging.go
│   ├── web/
│   │   ├── src/                          # Implemented Vite TypeScript WebUI source
│   │   ├── package.json                  # Frontend build metadata
│   │   └── vite.config.ts                # Vite build and Vitest configuration
├── configs/
│   ├── config.example.yaml
│   └── policies.d/
│       └── web-abuse-default.example.yaml
├── deploy/
│   ├── nginx/                         # Reviewed structured access-log example
│   ├── prometheus/                    # Local scrape example
│   ├── release/                       # Reproducible build and artifact checks
│   ├── systemd/                       # Daemon/WebUI identity and sandbox units
│   ├── update/                        # Root-owned update helper .path/.service units
│   └── debian/                        # Debian release-bundle systemd installer
├── docs/
│   ├── PRD.md
│   ├── ARCHITECTURE.md
│   ├── CODE_GRAPH.md
│   ├── ROADMAP.md
│   ├── SCHEMA.md
│   ├── SPECIFICATION.md
│   ├── DESIGN.md
│   ├── OPERATIONS.md
│   ├── RELEASE.md
│   ├── MERGE-PRESERVATION.md
│   └── VALIDATION.md
├── testdata/
│   ├── nginx-access-valid.jsonl
│   ├── nginx-access-invalid.jsonl
│   └── policy-replay/
├── tests/
│   ├── integration/
│   ├── networkns/
│   └── update/
├── go.mod
├── go.sum
├── Makefile
└── README.md
```

This is a target layout, not a requirement to create every package immediately. Start with a vertical slice and add packages when the boundary is needed.

## 2. Dependency direction

The application should follow this dependency direction:

```mermaid
flowchart TD
    CLI[CLI adapter] --> CTRL[Unix socket API adapter]
    WEB[WebUI / HTTP adapter] --> WCLIENT[Unix socket client]
    WCLIENT --> CTRL
    CTRL --> APP[Application services]
    APP --> POLICY[Policy and detection]
    APP --> MIT[Mitigation service]
    APP --> REPO[Repository interfaces]
    APP --> FW[Firewall interface]
    SOURCE[Nginx source adapter] --> EVENT[Canonical event model]
    EVENT --> PIPE[Pipeline]
    PIPE --> AGG[Aggregator]
    AGG --> DET[Detection]
    DET --> POLICY
    POLICY --> TI[Threat-intelligence enrichment]
    MIT --> REPO
    MIT --> FW
    AUTH[Authentication and authorization] --> APP
    SQLITE[SQLite adapter] -. implements .-> REPO
    NFT[Nftables adapter] -. implements .-> FW
```

Rules:

- `internal/policy` must not import `internal/firewall`.
- `internal/detect` must not import SQLite or nftables packages.
- `internal/mitigation` may depend on domain interfaces but not on CLI types.
- `internal/cli` must call the local API; it must not open the database or netlink socket directly.
- `internal/web` is an unprivileged HTTP / static-asset adapter; it talks to the daemon over the Unix socket and never accesses SQLite or nftables directly.
- `internal/auth` owns password verification, session lifecycle, and role checks; browser session tokens are stored hashed.
- The WebUI frontend must consume the versioned HTTP API and must not duplicate policy or enforcement logic.
- The nftables library is imported only from `internal/firewall/nftables`.
- Database driver and SQL statements stay inside `internal/store/sqlite`.
- The Nginx parser returns canonical events and knows nothing about policy.
- The control API returns typed application results and never accepts arbitrary command text.

## 3. Core interfaces

Illustrative Go interfaces; adjust names and method signatures during implementation.

```go
package source

type EventSource interface {
    Run(ctx context.Context, out chan<- event.Event) error
    Name() string
}
```

```go
package firewall

type Inspector interface {
    Inspect(ctx context.Context, plan Plan) (Status, error)
}

type Mutator interface {
    Mutate(ctx context.Context, plan Plan, change Change) error
}
```

```go
package store

type BanRepository interface {
    CreatePending(ctx context.Context, ban Ban, audit AuditRecord) error
    CreatePendingWithinLimit(ctx context.Context, ban Ban, maxActive int, audit AuditRecord) error
    MarkActive(ctx context.Context, id string, appliedAt time.Time, audit AuditRecord) error
    MarkFailed(ctx context.Context, id string, reason string, at time.Time, audit AuditRecord) error
    MarkRevoked(ctx context.Context, id string, at time.Time, audit AuditRecord) error
    ListDesiredActive(ctx context.Context, at time.Time) ([]Ban, error)
}
```

```go
package policy

type Evaluator interface {
    Evaluate(ctx context.Context, snapshot aggregate.Snapshot) (Decision, error)
}
```

```go
package control

type BlockService interface {
    Add(ctx context.Context, request AddBlockRequest) (BlockResponse, error)
    Remove(ctx context.Context, request RemoveBlockRequest) error
    List(ctx context.Context, filter BlockFilter) ([]BlockResponse, error)
}
```

Interfaces should be introduced at real boundaries, not for every struct. Avoid an over-generalized plugin framework in v1.

## 4. Runtime sequence: event to block

```mermaid
sequenceDiagram
    participant N as Nginx
    participant F as File tailer
    participant P as Parser / normalizer
    participant A as Aggregator
    participant D as Detector / policy
    participant M as Ban manager
    participant DB as SQLite
    participant FW as nftables adapter

    N->>F: Append JSON access record
    F->>P: Complete log line
    P->>P: Validate and normalize
    P->>A: Canonical event
    A->>D: Updated rolling snapshot
    D->>M: Decision with explanation
    M->>DB: Persist decision / pending ban
    M->>FW: Add IP to timeout set
    FW-->>M: Netlink result
    M->>DB: Mark active or failed
```

If the decision is observe-only or the source is not enforceable, the flow stops after the decision is persisted. The detection worker must not block waiting for a slow firewall operation; enforcement requests should be sent through a bounded worker queue.

## 5. Runtime sequence: CLI action

```mermaid
sequenceDiagram
    participant U as Operator
    participant C as CLI
    participant S as Unix socket API
    participant A as Application service
    participant DB as SQLite
    participant FW as nftables adapter

    U->>C: nginx-guard block add 203.0.113.20/32
    C->>S: Versioned local API request
    S->>S: Check peer credentials and request shape
    S->>A: AddBlock request
    A->>A: Validate CIDR, protected ranges, duration
    A->>DB: Persist pending block
    A->>FW: Add set element with timeout
    FW-->>A: Apply result
    A->>DB: Mark active / failed + audit
    A-->>S: Typed response
    S-->>C: JSON response
    C-->>U: Human-readable result
```

## 6. Package responsibilities in detail

### `source` and `event`

The source layer owns file reading and source-specific decoding. The event layer owns the canonical event type, IP parsing, timestamp parsing, and input validation. Do not let arbitrary log fields flow into policy as untyped maps.

### `pipeline` and `aggregate`

The pipeline owns bounded channels, worker lifecycles, cancellation, and backpressure metrics. The aggregator owns keyed, timestamp-sorted rolling event windows, bounded path sets, deterministic least-recent key eviction, and periodic inactive-key expiry. It is deterministic under event replay for the same event timestamps and policy.

### `detect` and `policy`

A detector computes a pure signal. The evaluator combines signals under a strictly loaded policy. A decision contains stable reason codes, observed values, thresholds, windows, weights, and operator-readable explanations. The evaluator has no transport, store, or firewall dependency. Offline calibration invokes the same parser/evaluator path and returns only aggregate action/reason counts. M2 decisions are retained only in a bounded in-memory buffer; M4 adds the durable repository boundary.

### `mitigation`

This is the application domain service that turns authorized manual or separately gated automatic requests into desired bans. It checks exact host-address scope, protected/trusted/internal/allowlisted ranges, direct-source and client/peer eligibility, duration/cooldown bounds, multiple-signal requirements, duplicate entries, and active-ban capacity before persistence and the typed firewall interface. It never accepts CLI or HTTP transport types.

### `firewall`

Represent intended changes as typed plans. In M4, the adapter may create only an absent reviewed foundation, apply typed host-address timeout-element batches, or delete only a freshly verified owned foundation for emergency disable. No other package constructs nftables expressions, set data types, chain priorities, or raw netlink messages. The CLI/API never accepts raw firewall syntax.

### `store`

Use repository methods with context and transactions. Keep write operations serialized or otherwise bounded to avoid SQLite lock contention. Database failures must be returned to callers and reflected in health status.

### `control` and `cli`

The control API is the only privileged control surface. It validates `SO_PEERCRED` against distinct direct-control and WebUI UID allowlists, validates browser sessions/CSRF/roles for WebUI forwarding, and authorizes each operation. The CLI is a thin Unix-socket presentation layer. `internal/app/ai.go` also owns the daemon-local bounded advisory worker: `processAIAdvice` consumes a 64-entry queue of eligible decisions (non-`allow` decisions at or above `ai.trigger_score`), applies a bounded per-client cooldown map using `policy.cooldown`, builds prompts from sanitized decision and signal fields only, and writes bounded advice fields back to the in-memory `policy.Buffer`. It never calls mitigation, firewall, policy mutation, or authorization paths and never persists advice; `internal/policy` only carries the optional annotation fields on `Decision`. The M8 update routes (`GET /v1/update`, `POST /v1/update/check`, `POST /v1/update/download`, `POST /v1/update/apply`, `POST /v1/update/rollback`, `POST /v1/update/auto`, `POST /v1/update/source`) delegate to `internal/app.UpdateService`, which reuses the `internal/update` `Checker`, `Stager`, `SourceBuilder`, `Manifest`, and `UpdateRepository` primitives; status is readable by any authenticated role and check/download/apply/rollback/auto/source require `admin` through `PermissionManageUpdates`. Apply and rollback additionally require an explicit `confirm: true` body, re-verify the staged bundle, write the bounded authorization marker, and record `update.apply`/`update.rollback` audit and history without executing the procedure. `GET /v1/settings` and `POST /v1/settings` delegate to `internal/app` runtime settings methods backed by the authoritative single-row `runtime_configuration` repository; a fresh database imports validated legacy YAML plus any `runtime_settings` overrides once, and the read is available to any authenticated role while the write requires `admin` through `PermissionManageSettings`. `POST /v1/ai/test` requires `admin` through `PermissionManageSettings` and calls `Daemon.TestAIConnection`, which builds an `internal/ai.Client` from the stored SQLite `ai` section, sends one bounded chat completion request, records a bounded `ai.test` audit entry without the API key (including `error_code`/`error_detail` on failure), and never mutates stored state. `internal/ai` reports endpoint failures as `*ai.RequestError` (stable code plus bounded key-redacted detail); `internal/app` wraps that as `AIRequestError`, and the control API maps it to a `502` with the specific code. `internal/ai` is a leaf package using only the standard library; it must not import `internal/firewall`, `internal/policy`, `internal/detect`, `internal/mitigation`, `internal/store`, or transport packages. `POST /v1/system/restart` requires `admin` through `PermissionRestartService`, CSRF for browser peers, and `confirm: true`; it records a `system.restart` audit entry and asks the daemon to exit cleanly so the service manager restarts it.

## 7. Configuration and data flow

```mermaid
flowchart LR
    YAML[config.yaml + policies.d] --> LOAD[Config loader]
    LOAD --> VALIDATE[Schema and semantic validation]
    VALIDATE --> APP[Application services]
    APP --> SNAP[Immutable policy snapshot]
    SNAP --> EVAL[Policy evaluator]
    APP --> SQLITE[(SQLite)]
    APP --> NFT[nftables adapter]
```

Configuration reload should be transactional at the application level:

1. Read candidate config.
2. Parse and validate it completely.
3. Validate source paths, topology, and firewall plan.
4. Build a new immutable runtime snapshot.
5. Swap the active snapshot only after validation succeeds.
6. Keep the previous snapshot if reload fails.
7. Audit the config hash and reload result.

Do not mutate the active policy object field-by-field while workers are evaluating it.

## 8. Error boundaries

| Failure | Required behavior |
|---|---|
| Invalid log JSON | Count and skip; continue reading |
| Log file rotated | Reopen new file and preserve correct offset behavior |
| Queue full | Apply bounded drop/backpressure policy and increment metrics |
| Aggregator capacity reached | Evict according to documented policy; count it |
| Policy invalid | Reject reload; keep previous valid policy |
| SQLite unavailable | Disable new automatic enforcement; keep current kernel state |
| nftables unavailable | Mark enforcement degraded; continue safe observation |
| Unknown nftables table / ownership mismatch | Refuse mutation and report conflict |
| Unix socket permission denied | Reject request; do not fall back to direct CLI firewall access |
| Daemon shutdown | Cancel workers cleanly; do not flush firewall state |

## 9. Testing graph

| Layer | Test type | Key cases |
|---|---|---|
| JSON parser | Unit + fuzz | Invalid JSON, huge lines, missing fields, escaped values |
| Normalizer | Unit + fuzz | IPv4, IPv6, mapped IPv6, malformed IP, `-` values |
| Tailer | Integration | Rename rotation, `copytruncate`, partial line, deleted file |
| Aggregator | Unit + benchmark | Window boundaries, time ordering, key cap, expiry |
| Detector / policy | Unit + replay | Threshold edges, multiple signals, deterministic explanation |
| Mitigation | Unit | Allowlist precedence, proxy mode, duration caps, duplicate blocks |
| SQLite | Integration | Migration, foreign keys, WAL, crash / restart recovery |
| nftables adapter | Network namespace / VM | Create, list, update, timeout, remove, drift, IPv6 |
| Control API | Integration | Peer UID checks, invalid request, socket permissions |
| End-to-end | Disposable VM | Event -> decision -> set element -> expiry -> restart recovery |

Do not run destructive firewall integration tests against the developer's active host firewall. Use an isolated network namespace or disposable VM.

## 10. Build and engineering conventions

- Keep the daemon, CLI, and unprivileged WebUI server as separate binaries built from the same Go module.
- Prefer the Go standard library where it is sufficient.
- Pin dependencies and review updates to the nftables netlink library.
- Use `context.Context` for all long-running operations and repository / firewall calls.
- Use `net/netip` for IP and prefix types.
- Use structured logging with stable reason codes.
- Keep exported identifiers documented and package APIs small.
- Keep parser and parser-to-evaluator replay benchmarks reproducible before optimizing. Record host-specific benchmark evidence separately from production capacity claims.
- Run `go test ./...`, `go vet ./...`, formatting, static analysis, race tests, and integration tests in CI.
- Start the WebUI foundation during early implementation, then complete its authenticated operational workflows by v1. Keep it as a separate frontend consuming the versioned HTTP API, with framework choice independent of the Go application core.

## 11. Suggested implementation order

1. Define canonical event, config, policy, ban, and decision types.
2. Implement config parsing and validation.
3. Implement parser fixtures and event replay CLI.
4. Implement the rotation-aware tailer and bounded pipeline.
5. Implement in-memory aggregation and observe-only signals.
6. Add SQLite migrations and repository layer.
7. Implement the firewall interface and nftables inspection / plan mode.
8. Implement a disposable-network-namespace integration backend.
9. Implement manual block / unblock through the daemon API.
10. Add automated policy enforcement behind explicit opt-in.
11. Harden service permissions and systemd packaging.

## 12. Guardrails for coding agents

- Read root `AGENTS.md` first, then the relevant project documents before planning or changing implementation.
- Read `PRD.md`, `ARCHITECTURE.md`, `CODE_GRAPH.md`, `SPECIFICATION.md`, `SCHEMA.md`, and `ROADMAP.md` before changing product scope, system boundaries, package structure, behavior, or persistent data.
- Follow more specific nested `AGENTS.md` files where present, provided they do not weaken root security invariants.
- WebUI is part of v1: do not defer it to a later milestone or implement business logic in the frontend.
- Do not introduce direct nftables imports outside `internal/firewall/nftables`.
- Do not let the CLI manipulate SQLite or netlink directly.
- Do not change nftables resources outside the owned table / chain / sets.
- Do not silently switch from observe to enforce.
- Do not add raw request-body, cookie, authorization-header, or query-string capture.
- Add or update tests when modifying parsing, detection, policy, state transitions, or firewall operations.
- Update `SCHEMA.md` for persistent-data changes and `CODE_GRAPH.md` for package-boundary changes.
