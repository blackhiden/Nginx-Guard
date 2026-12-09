# nginx-guard Agent Instructions

**Applies to:** The entire `nginx-guard` repository and all coding agents working in it  
**Project type:** Linux host-level Nginx traffic observation and nftables mitigation  
**Primary language:** Go  
**Interfaces:** CLI and authenticated WebUI, both included in v1

This file defines the repository-wide engineering rules for AI coding agents and human contributors. Read it before inspecting or changing implementation details. More specific `AGENTS.md` files in subdirectories may add local rules, but must not weaken the security invariants or architectural boundaries defined here.

## 1. Required reading and source of truth

Before planning or implementing a task, read this file and the relevant project documentation:

1. `PRD.md` — product goals, users, scope, and success criteria.
2. `ARCHITECTURE.md` — system boundaries, runtime topology, trust model, and component responsibilities.
3. `CODE_GRAPH.md` — repository layout, dependency direction, interfaces, and package responsibilities.
4. `SPECIFICATION.md` — functional requirements, CLI/API behavior, configuration, safety invariants, and acceptance criteria.
5. `SCHEMA.md` — persistent data model, configuration shape, event model, and migration rules.
6. `ROADMAP.md` — milestones, task sequencing, exit criteria, and release gates.

These documents are the project contract. Do not silently choose one document over another when they conflict. Identify the exact conflict, explain its implementation impact, and propose the smallest resolution before changing affected behavior or data structures. Do not expand product scope based only on an assumption or a coding preference.

When implementation and documentation differ, inspect the actual code and tests, identify which is stale, and report the discrepancy. Do not automatically rewrite working code to match an outdated diagram, or rewrite requirements merely to justify existing code.

## 2. Product and architecture invariants

- `nginx-guard` observes structured Nginx access events, detects suspicious behavior, evaluates policy, and optionally mitigates source IPs through nftables.
- Go is the default implementation language for the daemon, CLI, and WebUI HTTP backend.
- The CLI and WebUI are both first-class v1 interfaces. Do not defer the WebUI to a post-v1 phase.
- The CLI and WebUI must use the same application services and policy model. Do not duplicate detection, policy evaluation, or mitigation logic in either interface.
- Keep the daemon, CLI, and unprivileged WebUI server as separate runtime entry points/binaries within one Go module unless the architecture is explicitly revised.
- The daemon owns privileged firewall operations. The WebUI process must remain unprivileged and must not hold `CAP_NET_ADMIN`.
- The WebUI communicates with the daemon through the documented local control boundary. It must not access SQLite or nftables directly.
- The CLI is an API client. It must not bypass the daemon to modify SQLite or nftables directly.
- Keep domain logic independent of transport, storage, and firewall implementation details.
- Prefer a modular monolith with clear package boundaries. Do not introduce microservices or additional languages without a documented, material need.

## 3. Security rules that must never be weakened

### 3.1 Safe defaults

- A fresh installation starts in `observe` mode.
- Automatic enforcement is opt-in and must never be enabled implicitly by installation, migration, restart, or configuration fallback.
- Dry-run / plan behavior must be available before enabling enforcement.
- Do not claim a block succeeded until the firewall adapter confirms it.
- If state is ambiguous or a safety check fails, refuse the new automatic block and report a degraded or failed state.

### 3.2 Client IP and proxy trust

- Treat every Nginx log record and every field in it as untrusted input.
- Do not assume the logged client address is the packet source visible to nftables.
- Validate the deployment topology and trusted proxy ranges before automatic enforcement.
- Distinguish the normalized client IP from the TCP peer IP where available.
- Never trust arbitrary `X-Forwarded-For`, `Forwarded`, or similar headers unless the Nginx real-IP configuration and trusted proxy chain are explicitly configured and validated.
- Sources marked `proxied`, `observe_only`, or otherwise ineligible must not be automatically blocked.

### 3.3 Firewall ownership and privilege

- Only the dedicated firewall adapter may import or call the nftables implementation library.
- Manage only the specifically owned nftables table, chains, and sets defined by the architecture.
- Never issue `flush ruleset`.
- Never flush, replace, or delete resources that are not positively verified as owned by nginx-guard.
- Never accept raw nftables expressions, arbitrary shell commands, or user-supplied command fragments through the CLI or API.
- Build firewall changes from validated, typed application data.
- Use bounded set updates and timeout-based elements as specified.
- Keep firewall operations behind a narrow interface so they can be tested in isolated network namespaces or disposable VMs.
- Do not run destructive firewall tests against a developer's active host firewall.

### 3.4 Protected addresses and blocking

- Allowlisted, management, loopback, link-local, internal, and configured protected networks must be excluded according to the documented policy.
- Validate IP addresses and CIDRs with `net/netip` and enforce configured prefix and duration limits.
- Validate family consistency for IPv4 and IPv6.
- Prevent duplicate active blocks and unsafe broad CIDRs.
- Every manual or automatic enforcement action must have an explainable reason and an audit record.
- Preserve an operator recovery path, including emergency unban / disable behavior documented by the specification.

### 3.5 Web security

- Authenticate all non-public operational WebUI endpoints.
- Enforce role-based authorization on the server for every protected operation; hiding a UI control is not authorization.
- Store password hashes, never plaintext passwords. Follow the password-hashing algorithm and parameters documented by the project.
- Store only hashes of opaque browser session tokens.
- Enforce session expiry, revocation, logout, and account-disable behavior server-side.
- Protect browser state-changing requests against CSRF and validate request origins as specified.
- Set secure cookie attributes appropriate to the deployment mode.
- Do not log passwords, session tokens, CSRF tokens, or other credentials.
- The WebUI listener defaults to `0.0.0.0:8080` as the documented deployment contract. It serves plaintext HTTP: restrict port 8080 to trusted networks, or place it behind a TLS-terminating reverse proxy and block direct access to the WebUI port. Do not expose the plaintext listener directly to the public Internet. Operators can explicitly bind to loopback for local-only access.
- Validate request sizes, input types, and content types. Return stable, non-sensitive error messages.

## 4. Go implementation conventions

- Use the Go version declared in `go.mod` and documented build requirements; do not raise it without a compatibility reason.
- Prefer the standard library when it provides a clear, maintainable solution.
- Use `context.Context` for long-running operations and repository / firewall calls.
- Use `net/netip` for IP addresses and prefixes.
- Use typed domain models and explicit validation at input boundaries.
- Keep exported APIs small and document exported identifiers.
- Wrap errors with useful context; do not silently discard errors.
- Use structured logging and stable reason / error codes where the specification defines them.
- Avoid global mutable state and hidden initialization side effects.
- Make goroutine ownership, cancellation, channel closure, backpressure, and shutdown behavior explicit.
- Bound queues, maps, caches, path cardinality, and retained in-memory events.
- Avoid shelling out for core firewall behavior. Any diagnostic use of external tools must use fixed arguments and safe process execution, never string concatenation of untrusted input.
- Keep external dependencies pinned and review dependency changes, especially for nftables, authentication, and database code.

## 5. Package and dependency boundaries

Follow `CODE_GRAPH.md`. In particular:

- `internal/detect` and `internal/policy` must not import SQLite or nftables implementation packages.
- `internal/mitigation` depends on domain interfaces, not CLI or HTTP transport types.
- `internal/firewall/nftables` is the only package that imports the selected nftables library.
- `internal/store/sqlite` owns SQL statements, migrations, and database-driver details.
- `internal/cli` calls the local API rather than opening the database or netlink connection.
- `internal/web` serves the UI and HTTP API as an unprivileged adapter and calls the daemon over the local control boundary.
- The frontend consumes the versioned HTTP API. It must not reproduce detection thresholds, policy scoring, allowlist decisions, or firewall behavior.
- The Nginx parser and source adapters produce canonical events; they do not perform policy decisions.
- Transport DTOs must not leak database rows, nftables-library types, or internal implementation structs directly.

If a new dependency direction appears necessary, stop and document why before introducing it.

## 6. Nginx event ingestion and data handling

- Prefer the documented structured JSON access-log format.
- Support multiple configured sources and log rotation behavior described in the specification.
- Handle partial lines, malformed JSON, missing optional fields, Nginx `-` placeholders, oversized records, file replacement, truncation, and temporary read failures without crashing the daemon.
- Do not read or persist request bodies, cookies, authorization headers, or query strings by default.
- Do not persist raw access-log lines unless a requirement explicitly authorizes it and defines retention / redaction.
- Normalize and validate timestamps, status codes, numeric fields, addresses, and source identifiers.
- Use bounded queues and explicit backpressure / drop accounting. Never allow ingestion bursts to create unbounded memory growth.

## 7. Storage and migration rules

- Treat `SCHEMA.md` as the persistent-data contract.
- Add schema changes through versioned migrations; do not mutate an existing migration that may already have shipped.
- Update `SCHEMA.md` whenever persistent tables, columns, constraints, indexes, or retention behavior change.
- Enable and verify SQLite foreign-key enforcement for connections.
- Use transactions for multi-step state transitions that must remain consistent.
- Test migrations against a fresh database and an upgrade from the previous migration version.
- Add indexes based on concrete query patterns; avoid speculative indexes without justification.
- Persist only the event and audit data required by the documented use cases.
- Preserve audit history. Do not silently rewrite or delete prior audit events as part of ordinary updates.
- Do not store raw browser session tokens or plaintext credentials.

## 8. WebUI and API rules

- Develop WebUI foundations in early milestones and complete the documented operator workflows for v1.
- Keep the frontend framework choice consistent with an explicit project decision. If it is not yet selected, record a recommendation and rationale before scaffolding a permanent stack.
- Use typed API request / response contracts and version routes as specified.
- Reuse server-side application services for operations initiated by either CLI or WebUI.
- Provide meaningful loading, empty, error, reconnect, and degraded-state handling.
- Bound live updates using SSE or polling as selected by the documented design; do not stream unbounded raw request history.
- Enforce permission checks on the backend for every state-changing request.
- Audit login outcomes, user / session administration, policy and mode changes, manual blocks, revocations, allowlist changes, and other documented mutations.
- Do not expose secrets, internal filesystem paths, raw SQL errors, or privileged implementation details to browser clients.

## 9. Testing and quality gates

Add or update tests with the implementation. At minimum, use the test layers relevant to the change:

- Unit tests for parsing, normalization, validation, aggregation, detection, policy evaluation, authorization, and state transitions.
- Fuzz tests for untrusted JSON and address / prefix parsing where appropriate.
- SQLite integration tests for migrations, foreign keys, constraints, transactions, and restart recovery.
- HTTP / Unix-socket API tests for authentication, authorization, malformed input, and error behavior.
- WebUI tests for critical workflows, role-specific access, error states, and session behavior.
- nftables integration tests only inside a disposable network namespace or VM.
- End-to-end tests for event -> decision -> mitigation -> kernel set state -> expiry -> restart recovery.

Before considering a change complete, run applicable checks and report their actual results. The project-wide baseline should include, as available:

```bash
gofmt -w ./cmd ./internal
go test ./...
go vet ./...
```

Also run frontend formatting, linting, type checking, tests, and production build using the package manager and scripts actually present in the repository. Run race tests and static analysis when configured and relevant. Do not claim a check passed unless it was executed successfully.

Never weaken, skip, or delete a test merely to make a change pass. If a test must change because behavior intentionally changes, explain why and preserve coverage of the underlying invariant.

## 10. Documentation maintenance

Keep documentation synchronized with implementation:

- Product scope, users, and success criteria change -> update `PRD.md`.
- Runtime topology, trust boundaries, privilege model, or component responsibilities change -> update `ARCHITECTURE.md`.
- Package boundaries, repository layout, interfaces, or dependency flow change -> update `CODE_GRAPH.md`.
- Functional behavior, CLI, API, configuration, safety invariants, or acceptance criteria change -> update `SPECIFICATION.md`.
- Persistent schema, indexes, constraints, migrations, or retention change -> update `SCHEMA.md`.
- Milestones, task status, release gates, or sequencing change -> update `ROADMAP.md`.
- Repository-wide coding-agent rules change -> update this `AGENTS.md`.

Do not mark roadmap tasks complete based only on file creation or a stub. Completion requires working behavior, tests, and satisfied exit criteria.

## 11. Repository and change-management discipline

- Inspect `git status`, existing branches, uncommitted changes, and nearby code before editing.
- Preserve user changes. Never reset, clean, overwrite, or reformat unrelated files without explicit authorization.
- Make small, coherent changes that are easy to review and revert.
- Do not perform broad refactors unrelated to the active task.
- Do not add generated binaries, local databases, secrets, access logs, or temporary test artifacts to version control.
- Keep example configuration free of real credentials and production-only addresses.
- Do not create a commit, push, publish a release, install a system service, or modify the host firewall unless explicitly requested.
- If a command may alter system services, firewall state, network connectivity, or persistent user data, explain its effect and use an isolated test environment whenever possible.

## 12. Required reporting for coding-agent tasks

For a non-trivial task, report:

1. Requirements and documents consulted.
2. Current repository state and relevant existing behavior.
3. Planned files and architectural impact.
4. Implementation summary.
5. Tests and commands actually executed, with results.
6. Security / operational implications.
7. Documentation updated.
8. Remaining risks, limitations, or unresolved decisions.
9. The next roadmap task supported by current evidence.

Be explicit about what is implemented, what is only scaffolded, and what remains unverified. Never invent repository contents, test results, or completed functionality.
