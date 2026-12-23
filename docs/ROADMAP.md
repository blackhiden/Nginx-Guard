# nginx-guard Roadmap

**Status:** M7 implementation in progress; the first informational threat-intelligence slice is delivered and verified; broader M5 WebUI coverage, M6 operational evidence, and remaining M7 extensions remain. M8 self-update planning is added below; Phase U1 (manifest, signing, verification, and the signed release pipeline), the U2 update checker, bounded atomic staging, and daemon update routes, and the U3 privileged helper and apply procedure are implemented.
**Status:** M7 implementation in progress; the first informational threat-intelligence slice is delivered and verified; broader M5 WebUI coverage, M6 operational evidence, and remaining M7 extensions remain. M8 self-update planning is added below; Phase U1 (manifest, signing, verification, and the signed release pipeline), the U2 update checker, bounded atomic staging, daemon update routes, the daemon apply authorization route and marker (UPD-032), durable update result recovery (UPD-033), admin rollback with bounded retention (UPD-034), and the CLI apply command (UPD-040) are implemented.
**Status:** M7 implementation in progress; the first informational threat-intelligence slice is delivered and verified; broader M5 WebUI coverage, M6 operational evidence, and remaining M7 extensions remain. M8 self-update planning is added below; Phase U1 (manifest, signing, verification, and the signed release pipeline), the U2 update checker, bounded atomic staging, daemon update routes, the daemon apply authorization route and marker (UPD-032), durable update result recovery (UPD-033), admin rollback with bounded retention (UPD-034), and the WebUI update view and API client (UPD-041) are implemented.
**Planning style:** Milestones with exit criteria; dates intentionally omitted until scope and environment are validated

## 1. Product direction

Build a trustworthy single-host traffic mitigation agent with CLI and WebUI delivered in the same v1 project. Core safety work remains first: source-IP correctness, nftables integration safety, detection false positives, and crash recovery. Build the UI incrementally as the application services and APIs become available; do not defer it to a later release.

## 2. Milestone overview

| Milestone | Focus | Outcome |
|---|---|---|
| M0 | Environment and threat-model validation | Confirm topology, kernel, Nginx logging, and enforcement point |
| M1 | CLI, WebUI foundation, and observe-only ingestion | Reliable event pipeline, initial frontend structure, and diagnostics; no firewall mutation |
| M2 | Detection, policy replay, and read-only WebUI views | Explainable signals, deterministic policy testing, and initial operational screens |
| M3 | nftables foundation | Owned table / sets, inspection, dry-run, and safe integration |
| M4 | Manual mitigation and authenticated control plane | Operator-controlled bans, local API, user accounts, and authenticated WebUI integration |
| M5 | Automatic mitigation and WebUI workflows | Opt-in policies plus complete operational dashboard and controls |
| M6 | Production hardening and v1 release | Secure packaging, UI/API hardening, metrics, recovery, and documentation |
| M7 | Advanced extensions | External edge integrations, multi-host, threat feeds, richer analytics |
| M8 | Self-update and release lifecycle | Signed release manifest, staged bundle, privileged apply/rollback, CLI and WebUI update workflows |

## 3. Milestones and tasks

## M0: Environment and threat-model validation

**Goal:** Prove that a log-observed IP can be safely mapped to the address nftables can block.

Tasks:

- [x] Record the first development-host Linux/kernel environment profile.
- [x] Inspect the development-host Nginx configuration and access-log paths.
- [x] Classify the development host as topology-ineligible for automatic enforcement because its active path is not demonstrable.
- [x] Confirm the actual packet path: `input`, `forward`, container bridge, or upstream firewall.
- [x] Configure an isolated temporary JSON access log and validate the documented parser fields and query-string omission.
- [x] Inspect installed real-IP directives and identify the missing trusted-proxy configuration.
- [x] Inspect the host nftables rules and base-chain priorities with an authorized read-only account.
- [x] Test nftables timeout-set syntax and CLI batch operations in an isolated network namespace.
- [x] Test selected netlink-adapter batch operations on a target kernel after the M3 adapter exists.
- [x] Define management, trusted proxy, health-check, and internal protected CIDRs.
- [x] Record expected requests per second, active source cardinality, and retention requirements.

**Exit criteria:** An environment profile exists, the enforcement point is known, and no automatic-block plan is allowed for an ambiguous / proxied topology.

**Current status:** Target-host M0 validation is complete in the approved external deployment record: structured JSON logging, source topology, packet/client-IP mapping, protected/trusted CIDRs, expected load, and authorized read-only firewall inspection were reviewed. This repository retains only a sanitized development-host profile in `docs/VALIDATION.md`; that separate development host remains explicitly ineligible for direct enforcement and must not be treated as the validated target. The isolated M3 adapter test supplements, but does not replace, target-host operational approval.

## M1: CLI, WebUI foundation, and observe-only ingestion

**Goal:** Build a useful tool that observes traffic safely without changing firewall state, while establishing the WebUI foundation early.

Tasks:

- [x] Initialize Go module and the `nginx-guard`, `nginx-guardd`, and `nginx-guard-web` binaries.
- [x] Define foundation canonical event, source configuration, and health models.
- [x] Implement YAML config loader and strict validator.
- [x] Implement JSON parser with fixtures and fuzz tests.
- [x] Implement rotation-aware file tailer.
- [x] Add bounded pipeline, cancellation, and queue metrics.
- [x] Add `status`, `doctor`, `sources list`, and `sources status` commands.
- [x] Add bounded `events tail` after ingestion exists.
- [x] Add parser-only event replay from JSONL fixtures.
- [x] Initialize the WebUI workspace, routing, shared layout, typed API client, and explicitly labeled observe-only fixtures.
- [x] Add structured logging and stable error codes for configuration and local control requests.
- [x] Add unit tests for IPv4 / IPv6 normalization and malformed input.

**Exit criteria:** Multiple log sources can be read continuously, rotation is handled, malformed records do not crash the daemon, the WebUI project structure and API client are established, and no nftables changes occur.

**Current status:** M1 is complete. The daemon observes multiple configured JSONL files through bounded polling tailers, handles partial lines, malformed and oversized records, rename rotation, `copytruncate`, and temporary source errors, and exposes source/queue health plus bounded canonical recent events. Parser-only replay is available for JSONL fixtures. No nftables changes occur. Policy evaluation and policy replay remain M2.

## M2: Detection, policy replay, and read-only WebUI views

**Goal:** Develop explainable detection before enforcement exists and build the read-only WebUI views alongside the detection pipeline.

Tasks:

- [x] Implement bounded rolling windows.
- [x] Implement request-rate detector.
- [x] Implement status-ratio detector for 401 / 403 / 404 / 429.
- [x] Implement bounded path-diversity detector.
- [x] Implement method and connection-burst signals using validated canonical method and Nginx connection-request fields.
- [x] Implement weighted policy evaluator and reason codes.
- [x] Add per-vhost / host-wide policy scopes.
- [x] Add bounded in-memory observe and recommendation records; durable decision storage remains M4.
- [x] Add `policy test` against JSONL event fixtures.
- [x] Add deterministic replay tests for threshold edges.
- [x] Build read-only fixture-backed source-health, recommendation-summary, and decision-explorer screens against typed future API contracts.
- [x] Add reproducible parser and parser-to-evaluator baseline benchmarks on the development host.
- [ ] Benchmark parser and aggregator at the deployment's representative event rate and active-source cardinality.
- [ ] Validate false-positive rates against real traffic in observe mode.

**Current status:** M2 implementation work is complete for bounded rolling aggregation, deterministic weighted policy evaluation, offline replay, bounded in-memory decision inspection, read-only daemon routes, CLI inspection, fixture-backed WebUI views, and reproducible parser/evaluator baseline benchmarks. `policy calibrate` now counts all actions/reasons without retaining raw input and fingerprints the reviewed input. M2 remains **not complete** because representative deployment rate/cardinality and independently classified real structured observe-mode traffic have not been reviewed. `docs/VALIDATION.md` records the benchmark results, calibration workflow, and current evidence gaps.

**Exit criteria:** Policies produce deterministic, explainable recommendations and the operator can tune thresholds from evidence without blocking users. Do not mark M2 complete until the two remaining validation tasks are complete.

## M3: nftables foundation

**Goal:** Safely inspect and prepare an owned nftables integration.

Tasks:

- [x] Define the firewall interface and typed plan model.
- [x] Implement nftables feature detection and preflight.
- [x] Implement ownership checks for the dedicated `inet nginx_guard` table.
- [x] Implement IPv4 and IPv6 timeout-set definitions.
- [x] Implement base-chain and manual-jump integration plans.
- [x] Detect hook / priority conflicts and incompatible firewall managers.
- [x] Implement `firewall status` and `firewall plan`.
- [x] Add dry-run output that can be reviewed before changes.
- [x] Add isolated network-namespace integration tests.
- [x] Verify the backend does not flush or delete unrelated resources.

**Current status:** M3 implements a typed read-only firewall boundary, M3 plan validation, daemon-owned netlink inspection, structural ownership checks, timeout-set definitions and fixed set-lookup/drop rules, managed-base-chain/manual-jump planning, input hook/priority and manager preflight checks, Unix-socket status/plan routes, and CLI commands. `nftables.enabled` is inspection/plan-only, and all plan responses carry `dry_run: true` and `mutation_allowed: false`. A private user/network namespace integration test provisions only the owned `inet nginx_guard` foundation, verifies IPv4/IPv6 timeout behavior through the production adapter, and proves an unrelated nftables table is unchanged. The source has no flush, delete, replace, or set-element mutation API usage; its only rule creation call is inside the unexposed isolated-test provisioner.

**Exit criteria:** Satisfied for the M3 foundation: the program can inspect a host, produce a complete plan, and provision only the owned foundation in a disposable test environment. M3 does not expose provisioning or other firewall mutation to the daemon API or CLI. Deployment-specific M0 authorization/topology/priority evidence remains required before a real host plan may be approved, and M4 remains responsible for manual operator mutations.

## M4: Manual mitigation and authenticated control plane

**Goal:** Allow an operator to block and unblock an address with a known expiry, and connect the WebUI foundation to authenticated production APIs.

Tasks:

- [x] Add SQLite migration and repository layer.
- [x] Add policy snapshots, ban records, decision records, and audit log.
- [x] Add Unix domain socket control API.
- [x] Add peer credential authorization.
- [x] Add versioned local API contracts shared by CLI and WebUI.
- [x] Add local user accounts, role checks, password hashing, and server-side sessions.
- [x] Add initial administrator bootstrap and user-management CLI commands.
- [x] Create the separate unprivileged `nginx-guard-web` process and frontend shell.
- [x] Add `block add`, `block remove`, and `block list`.
- [x] Add `allow add`, `allow remove`, and `allow list`.
- [x] Validate protected CIDR overlap and duration bounds.
- [x] Apply set-element changes through a batch.
- [x] Record pending / active / failed state transitions.
- [x] Add daemon restart recovery tests.
- [x] Add explicit uninstall / emergency-disable procedure.

**Exit criteria:** Satisfied in isolated tests: an authorized operator can add and remove temporary IPv4 / IPv6 host blocks, receive a confirmed kernel result, and recover unexpired durable state after restart. Current M4 block scope is exact host addresses (`/32`/`/128`); broader manual block prefixes remain future interval-set work. Production use still requires the existing M0 deployment authorization, reviewed plan, distinct peer UID configuration, and target-host firewall/topology approval.

## M5: Automatic mitigation and WebUI workflows

**Goal:** Add opt-in automated blocks with conservative controls and complete the WebUI operator workflows.

Tasks:

- [x] Implement `manual` mode recommendation workflow.
- [x] Implement `enforce` mode behind explicit opt-in.
- [x] Enforce topology eligibility checks for every decision.
- [x] Enforce allowlists, duration limits, max active blocks, and cooldowns.
- [x] Require multiple independent signals by default.
- [x] Implement duration escalation with a strict ceiling.
- [x] Implement set batching and bounded enforcement queue.
- [x] Implement periodic expiry/recovery cleanup.
- [x] Implement periodic reconciliation and durable drift reporting.
- [x] Add a simulation mode that estimates blocks without applying them.
- [x] Add rollback / emergency unban for an incorrect policy rollout.
- [ ] Add dashboard views for daemon health, Nginx sources, event throughput, detections, active bans, and firewall status.
- [ ] Add decision explorer with time, source IP, vhost, action, and reason filters.
- [ ] Add WebUI block / unblock and allowlist workflows with role checks and audit records.
- [x] Add policy and operating-mode views with validation / preview before changes.
- [x] Add bounded near-real-time UI updates using SSE or polling.

**Current status:** The delivered slice satisfies mode persistence/transition, bounded automatic decision processing, direct-source/client-peer eligibility, protection and allowlist checks, multiple-signal enforcement, duration escalation, durable decision enforcement metadata, expiry/recovery scheduling, simulation/plan output, periodic durable reconciliation/drift reporting, typed automatic rollback, CLI mode/audit/reconcile/plan commands, authenticated WebUI mode/audit/firewall-posture workflows, and bounded authenticated polling. M5 remains open for broader full dashboard/explorer coverage and complete user/session administration workflows.

**Exit criteria:** Automatic enforcement works only for eligible direct sources, every block is explainable and auditable, and the WebUI can perform the same authorized operator actions as the CLI without direct database or firewall access. Do not mark M5 complete until the remaining tasks above and their isolated tests are complete.

## M6: Production hardening

**Goal:** Make the daemon installable, observable, and recoverable.

Tasks:

- [x] Add systemd unit and tmpfiles configuration.
- [x] Restrict capabilities to the daemon process.
- [x] Set secure ownership and permissions for config, database, logs, and socket.
- [x] Add metrics endpoint and example Prometheus scrape config.
- [x] Add health / readiness reporting.
- [x] Add database backup and migration procedure.
- [x] Add Nginx example configuration and validation checklist.
- [ ] Test reboot, daemon crash, nftables restart, database outage, log rotation, and full disk behavior.
- [x] Add package / binary release process.
- [x] Add Debian installer for separate daemon, CLI, and WebUI accounts and systemd activation.
- [ ] Add security review for parser, API, config, firewall adapter, authentication, and WebUI.
- [ ] Add UI session expiry, logout, CSRF, origin, cookie, and request-size tests.
- [x] Default the WebUI listener to `0.0.0.0:8080`; document plaintext HTTP network restrictions, TLS reverse-proxy deployment, and the loopback override.
- [x] Publish operational runbook and recovery procedures.

**Exit criteria:** Installation and upgrade can be performed on a supported test host without manually editing unrelated firewall resources; CLI and WebUI are both usable; rollback is documented and tested.

## M7: Advanced extensions

**Selected slice:** bounded local threat-intelligence enrichment. The first M7 slice is deliberately local-file based, informational, and non-enforcing. It is selected because it adds provenance/expiry-aware operator context without adding a remote trust boundary, new dependency, persistent feed schema, or firewall authority.

Tasks:

- [x] Load an optional bounded local JSONL feed with strict typed records.
- [x] Validate canonical IP/CIDR indicators, provenance, and expiry.
- [x] Atomically replace the in-memory snapshot and retain the last valid snapshot after reload failure.
- [x] Attach at most eight active matches to bounded decisions and persist only the bounded explanation metadata already associated with a decision.
- [x] Expose feed health through status/diagnostics and show matches in CLI/WebUI decision views.
- [x] Test expiry, containment, duplicate expiry merge, malformed input, bounded matching, disabled mode, and unchanged policy action.
- [x] Document that feed presence never changes score, action, eligibility, or firewall state.

Remaining candidate tasks, subject to validated demand:

- [ ] CDN / cloud WAF integrations for proxied deployments.
- [ ] Central manager for multiple single-host agents.
- [ ] Signed policy distribution and per-agent authorization.
- [ ] Remote threat-intelligence feed ingestion with provenance, authentication, retry, rate limits, and expiry.
- [ ] ASN / country intelligence as optional signals, not automatic standalone ban criteria.
- [ ] Reputation decay and cross-vhost correlation.
- [ ] Nginx syslog / journald / Unix-socket event sources.
- [ ] Container / bridge / forward-hook enforcement.
- [ ] Event export to Loki, Elasticsearch, OpenSearch, or ClickHouse.
- [ ] Adaptive rate baselines after sufficient safe training data.
- [ ] Integration with Nginx limit_req / limit_conn configuration diagnostics.

## M8: Self-update and release lifecycle

**Goal:** Let an authorized operator check for, download, verify, stage, apply, and roll back a complete nginx-guard release (all three binaries, WebUI assets, systemd units, and configuration templates) through the CLI and WebUI without manually downloading and reinstalling, while preserving the daemon-only privilege model, safe defaults, and auditability.

**Feature domain:** `internal/update` (domain service), `cmd/nginx-guard-update` (privileged apply/rollback helper), `deploy/update/` (systemd path/oneshot units and manifest tooling), `internal/control` (update routes and DTOs), `internal/cli` (update commands), `internal/web` and `web/src` (update view and API client), `internal/config` (`update:` section), `internal/store/sqlite` (migration `0005_update_state`), and `docs/MERGE-PRESERVATION.md`. The domain may depend on `internal/build`, `internal/config`, `internal/store` interfaces, and `internal/control` transport types. It must not import `internal/firewall`, `internal/policy`, or `internal/detect`, and it must not perform nftables operations.

**Dependencies:** M6 release packaging, Debian installer, and systemd/tmpfiles layout (delivered); M4/M5 authenticated control plane, RBAC, CSRF, and audit (delivered). The privileged apply mechanism decision (UPD-001) is a hard prerequisite for Phase U3.

**Conditional scope:** Phase U3 (privileged apply and rollback) is conditional on the UPD-001 decision. If the user rejects the root-helper approach (REC-002/REC-003) and chooses a package-manager or guided-apply alternative (REC-011), Phase U3 is replaced by the corresponding delivery tasks and the apply/rollback tasks are not implemented as written. Phases U0–U2 (manifest, verification, check, staging) and the read-only parts of U4 remain valid regardless of that decision.

**Exit criteria:** An authorized administrator can check for a newer signed release, download and verify it, stage it, apply it with one confirmed action from the CLI or WebUI, observe the daemon and WebUI restart into the new version, and roll back to the previous version when the new version fails readiness. Every step is bounded, audited, and refuses unsigned, tampered, oversized, wrong-architecture, or path-traversing bundles. The WebUI process never gains root or `CAP_NET_ADMIN`, and the daemon never accepts arbitrary shell commands or filesystem paths.

### Confirmed requirements

1. Operators must be able to update nginx-guard without manually downloading a binary and reinstalling it.
2. The update must cover all binaries and assets: `nginx-guard`, `nginx-guardd`, `nginx-guard-web`, the WebUI assets, systemd units, tmpfiles, and configuration templates.
3. The update must be triggerable from both the CLI and the WebUI.
4. The feature must be documented as a bounded domain in `docs/MERGE-PRESERVATION.md` so it survives merges from `upstream`.

### Implementation decisions (grounded in the current architecture)

- The daemon remains the only process that opens SQLite and the only process that authorizes privileged operations. The WebUI remains unprivileged and forwards fixed contracts over the Unix socket.
- Update check, download, verification, and staging run in the daemon (opt-in `update.enabled`) because the daemon owns `/var/lib/nginx-guard` and the audit trail. The daemon gains an outbound HTTPS client only for the configured manifest URL; this is a new, explicitly configured trust boundary.
- The actual file replacement and service restart require root and run in a separate `nginx-guard-update` helper invoked by a root-owned systemd oneshot unit. The daemon authorizes the apply and writes a bounded authorization marker; the helper re-verifies the marker and bundle before acting.
- Release artifacts are described by a signed manifest (Ed25519) plus SHA-256 checksums. Checksum-only verification is insufficient for a self-update path.
- The apply procedure is health-gated: it backs up the database and current binaries/assets, stops the WebUI then the daemon, swaps the version, restarts the daemon, waits for readiness, then starts the WebUI. A failed readiness check triggers automatic rollback.
- The feature is disabled by default (`update.enabled: false`), consistent with the project's safe-defaults rule. Enabling it is an explicit operator action.

### Open questions (must be resolved before Phase U3)

- **Q1 — Apply authority (resolved):** `admin` role for the request, root-owned helper for execution.
- **Q2 — Release source:** GitHub Releases, a self-hosted HTTPS manifest, or an air-gapped local manifest file? Recommendation: configurable HTTPS manifest URL with an optional local-file mode.
- **Q3 — Signing key custody:** Who holds the Ed25519 release key, and how is it rotated? Recommendation: a project release key stored in CI secrets, with the public key pinned in the daemon configuration.
- **Q4 — Apply trigger (resolved):** a `.path` unit watching a daemon-written, signed authorization marker, so the WebUI/CLI never need root.
- **Q5 — Layout (resolved):** versioned layout (`versions/<v>` + `current` symlink) for atomic rollback; migrate the installer and units.
- **Q6 — Delivery channel:** Self-update bundle or a `.deb` package? Recommendation: self-update bundle for v1, with `.deb` as a future alternative.
- **Q7 — Rollback retention:** Keep one previous version or N versions? Recommendation: keep the current and one previous version, bounded by disk-space checks.
- **Q8 — Migration policy:** Forward-only migrations with a pre-update backup and a preflight against a copied database. Recommendation: refuse downgrade; roll back binaries only, never the schema.

### Phase U0: Design gate and contracts

#### UPD-001: Decide and document the privileged apply mechanism

- **Status:** Complete
- **Decision:** The `admin` role requests the apply; a root-owned `nginx-guard-update` helper executes it. A root-owned systemd `.path` unit watches a daemon-written, signed authorization marker. The install layout is versioned (`versions/<version>` + `current` symlink). See `docs/ARCHITECTURE.md` §15 and `docs/MERGE-PRESERVATION.md` §2.4.
- **Objective:** Resolve Q1, Q4, and Q5 and record the decision before any privileged code is written.
- **Files affected:** `docs/ARCHITECTURE.md`, `docs/SPECIFICATION.md`, `docs/MERGE-PRESERVATION.md`, `docs/ROADMAP.md`.
- **Implementation details:** Document the trust boundary between the daemon (authorization) and the root helper (execution), the authorization marker format, the systemd `.path`/`.service` units, and the versioned layout. Record rejected alternatives.
- **Dependencies:** None.
- **Acceptance criteria:** The decision is documented, alternatives and trade-offs are recorded, and the security invariants (daemon-only privilege, no arbitrary shell, no WebUI root) are explicitly preserved.
- **Tests:** Documentation review only.
- **Verification:** `git diff -- docs/ARCHITECTURE.md docs/SPECIFICATION.md docs/MERGE-PRESERVATION.md` shows the decision.
- **Risks:** An unresolved decision blocks Phase U3; do not start U3 before this task is complete.

#### UPD-002: Define the release manifest schema and signing model

- **Status:** Pending
- **Objective:** Define a versioned, signed release manifest that describes the bundle, its artifacts, checksums, compatibility, and build metadata.
- **Files affected:** `docs/SPECIFICATION.md`, `docs/RELEASE.md`, `internal/update/manifest.go` (new), `deploy/release/build.sh`, `deploy/release/verify.sh`.
- **Implementation details:** Manifest fields: `schema_version`, `version`, `commit`, `build_date`, `channel` (`stable`/`prerelease`), `min_schema_version`, `max_schema_version`, `arch`, `artifacts[]` (`name`, `sha256`, `size`), and `signature`. Canonical JSON encoding for signing. Ed25519 detached signature over the canonical manifest bytes. Document public-key pinning and rotation.
- **Dependencies:** UPD-001.
- **Acceptance criteria:** The manifest schema is documented, canonicalization is deterministic, and the signing/verification contract is unambiguous.
- **Tests:** Golden manifest fixtures; canonicalization stability test.
- **Verification:** `go test ./internal/update/...` (once implemented).
- **Risks:** Non-canonical JSON breaks signature verification across builds; pin the encoding.

#### UPD-003: Define the update state machine, config schema, and durable state

- **Status:** Pending
- **Objective:** Define the update lifecycle states, the `update:` configuration section, and the durable state needed for status, history, and rollback.
- **Files affected:** `docs/SPECIFICATION.md`, `docs/SCHEMA.md`, `internal/config/config.go`, `internal/config/validate.go`, `internal/store/store.go`, `internal/store/sqlite/migrations/0005_update_state.sql` (new), `internal/store/sqlite/repositories.go`.
- **Implementation details:** States: `disabled`, `idle`, `checking`, `available`, `downloading`, `staged`, `applying`, `applied`, `failed`, `rolled_back`. Config: `update.enabled`, `update.manifest_url`, `update.channel`, `update.pinned_version`, `update.staging_dir`, `update.max_bundle_bytes`, `update.check_interval`, `update.public_key`, `update.allow_prerelease`. Durable tables: `update_state` (single row: current/staged version, staged path, staged SHA-256, state, last check, last error) and `update_history` (append-only: from/to version, state, actor, timestamps, detail). Migration `0005_update_state` is forward-only.
- **Dependencies:** UPD-001, UPD-002.
- **Acceptance criteria:** The state machine, config bounds, and schema are documented; validation rejects unsafe values; the migration is forward-only and tested against a fresh and upgraded database.
- **Tests:** Config validation tests; migration upgrade test from `0004` to `0005`; repository tests.
- **Verification:** `go test ./internal/config/... ./internal/store/sqlite/...`.
- **Risks:** Schema churn; keep the tables minimal and append-only.

### Phase U1: Release manifest, signing, and verification

#### UPD-010: Implement manifest parsing, validation, and semantic version comparison

- **Status:** Complete
- **Objective:** Parse and validate the signed manifest and compare versions safely.
- **Files affected:** `internal/update/manifest.go` (new), `internal/update/manifest_test.go` (new).
- **Implementation details:** Strict JSON decoding with unknown-field rejection; validate required fields, artifact names, sizes, SHA-256 format, architecture, and channel. Implement semantic-version parsing and comparison without a new dependency (or justify a pinned dependency). Reject downgrades unless `update.pinned_version` explicitly requests one.
- **Dependencies:** UPD-002.
- **Acceptance criteria:** Malformed, unknown-field, oversized, and wrong-architecture manifests are rejected with stable errors; version comparison is deterministic.
- **Tests:** Table-driven tests for valid/invalid manifests, prerelease ordering, and downgrade refusal.
- **Verification:** `go test ./internal/update/...`.
- **Risks:** Semver edge cases; cover them with fixtures.

#### UPD-011: Implement Ed25519 signature and SHA-256 verification

- **Status:** Complete
- **Objective:** Verify the manifest signature and every artifact checksum before staging.
- **Files affected:** `internal/update/verify.go` (new), `internal/update/verify_test.go` (new).
- **Implementation details:** Use `crypto/ed25519` and `crypto/sha256` from the standard library. Verify the detached signature over canonical manifest bytes with the configured public key. Verify each artifact's SHA-256 and size while streaming to the staging file. Reject unsigned, tampered, truncated, or oversized artifacts.
- **Dependencies:** UPD-010.
- **Acceptance criteria:** Tampered manifests and artifacts are refused; verification is streaming and bounded; no secret is logged.
- **Tests:** Tamper tests for manifest and artifact bytes; wrong-key test; truncated-stream test.
- **Verification:** `go test ./internal/update/...`.
- **Risks:** TOCTOU between verification and apply; re-verify in the helper before swapping.

#### UPD-012: Implement bundle layout validation and bounded size checks

- **Status:** Complete
- **Objective:** Validate that the staged bundle contains exactly the expected files and no unsafe paths.
- **Files affected:** `internal/update/bundle.go` (new), `internal/update/bundle_test.go` (new).
- **Implementation details:** Reject absolute paths, `..` traversal, symlinks, hardlinks, device files, and unexpected entries. Require `bin/nginx-guard`, `bin/nginx-guardd`, `bin/nginx-guard-web`, `web/index.html`, the systemd units, the tmpfiles file, and the configuration templates. Enforce `update.max_bundle_bytes` and a per-file cap. Check available disk space before staging.
- **Dependencies:** UPD-010.
- **Acceptance criteria:** Path-traversal, symlink, and oversized bundles are refused; the expected layout is enforced.
- **Tests:** Malicious archive fixtures; disk-space simulation.
- **Verification:** `go test ./internal/update/...`.
- **Risks:** Archive extraction vulnerabilities; prefer a typed, allowlisted extraction over a generic unzip.

#### UPD-013: Generate and publish the signed manifest in the release pipeline

- **Status:** Complete
- **Objective:** Make every release produce a signed manifest and checksums, and verify them in CI.
- **Files affected:** `cmd/nginx-guard-release/main.go` (new), `cmd/nginx-guard-release/main_test.go` (new), `deploy/release/build.sh`, `deploy/release/verify.sh`, `.github/workflows/release.yml`, `docs/RELEASE.md`.
- **Implementation details:** After building `dist/`, generate `release.json` with artifact checksums and sizes, sign it with the CI-held Ed25519 key, and write `release.json.sig`. Extend `verify.sh` to verify the signature and checksums. Publish `release.json`, `release.json.sig`, the tarball, and the checksum file. Keep the existing tarball/checksum contract for backward compatibility. The `cmd/nginx-guard-release` build tool reuses the `internal/update` schema and signing contract; it is not part of the installed bundle.
- **Dependencies:** UPD-010, UPD-011.
- **Acceptance criteria:** A clean release build produces a verifiable manifest; CI fails on a bad signature or checksum mismatch.
- **Tests:** Shell syntax checks; a local build/verify run; a tamper test in CI; `go test ./cmd/nginx-guard-release/...`.
- **Verification:** `./deploy/release/build.sh && ./deploy/release/verify.sh dist`.
- **Risks:** Key leakage; store the private key only in CI secrets and never in the repository.

### Phase U2: Update check and staging

#### UPD-020: Implement the update checker

- **Status:** Complete
- **Objective:** Check the configured manifest source for a newer compatible release.
- **Files affected:** `internal/update/checker.go` (new), `internal/update/checker_test.go` (new), `internal/config/config.go`, `internal/config/validate.go`, `internal/config/load.go`, `configs/config.example.yaml`.
- **Implementation details:** Inject an `*http.Client` with timeouts, a clock, and a manifest source (HTTPS URL or local file). Enforce HTTPS, a bounded response size, a redirect policy that stays on the configured host, and a request timeout. Compare the manifest version with `build.Version` and the configured channel/pin. Return a typed `Availability` result. Never auto-apply. The checker reuses `ParseManifest`, `VerifyManifest`, `CheckCompatibility`, and `ParseVersion`; it adds `update.max_manifest_bytes` (default 1 MiB, bounded to 16 MiB) for the manifest response bound.
- **Dependencies:** UPD-010, UPD-011, UPD-003.
- **Acceptance criteria:** The checker reports `up_to_date`, `available`, `pinned`, `incompatible`, or `error` with stable reason codes; it never mutates state.
- **Tests:** Table-driven tests with a fake HTTP server and a fake clock; timeout and oversized-response tests.
- **Verification:** `go test ./internal/update/... ./internal/config/...`; `go vet ./...`; `go build ./...`.
- **Risks:** SSRF via a misconfigured URL; validate the scheme/host and document the trust boundary.

#### UPD-021: Implement bounded download and staging

- **Status:** Complete
- **Objective:** Download, verify, and stage a complete bundle atomically.
- **Files affected:** `internal/update/stage.go` (new), `internal/update/stage_test.go` (new).
- **Implementation details:** Stream the artifact to a temporary file under `update.staging_dir`, verify SHA-256 and size, extract into a versioned staging directory with the allowlisted layout, write a `staged.json` marker with the manifest hash and artifact hashes, and atomically rename the staging directory into place. Enforce disk-space and bundle-size bounds. Clean up partial staging on failure.
- **Dependencies:** UPD-011, UPD-012, UPD-020.
- **Acceptance criteria:** A verified bundle is staged atomically; a failed download or verification leaves no partial staging; concurrent staging is serialized.
- **Tests:** Success, checksum mismatch, disk-full simulation, concurrent-stage test.
- **Verification:** `go test ./internal/update/...`.
- **Risks:** Disk exhaustion; check free space and bound the bundle.
- **Completion note:** `internal/update.Stager` streams the bundle archive to a bounded temporary file, validates the archive layout, extracts into a temporary versioned directory, verifies every extracted file against the manifest artifacts (`VerifyBundle`), validates the directory (`ValidateBundleDirectory`), writes a `staged.json` marker with the canonical manifest hash and artifact hashes, and atomically renames the directory into `staging_dir/versions/<version>`. It enforces `update.max_bundle_bytes` and a free-disk-space check, removes all partial state on failure, and serializes concurrent staging with a mutex. Tests cover success, checksum mismatch, disk-full simulation, oversized bundle, invalid manifest, and concurrent staging.


#### UPD-022: Add the `update:` configuration section and validation

- **Status:** Pending
- **Objective:** Add the opt-in update configuration with safe defaults and strict validation.
- **Files affected:** `internal/config/config.go`, `internal/config/validate.go`, `internal/config/config_test.go`, `configs/config.example.yaml`, `docs/SCHEMA.md`.
- **Implementation details:** Add `UpdateConfig` with the fields from UPD-003. Default `enabled: false`. Validate the manifest URL scheme, the staging directory (absolute, not a symlink, within the daemon's writable boundary), the public key (base64 Ed25519), the channel, the bounds, and the check interval. Reject `enabled: true` without a manifest URL and public key.
- **Dependencies:** UPD-003.
- **Acceptance criteria:** Invalid or unsafe update configuration fails validation before daemon start; the example config documents the opt-in.
- **Tests:** Config validation tests for each field and bound.
- **Verification:** `go test ./internal/config/...`; `go run ./cmd/nginx-guard config validate --file ./configs/config.example.yaml`.
- **Risks:** A misconfigured staging path could escape the daemon boundary; validate it strictly.

#### UPD-023: Add daemon update service and control routes

- **Status:** Complete
- **Objective:** Expose update status, check, and download through the daemon's versioned control API.
- **Files affected:** `internal/app/daemon.go`, `internal/app/update.go` (new), `internal/control/dto.go`, `internal/control/server.go`, `internal/control/client.go`, `internal/control/server_test.go`.
- **Implementation details:** Add `GET /v1/update` (status), `POST /v1/update/check`, and `POST /v1/update/download`. Status is readable by any authenticated role; check/download require `admin` (or a new `PermissionManageUpdates`). Record audit entries for check/download. Bound the response and never return the manifest URL, staging path, or raw artifact bytes. Add the routes to `allowedForwardPath` and `webAPIPath`.
- **Dependencies:** UPD-020, UPD-021, UPD-022.
- **Acceptance criteria:** The routes are typed, authorized, bounded, and audited; the WebUI can forward them; the daemon never returns filesystem paths.
- **Tests:** Control server tests for auth, method, size, and error behavior; client tests.
- **Verification:** `go test ./internal/control/... ./internal/app/...`.
- **Risks:** Route sprawl; keep the contract minimal and versioned.
- **Completion note:** `internal/app.UpdateService` reads the durable `update_state` row for status, runs the existing `update.Checker` for check, and verifies/stages a bundle through the existing `update.Stager` for download. `GET /v1/update` requires an authenticated read principal; `POST /v1/update/check` and `POST /v1/update/download` require `admin` through the new `auth.PermissionManageUpdates` and record `update.check`/`update.download` audit entries plus append-only `update_history` rows. The transport DTOs expose only the lifecycle state, availability, and staged version/hash; the staging path and manifest URL are never returned. The routes are added to `allowedForwardPath` and `webAPIPath`. The checker gains a `Manifest` accessor that reuses its fetch/parse/verify path. Tests cover authentication, admin authorization, method rejection, disabled-feature conflict, client calls, and path non-exposure.

#### UPD-024: Add CLI `update status|check|download` commands

- **Status:** Complete
- **Objective:** Let operators inspect and stage updates from the CLI.
- **Files affected:** `internal/cli/root.go`, `internal/cli/root_test.go`.
- **Implementation details:** Add `nginx-guard update status|check|download [--socket PATH] [--output text|json]`. Use the typed control client. Print version, channel, availability, staged version, and last error. Do not print the manifest URL or staging path.
- **Dependencies:** UPD-023.
- **Acceptance criteria:** The commands return stable text/JSON and clear errors; they never apply an update.
- **Tests:** CLI tests with a fake control server.
- **Verification:** `go test ./internal/cli/...`.
- **Risks:** Output drift; keep the JSON contract stable.
- **Completion note:** `runUpdate` dispatches `status`, `check`, and `download` to the existing `control.Client` `UpdateStatus`, `CheckUpdate`, and `DownloadUpdate` methods; no client or route logic is duplicated. `status` prints enabled/state/current version/staged version/channel/last check/last error/updated; `check` prints status/reason/current version/manifest version/channel/pinned version/checked/detail; `download` reads the release bundle from standard input and prints state/version/manifest hash/staged time. JSON output reuses the `control.UpdateStatusResponse`, `control.UpdateAvailabilityResponse`, and `control.UpdateDownloadResponse` envelopes. The commands never apply or roll back an update and never print the manifest URL or staging path. Tests start a fake Unix-socket control server and cover text output, stable JSON, bundle forwarding, the disabled-feature error, and rejection of an unknown subcommand (including `apply`).

### Phase U3: Privileged apply and rollback

#### UPD-030: Add the `nginx-guard-update` helper and systemd units

- **Status:** Complete
- **Objective:** Provide a root-owned, narrowly scoped executor for the apply and rollback steps.
- **Files affected:** `cmd/nginx-guard-update/main.go` (new), `internal/update/apply.go` (new), `deploy/update/nginx-guard-update.service` (new), `deploy/update/nginx-guard-update.path` (new), `deploy/systemd/nginx-guard.tmpfiles`, `deploy/deploy_test.go`.
- **Implementation details:** The helper accepts only a staging directory and an authorization marker path; it re-verifies the marker, manifest signature, and artifact checksums. The `.path` unit watches the daemon-written authorization marker; the `.service` unit is `Type=oneshot`, `User=root`, `ProtectSystem=strict`, with `ReadWritePaths` limited to the install and staging directories. The helper never accepts arbitrary commands or paths.
- **Dependencies:** UPD-001, UPD-021.
- **Acceptance criteria:** The helper refuses an invalid marker or bundle; the units are verified with `systemd-analyze verify`; the helper has no shell path.
- **Tests:** Helper unit tests with a fake filesystem; deployment artifact tests.
- **Verification:** `go test ./internal/update/... ./deploy/...`; `systemd-analyze verify deploy/update/*.service`.
- **Risks:** A root helper is a high-value target; keep its input surface minimal and re-verify everything.
- **Completion note:** `cmd/nginx-guard-update` accepts only `--staging-dir` and `--marker`, reads the pinned release public key from the fixed root-owned `/etc/nginx-guard/update-public-key`, and never invokes a shell. `internal/update.Executor` strictly parses the bounded authorization marker, rejects stale or future-dated markers, binds the marker to the staged `staged.json` marker and canonical manifest hash, verifies the detached manifest signature with the pinned key, re-verifies every artifact checksum with `VerifyBundle`, and validates the staged directory with `ValidateStagedBundleDirectory` (a thin reuse of `ValidateBundleDirectory` that also accepts the stager's `staged.json`). `Execute` dispatches `apply`/`rollback` and returns `ErrApplyNotImplemented`/`ErrRollbackNotImplemented` after successful verification; the procedures themselves remain UPD-031/UPD-034. `deploy/update/nginx-guard-update.service` is `Type=oneshot`, `User=root`, `ProtectSystem=strict`, with `ReadWritePaths` limited to the install and staging directories; `deploy/update/nginx-guard-update.path` watches the marker. `deploy/systemd/nginx-guard.tmpfiles` creates `/var/lib/nginx-guard/updates`. Tests cover valid verification, invalid/stale/future markers, tampered manifests and artifacts, unexpected staged files, hash/version mismatches, oversized markers, dispatch, option validation, helper argument refusal, and deployment artifacts. `systemd-analyze verify` passes against a disposable fake root because the helper binary is not installed on the development host; the plain command reports the same missing-executable warning as the existing daemon/WebUI units.

#### UPD-031: Implement the apply procedure

- **Status:** Complete
- **Objective:** Apply a staged bundle safely with backup, swap, restart, and health gating.
- **Files affected:** `internal/update/apply.go`, `internal/update/apply_test.go`, `deploy/systemd/nginx-guardd.service`, `deploy/systemd/nginx-guard-web.service`, `deploy/debian/install.sh`.
- **Implementation details:** Steps: re-verify; back up the database (using the documented SQLite backup procedure) and the current binaries/assets; stop `nginx-guard-web` then `nginx-guardd`; swap the versioned layout (or snapshot/restore for the flat layout); `systemctl daemon-reload` if units changed; start `nginx-guardd`; poll `/readyz` with a bounded timeout; start `nginx-guard-web`; write a result file. On any failure, restore the previous version and restart. The helper must be idempotent and must not flush firewall state.
- **Dependencies:** UPD-030.
- **Acceptance criteria:** A successful apply restarts both services into the new version; a failed readiness check rolls back automatically; the database is backed up before migration.
- **Tests:** Apply/rollback tests with fake service commands; migration preflight test; idempotency test.
- **Verification:** `go test ./internal/update/...`; a disposable VM end-to-end test in UPD-052.
- **Risks:** A crash mid-swap; the versioned layout and snapshot make recovery deterministic.
- **Completion note:** `internal/update.Applier` re-verifies through the existing `Executor`, stops the WebUI then the daemon, copies the SQLite database and its `-wal`/`-shm` sidecars into `/var/backups/nginx-guard/<timestamp>/` (the documented stop-then-backup procedure), installs the verified bundle into `versions/<version>` under the binary and asset roots, atomically flips the `current` symlinks, installs changed systemd units, runs `systemctl daemon-reload`, starts the daemon, polls `/readyz` with a bounded timeout, then starts the WebUI. On any failure it restores the previous `current` target (or the flat-layout snapshot), restarts both services, and writes a bounded `result.json`. Applying the already-current version is a no-op success. The helper never opens SQLite, never invokes a shell, and never touches nftables. The systemd units and Debian installer now use the versioned `current` layout; the update helper unit gains write access to `/etc/systemd/system` and `/var/backups/nginx-guard`. Tests cover successful apply, readiness-failure rollback, idempotency, database backup, and option validation with fake service commands.

#### UPD-032: Add the daemon apply authorization route and marker

- **Status:** Complete
- **Objective:** Let an authorized admin request an apply, with explicit confirmation and a signed marker.
- **Files affected:** `internal/app/update.go`, `internal/app/daemon.go`, `internal/control/dto.go`, `internal/control/server.go`, `internal/control/client.go`, `internal/auth/auth.go`, `internal/update/stage.go`, `internal/web/server.go`.
- **Implementation details:** Add `POST /v1/update/apply` requiring `admin`, CSRF, and an explicit `confirm: true` body. The daemon re-verifies the staged bundle, writes an authorization marker (bundle hash, version, nonce, timestamp, actor) to the staging directory, and records an audit entry. The marker is the only input the root helper trusts. Add `PermissionManageUpdates` to `auth.Authorize` for `admin` only.
- **Dependencies:** UPD-023, UPD-030.
- **Acceptance criteria:** Only an admin can request an apply; the marker is bounded and signed; the daemon never executes the apply itself.
- **Tests:** Auth/CSRF/confirmation tests; marker format test.
- **Verification:** `go test ./internal/control/... ./internal/auth/... ./internal/app/...`; `go vet ./...`; `go build ./...`.
- **Risks:** A forged marker; sign it and re-verify in the helper.
- **Completion note:** `UpdateService.ApplyUpdate` requires the opt-in feature, an authenticated actor, and `confirm: true`; it reads the durable `staged` state, re-verifies the staged directory against `staged.json`, the signed `release.json`, the detached `release.json.sig`, the canonical manifest hash, and every artifact checksum, then writes a bounded `authorization.json` marker atomically with mode `0600`. The marker contains `schema_version`, `operation: apply`, the target version, the canonical manifest hash, a random nonce, an RFC3339 timestamp, and the actor. The daemon records `update.apply` audit and append-only history, moves the durable state to `applying`, and never executes the apply procedure. `POST /v1/update/apply` requires `admin` through `PermissionManageUpdates` and CSRF for browser peers, rejects unknown JSON fields, and returns stable `confirmation_required`/`update_not_staged`/`update_disabled` errors. The route is added to `allowedForwardPath` and `webAPIPath`. `internal/update` exports `ManifestHash` and `StagedMarkerSchemaVersion` so the daemon reuses the staging contract instead of duplicating it. Tests cover admin/CSRF/confirmation enforcement, unknown-field rejection, disabled and not-staged states, marker format and permissions, tampered bundles, and staged paths outside the versioned staging directory.

#### UPD-033: Record durable update state and audit

- **Status:** Complete
- **Objective:** Persist update history and expose it through status and audit.
- **Files affected:** `internal/app/update.go`, `internal/app/daemon.go`, `internal/app/update_test.go`, `internal/store/sqlite/repositories.go`, `internal/store/sqlite/repositories_test.go`, `internal/store/store.go`, `internal/update/apply.go`.
- **Implementation details:** On daemon start, read the helper's result file and record `applied`/`failed`/`rolled_back` in `update_history` and `audit_log`. Update `update_state` with the current version and last result. Never store the manifest URL, staging path, or artifact bytes in audit.
- **Dependencies:** UPD-003, UPD-031.
- **Acceptance criteria:** Update history survives restart; audit records are immutable; no sensitive path is stored.
- **Tests:** Repository tests; restart recovery test.
- **Verification:** `go test ./internal/store/sqlite/... ./internal/app/...`.
- **Risks:** Duplicate history rows on restart; make the result-file read idempotent.
- **Completion note:** `UpdateService.Recover` runs during daemon construction. It reads the bounded `update.staging_dir/result.json` written by the privileged helper, validates the schema version, state (`applied`/`failed`/`rolled_back`), and version strings, and records the outcome through the new atomic `UpdateRepository.RecordResult`. `RecordResult` writes one `update_history` row, one `audit_log` row (`update.result`, target type `update`, reason = state), and the updated `update_state` row in a single transaction; it is idempotent because the history ID is a stable SHA-256 of the result content and a duplicate returns `store.ErrConflict`. `Recover` removes the result file after recording and quarantines a malformed file as `result.json.invalid` so it is not re-parsed on every start. `update_state` keeps the current version (`Version` for `applied`, `PreviousVersion` for `failed`/`rolled_back`), clears the staged fields, and stores the failure detail as `last_error`. `GET /v1/update` now includes a bounded `history` list (newest first) built from the existing `ListHistory`, so the status route exposes the durable history without a new route. The helper writes `result.json` mode `0644` so the unprivileged daemon can read it despite the helper's restrictive umask; the file contains no secrets. Tests cover atomic/idempotent repository recording and a three-start restart recovery that verifies history, audit, state, file removal, and no duplicate rows.

#### UPD-034: Implement rollback and retention

- **Status:** Complete
- **Objective:** Let an admin roll back to the previous version and bound retained versions.
- **Files affected:** `internal/update/apply.go`, `internal/app/update.go`, `internal/control/server.go`, `internal/control/client.go`, `internal/cli/root.go`.
- **Implementation details:** Add `POST /v1/update/rollback` (admin, CSRF, confirmation) and `nginx-guard update rollback --yes`. The helper restores the previous versioned layout and restarts. Retain the current and one previous version; delete older staged/rollback directories after a successful apply, bounded by disk-space checks.
- **Dependencies:** UPD-031, UPD-032.
- **Acceptance criteria:** Rollback restores the previous version and readiness; retention is bounded; rollback is audited.
- **Tests:** Rollback test; retention test.
- **Verification:** `go test ./internal/update/...`.
- **Risks:** Rolling back binaries without rolling back the schema; document that migrations are forward-only and rollback is binary-only.
- **Completion note:** `Applier.Rollback` restores the immediately previous versioned install: it confirms the `current` symlink matches the authorized version, selects the highest installed version below it (or the highest remaining version), verifies the previous version's binaries and WebUI assets, stops the WebUI then the daemon, backs up the database, flips the `current` symlinks, starts the daemon, waits for readiness, then starts the WebUI. A failed readiness check flips back to the version it rolled back from and restarts both services. `Applier.pruneVersions` runs after a successful apply or rollback and removes every safe version directory except the current and one previous version under the binary, asset, and staging roots; it is bounded to 16 removals per root and ignores individual removal errors. `UpdateService.RollbackUpdate` requires `admin`, CSRF for browser peers, and `confirm: true`; it requires durable state `applied`, re-verifies the staged bundle for the currently installed version, writes the bounded `authorization.json` marker with `operation: rollback`, records `update.rollback` audit and history, and moves the durable state to `applying`. The helper's `Executor.Execute` dispatches `rollback` to `Applier.Rollback` and writes a `rolled_back` result; `UpdateService.Recover` records it and sets the current version to the restored version. `POST /v1/update/rollback` and `nginx-guard update rollback --yes` reuse the existing UPD-032 authorization pattern and the typed control client. Migrations remain forward-only; rollback restores binaries only. Tests cover rollback success, missing previous version, readiness failure restore, retention pruning, executor dispatch, control-route authorization/CSRF/confirmation, CLI confirmation and output, and daemon marker/audit/state behavior.

### Phase U4: WebUI and CLI workflows

#### UPD-040: Add CLI `update apply` command

- **Status:** Complete
- **Objective:** Complete the CLI update workflow.
- **Files affected:** `internal/cli/root.go`, `internal/cli/root_test.go`, `README.md`.
- **Implementation details:** Add `nginx-guard update apply --yes` with `--output text|json`. Require `--yes` for non-interactive use. Print the staged version, confirmation, and result. Update the usage text. The rollback command is delivered by UPD-034.
- **Dependencies:** UPD-032, UPD-034.
- **Acceptance criteria:** The command requires explicit confirmation, returns stable output, and never bypasses the daemon.
- **Tests:** CLI tests.
- **Verification:** `go test ./internal/cli/...`.
- **Risks:** Accidental apply; require `--yes` and a typed confirmation.
- **Completion note:** `runUpdate` now dispatches `apply` to `applyUpdate`, which reuses the existing `control.Client.ApplyUpdate` method added by UPD-032 and sends `control.UpdateApplyRequest{Confirm: true}`. The command requires `--yes` and returns the same usage error as the other confirmed mutations when it is absent. Text output prints `CONFIRMED true`, the resulting `STATE`, the `STAGED VERSION`, the `MANIFEST HASH`, and the `ISSUED` time; JSON output reuses the `control.UpdateApplyResponse` envelope. The command never executes the apply itself, never bypasses the daemon, and never prints the manifest URL or staging path. The `update` usage strings and `printUsage` now list `apply` alongside `status|check|download|rollback`. Tests start a fake Unix-socket control server and cover the missing-`--yes` usage error, text output, stable JSON, the `confirm: true` body, the disabled-feature error, and rejection of an unknown subcommand.

#### UPD-041: Add the WebUI update view and API client

- **Status:** Complete
- **Objective:** Let an admin check, stage, apply, and roll back from the WebUI.
- **Files affected:** `web/src/api.ts`, `web/src/contracts.ts`, `web/src/main.ts`, `web/src/router.ts`, `web/src/main.test.ts`, `internal/web/server.go`, `internal/control/client.go`.
- **Implementation details:** Add update contracts (`UpdateStatus`, `UpdateAvailability`, `UpdateHistory`), API methods, a `system`-route update section (or a new `update` route), and admin-only controls with explicit confirmation. Show current version, available version, channel, staged state, last result, and rollback. Hide controls for non-admins but enforce server-side authorization. Add the new routes to `webAPIPath`.
- **Dependencies:** UPD-023, UPD-032, UPD-034.
- **Acceptance criteria:** The WebUI shows update state and admin controls; non-admins see read-only status; errors and degraded states are clear.
- **Tests:** Frontend tests for the update view and API client; web server route tests.
- **Verification:** `pnpm --dir web test`; `pnpm --dir web build`.
- **Risks:** UI-only authorization; the daemon remains authoritative.
- **Completion note:** The WebUI adds a dedicated `update` route with typed `UpdateStatus`, `UpdateAvailability`, and `UpdateHistory` contracts and `updateStatus`, `checkUpdate`, `downloadUpdate`, `applyUpdate`, and `rollbackUpdate` API methods. The view shows the current version, staged version, channel, last check, last result, availability detail, and bounded durable history. Administrators get check, bundle staging, apply, and rollback controls with explicit confirmation; non-admins see a read-only status and a permission note. The daemon remains authoritative for `admin` authorization, CSRF, and confirmation. `internal/web/server.go` already listed the update routes in `webAPIPath`; it now accepts `application/octet-stream` for `/v1/update/download` and streams the bundle to the daemon through the new `control.Client.ForwardStream`, preserving the session and CSRF headers without buffering the bundle in the WebUI process. Tests cover the router, API client (including the binary staging request), admin controls, viewer read-only presentation, and the web server status/download forwarding path.

#### UPD-042: Add progress, error, and degraded states

- **Status:** Complete
- **Objective:** Make the update workflow observable and safe to operate.
- **Files affected:** `web/src/main.ts`, `web/src/styles.css`, `internal/app/update.go`.
- **Implementation details:** Show `checking`, `downloading`, `staged`, `applying`, `applied`, `failed`, and `rolled_back` states with bounded polling. Show the last error code without exposing paths or secrets. Disable apply while an update is in flight.
- **Dependencies:** UPD-041.
- **Acceptance criteria:** The UI never shows a stale success; a failed apply shows the rollback result.
- **Tests:** Frontend state tests.
- **Verification:** `pnpm --dir web test`.
- **Risks:** Polling storms; reuse the existing bounded polling.
- **Completion note:** The WebUI update view renders a state banner for every durable lifecycle state (`checking`, `downloading`, `staged`, `applying`, `applied`, `failed`, `rolled_back`) and keeps the existing focus panel, availability, and history sections. While an update is in flight (`checking`, `downloading`, `applying`) the view starts a dedicated bounded poll of `GET /v1/update` every two seconds for at most 150 attempts (five minutes) and stops when the state settles; the existing 30-second route poll is unchanged. A poll failure during an in-flight state keeps the last known state and shows a "waiting for the daemon" notice instead of replacing the view with a hard error, so a daemon restart during apply never shows a stale success. Apply, check, stage, and rollback controls are disabled while an update is in flight, and a local `submitting` guard prevents double-clicks. `internal/app/update.go` adds a stable, non-sensitive `last_error_code` to `UpdateStatus`, derived from the durable last error by mapping the checker's stable detail strings and the helper's documented failure keywords to codes, and sanitizes `last_error` before it leaves the daemon so no staging or install path reaches the browser. A failed apply shows the restored version and the durable rollback result in the history. Tests cover the in-flight banner and disabled controls, the failed-apply rollback result and error code, the bounded polling start/stop behavior, and the `updateErrorCode` mapping. Verification: `pnpm --dir web test` (19 tests), `pnpm --dir web build`, `go test ./internal/app/...`, `go vet ./...`, `go build ./...`.

### Phase U5: Hardening, testing, and documentation

#### UPD-050: Add unit, integration, and regression tests

- **Status:** Complete
- **Objective:** Cover the update domain end to end.
- **Files affected:** `internal/update/*_test.go`, `internal/control/server_test.go`, `internal/cli/root_test.go`, `web/src/main.test.ts`, `deploy/deploy_test.go`.
- **Implementation details:** Cover manifest parsing, signature tamper, checksum mismatch, path traversal, oversized bundles, disk-full, concurrent staging, apply/rollback, migration preflight, restart recovery, auth/CSRF/role checks, and CLI/WebUI contracts.
- **Dependencies:** UPD-010 through UPD-042.
- **Acceptance criteria:** The new tests pass and cover the security-critical paths.
- **Tests:** As listed.
- **Verification:** `go test ./...`, `go test -race ./...`, `pnpm --dir web test`.
- **Risks:** Flaky filesystem tests; use temp directories and fakes.
- **Completion note:** The update domain is covered end to end. Existing suites already covered manifest parsing, signature tamper, checksum mismatch, path traversal, oversized bundles, disk-full, concurrent staging, apply/rollback, restart recovery, auth/CSRF/role checks, and the CLI/WebUI contracts. UPD-050 adds the remaining security-critical gaps in `internal/update`: the migration-preflight backup safety (a failed database backup aborts before the version swap and restarts the services), apply restore on install/systemd-reload/daemon-start/WebUI-start failure, the flat (non-versioned) layout snapshot-and-upgrade path, database `-wal`/`-shm` sidecar backup, detached `release.json.sig` mismatch, symlinked staged-directory refusal, authorization-marker freshness (stale/future/skew/bad timestamp), stager context cancellation and atomic re-staging of the same version, invalid-gzip and total-size-bound bundle rejection, and artifact read-error handling. Verification: `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l ./cmd ./internal ./deploy ./tests` (clean), `pnpm --dir web test` (19 tests), `pnpm --dir web lint`, and `pnpm --dir web build` all pass.

#### UPD-051: Security review of the update path

- **Status:** Complete
- **Objective:** Review the new trust boundaries before release.
- **Files affected:** `docs/OPERATIONS.md`, `docs/SPECIFICATION.md`, `docs/ARCHITECTURE.md`.
- **Implementation details:** Review signature verification, key custody, HTTPS/redirect policy, path traversal, symlink/TOCTOU, disk exhaustion, marker forgery, root helper input surface, audit completeness, and the absence of arbitrary shell/paths. Record findings and fixes.
- **Dependencies:** UPD-050.
- **Acceptance criteria:** No unresolved high-severity finding; the review is documented.
- **Tests:** Manual review plus targeted tests.
- **Verification:** Documented review checklist.
- **Risks:** A missed TOCTOU; re-verify in the helper immediately before swap.
- **Completion note:** The review checklist and findings are recorded in `docs/ARCHITECTURE.md` §15 "Security review (UPD-051)". Two high-severity findings were fixed: (1) a TOCTOU where the helper verified the staged bundle but `Applier.Apply` copied from the daemon-writable staging directory without re-verifying the copied files — `Applier.verifyInstalledBundle` now re-verifies the installed binaries, WebUI assets, and systemd units against the signed manifest after the copy and before the symlink flip and `daemon-reload`; and (2) the helper unit's `RestrictAddressFamilies=AF_UNIX` blocked the loopback TCP readiness gate, so every apply would have rolled back — the unit now allows `AF_UNIX AF_INET AF_INET6`. Two lower-severity findings were also fixed: `update.ReadPublicKeyFile` rejects a non-regular, group/world-writable, or (when running as root) non-root-owned key file, and `readBoundedFile` now uses `Lstat` and rejects symlinks. Residual medium/low risks (failed verification not audited, release pipeline/installer not packaging the helper, applier not installing tmpfiles/config templates, unpruned database backups, marker not removed after processing) are documented with recommendations and do not block the review. Verification: `go test ./...`, `go test -race ./internal/update/...`, `go vet ./...`, `gofmt -l ./cmd ./internal ./deploy` (clean), and `systemd-analyze verify deploy/update/nginx-guard-update.service` (passes with the expected missing-executable warning on the development host).

#### UPD-052: End-to-end disposable VM/namespace test

- **Status:** Complete
- **Objective:** Prove the full update lifecycle on a disposable host.
- **Files affected:** `tests/update/` (new), `docs/VALIDATION.md`.
- **Implementation details:** In a disposable VM or namespace, install the current version, publish a signed newer bundle, check, download, stage, apply, verify readiness, and roll back. Confirm the database is preserved and migrations are forward-only. Never run against a developer or production host.
- **Dependencies:** UPD-050.
- **Acceptance criteria:** The end-to-end test passes and is reproducible.
- **Tests:** The end-to-end test itself.
- **Verification:** Documented command and result in `docs/VALIDATION.md`.
- **Risks:** Host contamination; use a disposable environment only.
- **Completion note:** `tests/update/e2e_test.go` re-executes itself under `unshare --user --map-root-user --mount --propagation private` and mounts disposable tmpfs filesystems over `/var`, `/usr/libexec`, `/usr/share`, and `/etc`. Inside that namespace it installs `v1.0.0`, seeds the production SQLite schema and durable state, publishes a signed `v1.1.0` bundle, runs the production `Checker` and `Stager`, then runs the real `nginx-guard-update` helper with a bounded authorization marker, a fixed-argument fake `systemctl`, and a real loopback `/readyz` endpoint. It asserts the applied result, the new `current` version, the installed unit, retention, the database backup, and the unchanged live database, then runs the helper again with a rollback marker and asserts the restored `v1.0.0` version and `rolled_back` result. It reopens the database through the production migration runner and asserts the schema version and migration count are unchanged and the seeded rows survive, confirming database preservation and forward-only migrations. The test skips when `unshare`, `go`, or the readiness port is unavailable and never falls back to the developer or production host paths. Verification: `go test ./tests/update/... -run TestUpdateLifecycleEndToEnd -v` passed; `go test ./...`, `go vet ./...`, and `gofmt -l ./cmd ./internal ./tests` passed. The evidence and limitations are recorded in `docs/VALIDATION.md`.

#### UPD-053: Update documentation

- **Status:** Complete
- **Objective:** Keep the project contract synchronized.
- **Files affected:** `README.md`, `CHANGELOG.md`, `docs/OPERATIONS.md`, `docs/RELEASE.md`, `docs/SPECIFICATION.md`, `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `docs/CODE_GRAPH.md`, `docs/MERGE-PRESERVATION.md`, `session.md`.
- **Implementation details:** Document the update workflow, configuration, security model, schema, package boundaries, runbook, and merge-preservation rules.
- **Dependencies:** UPD-050, UPD-051, UPD-052.
- **Acceptance criteria:** The documents match the implementation; no stale or duplicated documentation.
- **Tests:** Documentation review.
- **Verification:** `git diff -- docs README.md CHANGELOG.md`.
- **Risks:** Documentation drift; update in the same change as the code.
- **Completion note:** The project contract is synchronized with the implemented self-update lifecycle. `README.md` gains an M8 summary and a self-update workflow section covering the opt-in configuration, signed manifest, daemon/helper split, versioned layout, readiness-gated apply, and forward-only migrations. `docs/OPERATIONS.md` documents the helper units, key-file boundary, apply/rollback behavior, and the current packaging gap; `docs/RELEASE.md` records that the bundle does not yet include the helper, units, or public-key file; `docs/SPECIFICATION.md` §15/§16 and `docs/ARCHITECTURE.md` §15 describe the manifest, state machine, authorization marker, and security review; `docs/SCHEMA.md` corrects the persistence statement for `update_state.staged_path`; `docs/CODE_GRAPH.md` records the M8 package boundaries and the actual docs layout; and `docs/MERGE-PRESERVATION.md` records the full implemented task set and the packaging risk. Duplicated implementation-status paragraphs in `docs/ARCHITECTURE.md`, `docs/SPECIFICATION.md`, `docs/OPERATIONS.md`, `docs/CODE_GRAPH.md`, and `docs/MERGE-PRESERVATION.md` were collapsed. `session.md` records the task state. Verification: documentation review and `git diff -- docs README.md CHANGELOG.md`. The rollout/feature-flag/rollback runbook remains UPD-054.

#### UPD-054: Define rollout, feature flag, and rollback runbook

- **Status:** Complete
- **Objective:** Make the feature safe to enable in production.
- **Files affected:** `docs/OPERATIONS.md`, `docs/ROADMAP.md`.
- **Implementation details:** Document `update.enabled: false` by default, the enablement checklist, the signing-key setup, the apply/rollback runbook, and the emergency stop (disable the `.path` unit). Add the update release gate to section 5.
- **Dependencies:** UPD-053.
- **Acceptance criteria:** An operator can enable, operate, and disable the feature safely.
- **Tests:** Runbook review.
- **Verification:** Documentation review.
- **Risks:** Enabling without a verified key; require the checklist.
- **Completion note:** `docs/OPERATIONS.md` gains a "Self-update runbook (opt-in)" section covering the default-disabled state and safety model, the enablement checklist (validated host, signed release, helper/units/key installation, staging and backup directories, admin account, database backup, maintenance window, canary), the signing-key setup (CI-only private key, matching `update.public_key` and `/etc/nginx-guard/update-public-key`, release verification, rotation window), the lifecycle command/role table, the apply runbook (staged-state confirmation, automatic helper backup, readiness gate, next-start result recording, marker cleanup), the rollback runbook (applied-state requirement, retention, forward-only schema caveat, reviewed manual restore), and the emergency stop (disable the `.path` unit, let an in-flight helper finish, disable `update.enabled`, remove the marker, review before re-enabling). The runbook records that checks are operator-triggered because no background scheduler is implemented, and that the release bundle and installer do not yet package the helper, units, or key file. Section 5's update release gate gains the enablement, key-match, emergency-stop, and runbook-review criteria. Verification: documentation review and `git diff -- docs/OPERATIONS.md docs/ROADMAP.md`.

#### UPD-060: Add opt-in fetch-and-build update mode and WebUI progress bar

- **Status:** Complete
- **Objective:** Let an administrator choose between the signed online update and a fetch-and-build update from the configured repository and branch, with a bounded progress bar in the WebUI.
- **Files affected:** `internal/config/config.go`, `internal/config/validate.go`, `internal/store/store.go`, `internal/store/sqlite/migrations/0007_update_source_build.sql`, `internal/update/source.go`, `internal/update/apply.go`, `internal/update/bundle.go`, `internal/update/stage.go`, `internal/app/update.go`, `internal/app/daemon.go`, `internal/control/dto.go`, `internal/control/server.go`, `internal/control/client.go`, `internal/web/server.go`, `web/src/contracts.ts`, `web/src/api.ts`, `web/src/main.ts`, `web/src/styles.css`, `configs/config.example.yaml`, `deploy/release/build.sh`, and the documentation set.
- **Implementation details:** Add `update.source_build` (`enabled`, `repository_url`, `branch`, `build_timeout`) with safe defaults and validation. Add `internal/update.SourceBuilder`, which runs fixed `git`, `go`, and `pnpm` commands with fixed arguments, packages the release layout, writes a `source-build.json` manifest and `staged.json` marker, and stages the result atomically. Add the `source_apply` authorization-marker operation and helper verification of the source-build manifest hash and every artifact checksum. Add `POST /v1/update/source` (admin, CSRF, `confirm: true`) and the `fetching`/`building` durable states via migration `0007_update_source_build`. Expose `online_available`, `source_build_available`, and a bounded `progress` object on `GET /v1/update`. Add the WebUI method selector and progress bar.
- **Dependencies:** UPD-054.
- **Acceptance criteria:** An administrator can choose either update method from the WebUI, observe a bounded progress bar, and the helper installs the staged result through the existing backup, versioned-layout, readiness-gated apply, and rollback procedure. Fetch and build is disabled by default and documented as a separate trust path.
- **Tests:** `internal/update/source_test.go` (builder orchestration, option validation, tamper rejection, `source_apply` helper verification), `internal/app/source_update_test.go` (daemon staging/authorization, confirmation, disabled mode), `internal/config/config_test.go` (source-build validation), `internal/control/server_test.go` (route authorization/CSRF/confirmation), `internal/web/server_test.go` and `internal/control/client_test.go` (allowlists), and `web/src/api.test.ts`/`web/src/main.test.ts` (API client, method selector, progress bar).
- **Verification:** `gofmt -l ./cmd ./internal ./tests ./deploy` (clean), `go build ./...`, `go vet ./...`, `go test ./...`, `go test -race ./...`, `pnpm --dir web format`, `pnpm --dir web lint`, `pnpm --dir web test`, and `pnpm --dir web build`.
- **Risks:** Fetch and build does not verify the Ed25519 release signature; it trusts the configured repository, branch, and host build toolchain. It is opt-in and disabled by default. The daemon must be able to run `git`, `go`, and `pnpm` under its systemd sandbox; the build environment sets `NODE_OPTIONS=--jitless` for `MemoryDenyWriteExecute=yes`.

## 4. Priority matrix

| Priority | Work item | Reason |
|---|---|---|
| P0 | Client-IP / peer-IP correctness | Wrong identity causes ineffective bans or proxy outages |
| P0 | Owned nftables resources and no-global-flush invariant | Prevents host firewall damage |
| P0 | Observe-only default | Avoids uncalibrated production blocks |
| P0 | IPv4 / IPv6 validation | Prevents inconsistent security behavior |
| P0 | Restart and reconciliation behavior | Preserves predictable enforcement |
| P1 | Rotation-aware ingestion | Required for reliable Nginx monitoring |
| P1 | Explainable detection and replay | Makes policy tuning possible |
| P1 | Manual block / unblock with expiry | Delivers operator value before automation |
| P1 | Audit trail and bounded state | Supports investigation and operational control |
| P2 | Automatic block scoring and escalation | Requires validated traffic baselines |
| P1 | WebUI and authenticated API | Required v1 operator interface, delivered alongside the CLI |
| P2 | Metrics and production packaging | Needed before broad production adoption |
| P2 | Self-update and release lifecycle | Reduces manual reinstall toil; requires a new privileged apply boundary and signed artifacts |
| P3 | Multi-host / threat feeds / edge integrations | Scope and operational complexity increase significantly |

## 5. Release gates

Do not promote from one milestone to the next merely because the code compiles.

### Observe-to-manual gate

- [ ] No parser crash during soak test.
- [ ] Event lag and dropped events are visible.
- [ ] Client / peer IP mapping is verified.
- [ ] Protected addresses are configured.
- [ ] nftables plan is reviewed by an operator.

### Manual-to-automatic gate

- [ ] Observe-mode recommendations have been reviewed against normal traffic.
- [ ] False positives are understood and policy thresholds documented.
- [ ] Maximum duration and maximum active blocks are set.
- [ ] Emergency unban procedure is tested.
- [ ] A canary host / vhost has been used first.
- [ ] Enforcement can be disabled without flushing unrelated firewall state.

### WebUI v1 release gate

- [ ] Versioned HTTP and Unix-socket API contracts are stable.
- [ ] Authentication, sessions, and role-based authorization are implemented and tested.
- [ ] CSRF, cookie, origin, and session-expiry protections are in place.
- [ ] Dashboard, event / decision explorer, block / allowlist, and policy views are usable.
- [ ] No raw shell or nftables expression endpoint exists.
- [ ] Audit records cover all state-changing actions.

### Update release gate

- [ ] A signed release manifest and every artifact checksum verify on a clean host.
- [ ] Tampered, unsigned, oversized, wrong-architecture, or path-traversing bundles are refused.
- [ ] A staged update applies only after explicit administrator confirmation and is audited.
- [ ] A failed readiness check after apply rolls back to the previous version automatically.
- [ ] The WebUI process never gains root or `CAP_NET_ADMIN`; the daemon never accepts arbitrary shell commands or filesystem paths.
- [ ] A database backup and forward-only migration preflight are part of the apply procedure.
- [ ] `update.enabled` is `false` in the shipped example configuration and on a fresh install; enabling it requires the documented checklist.
- [ ] The daemon's `update.public_key` and the helper's `/etc/nginx-guard/update-public-key` match the release signing key, and a release verifies with `--require-signature`.
- [ ] The operator can disable the feature and stop the `nginx-guard-update.path` unit without leaving a privileged apply path active.
- [ ] The apply, rollback, and emergency-stop runbook in `docs/OPERATIONS.md` has been reviewed and the database restore path tested.

## 6. Deferred ideas

The following ideas may sound attractive but should not enter the first implementation without evidence:

- Machine-learning classification before rule-based baselines exist.
- Country-based blocking as a default policy.
- Automatic ASN-wide or `/24` / `/64` bans.
- Per-request nftables netlink writes.
- A database row for every access-log event.
- A public web server embedded in the privileged daemon.
- A plugin system before a second real event source or enforcement adapter exists.
- A distributed queue or Redis dependency before one-host throughput requires it.

## 7. Definition of done for v1

V1 is complete when M0 through M6 exit criteria are met, all six core documents are kept current, and an operator can install the service, observe traffic, test a policy, manually block and unblock an address, enable a conservative policy, inspect every decision, and recover safely from a restart or enforcement error. The CLI and authenticated WebUI must both be available in v1 and use the same application services; the WebUI is not a post-v1 enhancement.

## 8. Feature Recommendations for User Review

These recommendations are advisory. They are not part of the confirmed M8 scope until the user explicitly accepts them. Each recommendation records its rationale, benefits, trade-offs, implementation impact, and priority.

### REC-001: Sign the release manifest with Ed25519

**Category:** Security

**Recommendation:** Publish a signed release manifest (`release.json` + `release.json.sig`) and verify the signature before staging or applying any bundle. Keep the existing SHA-256 checksum as a secondary integrity check.

**Reasoning:** A self-update path that trusts a downloaded binary is a high-value supply-chain target. A checksum fetched from the same untrusted source does not prove authenticity. An Ed25519 signature over a canonical manifest, verified against a pinned public key, does.

**Expected Benefits:** Detects tampered manifests and artifacts; prevents a compromised mirror or DNS path from installing a malicious binary; gives operators a verifiable release chain.

**Trade-offs:** Adds key-management work (custody, rotation, CI secrets); a lost key blocks releases; a leaked key compromises the chain.

**Implementation Impact:** `internal/update/verify.go`, `deploy/release/build.sh`, `deploy/release/verify.sh`, `.github/workflows/release.yml`, `docs/RELEASE.md`, `docs/OPERATIONS.md`.

**Priority:** High

**Status:** Pending User Review

### REC-002: Split the update into an unprivileged stage and a privileged apply

**Category:** Architecture / Security

**Recommendation:** Keep check/download/verify/stage in the daemon (unprivileged relative to root) and put file replacement and service restart in a separate root-owned `nginx-guard-update` helper triggered by a systemd `.path` unit watching a daemon-written authorization marker.

**Reasoning:** The current architecture deliberately keeps the WebUI unprivileged and the daemon as the only privileged application process. A self-update that replaces system binaries needs root, which neither the WebUI nor the daemon currently has. A narrow root helper preserves the privilege boundary and keeps the browser-facing process out of the privileged path.

**Expected Benefits:** Preserves the existing trust model; the WebUI/CLI never need root; the root helper has a minimal, typed input surface; the daemon remains the single authorization point.

**Trade-offs:** Adds a new privileged component and a new systemd unit; the marker protocol must be designed and tested carefully; more moving parts than a simple in-process updater.

**Implementation Impact:** `cmd/nginx-guard-update`, `deploy/update/`, `internal/update/apply.go`, `internal/app/update.go`, `internal/control/server.go`, `docs/ARCHITECTURE.md`.

**Priority:** High

**Status:** Pending User Review

### REC-003: Use a versioned install layout with an atomic pointer swap

**Category:** Architecture / Reliability

**Recommendation:** Install each release under `/usr/libexec/nginx-guard/versions/<version>/` and `/usr/share/nginx-guard/web/versions/<version>/`, with a `current` symlink that the helper flips atomically. Point the systemd units at `current`.

**Reasoning:** A versioned layout makes apply and rollback atomic and deterministic. A crash mid-swap leaves the previous `current` pointer intact, and rollback is a single symlink flip plus a restart.

**Expected Benefits:** Atomic apply/rollback; no mixed-version state; easy retention and cleanup; clear audit of the active version.

**Trade-offs:** Changes the existing flat install layout; the installer and units must migrate; symlink handling must be hardened against traversal.

**Implementation Impact:** `deploy/debian/install.sh`, `deploy/systemd/nginx-guardd.service`, `deploy/systemd/nginx-guard-web.service`, `internal/update/apply.go`, `docs/OPERATIONS.md`.

**Priority:** High

**Status:** Pending User Review

### REC-004: Back up the database and run a migration preflight before apply

**Category:** Reliability / Data Safety

**Recommendation:** Before stopping services, back up SQLite using the documented procedure and run a migration preflight against a copied database in a disposable directory. Refuse the apply if the preflight fails.

**Reasoning:** Migrations are forward-only. A failed migration after a binary swap could leave the daemon unable to start. A preflight catches schema incompatibilities before the live database is touched.

**Expected Benefits:** Prevents an unrecoverable upgrade; preserves the pre-update state; aligns with the existing `docs/OPERATIONS.md` backup/restore procedure.

**Trade-offs:** Adds time and disk space to the apply; the preflight must use the new binary against a copied database, which requires careful path handling.

**Implementation Impact:** `internal/update/apply.go`, `docs/OPERATIONS.md`, `docs/SCHEMA.md`.

**Priority:** High

**Status:** Pending User Review


### REC-005: Gate apply on readiness and roll back automatically

**Category:** Reliability

**Recommendation:** After starting the new daemon, poll `/readyz` with a bounded timeout. If readiness fails, automatically restore the previous version and restart. Start the WebUI only after the daemon is ready.

**Reasoning:** A binary that starts but is not ready (database, topology, ownership, or reconciliation failure) must not be left running. Automatic rollback keeps the host in a known-good state.

**Expected Benefits:** Bounded blast radius; no manual recovery for a failed upgrade; the WebUI never serves a half-upgraded system.

**Trade-offs:** A readiness check can be slow or flaky; the timeout must be tuned; rollback itself must be tested.

**Implementation Impact:** `internal/update/apply.go`, `internal/metrics/http.go` (readiness contract), `docs/OPERATIONS.md`.

**Priority:** High

**Status:** Pending User Review

### REC-006: Require admin role, CSRF, and explicit confirmation for apply

**Category:** Security / UX

**Recommendation:** Require the `admin` role, a valid CSRF token, and an explicit `confirm: true` body (CLI `--yes`) for apply and rollback. Record an audit entry for every request and result.

**Reasoning:** Applying an update restarts the service and changes the running code. It must be a deliberate, authorized action, not an accidental click or a scripted side effect.

**Expected Benefits:** Prevents unauthorized or accidental updates; produces an audit trail; matches the existing mode-change and firewall-authorization patterns.

**Trade-offs:** Adds friction to a routine operation; the confirmation UX must be clear.

**Implementation Impact:** `internal/auth/auth.go`, `internal/control/server.go`, `internal/cli/root.go`, `web/src/main.ts`.

**Priority:** High

**Status:** Pending User Review

### REC-007: Persist update history and expose it in status and audit

**Category:** Observability / Audit

**Recommendation:** Store `update_state` (current/staged version, state, last check, last error) and append-only `update_history` (from/to version, state, actor, timestamps, detail). Expose it through `GET /v1/update`, the CLI, and the WebUI.

**Reasoning:** Operators need to know which version is running, what is staged, and what happened during the last apply. The existing audit log is the right place for the actor and outcome.

**Expected Benefits:** Clear operational history; faster incident review; supports rollback decisions.

**Trade-offs:** A new migration and repository; must avoid storing paths or secrets.

**Implementation Impact:** `internal/store/sqlite/migrations/0005_update_state.sql`, `internal/store/sqlite/repositories.go`, `internal/app/update.go`, `docs/SCHEMA.md`.

**Priority:** High

**Status:** Pending User Review


### REC-008: Support update channels and pinned versions

**Category:** Business Logic / Operations

**Recommendation:** Add `update.channel` (`stable`/`prerelease`) and `update.pinned_version`. Default to `stable`; allow an operator to pin a specific version or opt into prereleases.

**Reasoning:** Operators need a predictable upgrade path and a way to hold a known-good version while investigating a regression.

**Expected Benefits:** Controlled rollout; reproducible deployments; avoids surprise prerelease upgrades.

**Trade-offs:** More configuration surface; pinned versions can drift from security fixes.

**Implementation Impact:** `internal/config/config.go`, `internal/update/checker.go`, `docs/SCHEMA.md`.

**Priority:** Medium

**Status:** Pending User Review

### REC-009: Support an air-gapped local manifest mode

**Category:** Operations

**Recommendation:** Allow `update.manifest_url` to be a local file path (or `file://` URL) for hosts without outbound network access, with the same signature and checksum verification.

**Reasoning:** Many production hosts are network-restricted. A local manifest lets an operator copy a verified bundle and apply it without opening outbound access.

**Expected Benefits:** Works in air-gapped environments; reuses the same verification path; no new trust model.

**Trade-offs:** The operator must transfer the bundle and manifest securely; the local path must be validated.

**Implementation Impact:** `internal/update/checker.go`, `internal/config/validate.go`, `docs/OPERATIONS.md`.

**Priority:** Medium

**Status:** Pending User Review

### REC-010: Bound downloads, check disk space, and retain limited versions

**Category:** Performance / Reliability

**Recommendation:** Enforce `update.max_bundle_bytes`, a per-file cap, a free-disk-space check, and a retention policy that keeps the current and one previous version.

**Reasoning:** An unbounded download or extraction can exhaust disk space and take down the daemon. Retention prevents unbounded growth.

**Expected Benefits:** Predictable resource use; no disk exhaustion; bounded rollback storage.

**Trade-offs:** A too-small cap can reject legitimate bundles; retention must be tested.

**Implementation Impact:** `internal/update/stage.go`, `internal/update/apply.go`, `docs/OPERATIONS.md`.

**Priority:** Medium

**Status:** Pending User Review

### REC-011: Consider a `.deb` package as an alternative delivery channel

**Category:** Architecture / Operations

**Recommendation:** Evaluate publishing a `.deb` package in addition to the self-update bundle, so operators can use `apt` for updates and the WebUI/CLI can show the available version and the `apt` command.

**Reasoning:** Package managers already handle file ownership, conffiles, service restarts, and rollback. A `.deb` may be simpler and more auditable than a custom self-update path for many operators.

**Expected Benefits:** Standard upgrade path; package-manager rollback; less custom privileged code.

**Trade-offs:** Does not satisfy "apply from the WebUI" without a privileged bridge; adds packaging work; distribution-specific.

**Implementation Impact:** `deploy/debian/`, `.github/workflows/release.yml`, `docs/RELEASE.md`, `docs/OPERATIONS.md`.

**Priority:** Medium

**Status:** Pending User Review

### REC-012: Preserve the feature across upstream merges via domain isolation

**Category:** Maintainability

**Recommendation:** Keep the update feature in feature-owned files (`internal/update`, `cmd/nginx-guard-update`, `deploy/update`, migration `0005_update_state`) and document every shared-file touchpoint in `docs/MERGE-PRESERVATION.md`.

**Reasoning:** This repository merges from `upstream`. A feature spread across shared files is easy to drop or partially re-apply. A documented domain map and re-apply checklist make merges deterministic.

**Expected Benefits:** The feature survives merges; conflicts are resolved consistently; reviewers can verify preservation.

**Trade-offs:** Requires discipline to keep the document current; some shared-file edits are unavoidable.

**Implementation Impact:** `docs/MERGE-PRESERVATION.md`, `docs/CODE_GRAPH.md`, `docs/ARCHITECTURE.md`.

**Priority:** High

**Status:** Pending User Review

### REC-013: Rate-limit checks and never auto-apply

**Category:** Reliability / Security

**Recommendation:** Run update checks on a bounded interval with backoff on failure, and never apply an update automatically. Apply always requires an explicit admin action.

**Reasoning:** Frequent checks can hammer the release host or leak usage patterns; automatic apply would violate the project's explicit-opt-in safety rule.

**Expected Benefits:** Predictable network use; no surprise restarts; preserves operator control.

**Trade-offs:** A security update may wait for an operator; the check interval must be tuned.

**Implementation Impact:** `internal/update/checker.go`, `internal/app/update.go`, `docs/OPERATIONS.md`.

**Priority:** Medium

**Status:** Pending User Review

### REC-014: Harden the supply chain (HTTPS, redirects, key rotation)

**Category:** Security

**Recommendation:** Require HTTPS for remote manifests, restrict redirects to the configured host, pin the public key, document key rotation, and reject manifests whose `min_schema_version`/`max_schema_version` do not include the running schema.

**Reasoning:** The update path is a supply-chain boundary. HTTPS, redirect control, key pinning, and schema compatibility checks reduce the attack surface and prevent incompatible upgrades.

**Expected Benefits:** Resists downgrade and redirect attacks; prevents schema-incompatible installs; supports key rotation.

**Trade-offs:** More configuration and documentation; key rotation requires a transition window.

**Implementation Impact:** `internal/update/checker.go`, `internal/update/verify.go`, `internal/config/validate.go`, `docs/OPERATIONS.md`, `docs/RELEASE.md`.

**Priority:** High

**Status:** Pending User Review

