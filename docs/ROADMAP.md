# nginx-guard Roadmap

**Status:** M7 implementation in progress; the first informational threat-intelligence slice is delivered and verified; broader M5 WebUI coverage, M6 operational evidence, and remaining M7 extensions remain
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
