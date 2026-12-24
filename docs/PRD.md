# nginx-guard Product Requirements Document (PRD)

**Status:** Draft for brainstorming  
**Version:** 0.1  
**Product name:** `nginx-guard` (working name)  
**Product type:** Single-host Nginx traffic monitoring and nftables mitigation agent  
**V1 interfaces:** CLI and authenticated WebUI, delivered together  
**Primary implementation:** Go backend; frontend framework remains an implementation decision

## 1. Product summary

`nginx-guard` is a Linux host-level security tool that observes Nginx access events, detects suspicious request patterns, and mitigates abusive source IP addresses by managing dedicated nftables sets.

The product combines Nginx's application-layer visibility with the kernel's network-layer enforcement. It provides an operator-facing CLI and WebUI, explainable detection policies, manual and opt-in automatic blocking, and an audit trail.

The first selected M7 extension adds optional local threat-intelligence enrichment for operator review. It is bounded, expiring, provenance-bearing, observe-first metadata only. It does not replace topology validation or grant any firewall authority.

The WebUI is part of the initial product release. It is developed incrementally alongside the daemon and CLI, not deferred to a later phase. Both interfaces use the same application services and policy model.

## 2. Problem statement

Nginx administrators can inspect access logs and configure rate limits, but correlating repeated suspicious behavior across multiple virtual hosts and turning those observations into safe, temporary host-level blocks often requires several disconnected tools and manual firewall work.

A naive automation script can create operational risk: it may trust a spoofed forwarded address, block a reverse proxy instead of an attacker, generate false positives, or overwrite firewall resources managed by another tool.

`nginx-guard` aims to make this workflow observable, explainable, reversible, and safe by default.

## 3. Product vision

Provide a dependable local security control plane that lets an administrator answer four questions:

1. What is happening across my Nginx sources?
2. Which client addresses exhibit suspicious behavior, and why?
3. What action would the policy take, and what evidence supports it?
4. Which addresses are currently blocked, for how long, and what firewall state enforces that decision?

The product should make safe observation useful before automatic enforcement is enabled.

## 4. Goals and success measures

### Product goals

- Observe multiple Nginx JSON access logs and virtual hosts on one Linux host.
- Detect suspicious patterns using configurable and explainable rules.
- Support IPv4 and IPv6 consistently.
- Apply temporary IP/CIDR blocks through application-owned nftables sets.
- Provide `observe`, `manual`, and explicitly opted-in `enforce` modes.
- Keep the effective operating mode durable and default fresh installations to `observe`; configuration alone must not silently promote enforcement.
- Provide a CLI and authenticated WebUI in v1.
- Preserve operator trust through dry-run, allowlists, protected networks, audit records, and safe recovery.
- Keep raw request data collection and durable storage minimal by default.
- Allow operators to review optional threat-intelligence provenance and expiry alongside bounded decisions without making feed presence an enforcement criterion.

### Success measures

| Measure | V1 success condition |
|---|---|
| Ingestion reliability | Rotation, malformed records, and temporary read errors do not terminate the daemon; drops and lag are observable |
| Address correctness | Client IP and network peer IP are distinguishable; proxied sources cannot be automatically enforced by default |
| Detection quality | Decisions include stable reason codes, contributing signals, and the policy version used |
| Enforcement safety | Only owned nftables resources are modified; unrelated firewall objects remain unchanged in integration tests |
| Operator control | Manual block, revoke, allowlist, dry-run, and emergency-disable workflows are available and audited |
| WebUI availability | Authenticated dashboard and operational workflows ship in the same v1 release as the CLI |
| Recovery | Daemon restart and nftables drift recovery restore desired state without broad firewall flushes |
| Privacy | Raw access-log lines, query strings, credentials, cookies, and request bodies are not persisted by default |

### Provisional performance objectives

These are engineering targets to validate against a representative host during M0/M2, not guarantees independent of workload:

- Aim for p95 detection within 2 seconds after a complete log record becomes readable.
- Aim for p95 nftables application within 3 seconds after an approved decision under normal local load.
- Keep ingestion bounded under bursts; expose queue depth, dropped events, and event lag rather than allowing unbounded memory growth.

Nginx buffering / flush behavior occurs before the agent can observe a request and is outside these processing-latency objectives.

## 5. Target users and personas

| Persona | Primary needs | Typical permissions |
|---|---|---|
| Linux administrator | Installation, service health, firewall ownership, recovery, protected networks | Admin |
| Nginx administrator | Log-source configuration, vhost health, traffic visibility, diagnostics | Viewer or Admin |
| Security operator | Detection explanations, manual blocks, allowlists, incident review | Operator |
| Platform administrator | User access, policy configuration, enforcement mode, audit history | Admin |

The initial product is intended for one Linux host managed by one local administration team. Multi-host fleet management is outside v1.

## 6. Product principles

1. **Observe before enforce.** A fresh installation starts in `observe` mode.
2. **Correct identity before blocking.** Never assume `$remote_addr` is a valid firewall source without validating the Nginx and network topology.
3. **No collateral firewall changes.** Manage only explicitly owned nftables resources.
4. **Explain every decision.** Show policy, signals, thresholds, scope, and enforcement result.
5. **Make actions reversible.** Prefer temporary bans, provide revoke and emergency recovery, and audit mutations.
6. **Separate privilege from presentation.** The process with `CAP_NET_ADMIN` does not serve browser traffic.
7. **One application core.** CLI and WebUI must not implement separate detection, policy, or enforcement logic.
8. **Collect the minimum data.** Do not persist raw requests or sensitive headers by default.

## 7. V1 scope

### 7.1 Included capabilities

**Traffic ingestion and visibility**

- Read multiple configured Nginx JSON access-log files.
- Handle log rotation, malformed lines, oversized records, and temporary source failures.
- Normalize IPv4 / IPv6 client and peer addresses.
- Track source health, last event, throughput, queue lag, and input errors.
- Support vhost-aware views and policy scopes.

**Detection and policy**

- Provide configurable request-rate, status-ratio, path-diversity, method, and connection-burst signals.
- Support bounded rolling windows and per-vhost / global scopes.
- Explain the decision with reason codes and contributing signal values.
- Replay sample JSONL events to test policy changes without firewall mutation.
- Treat automatic enforcement as an explicit, separately enabled mode.

**Mitigation and firewall**

- Support temporary manual and automatic IP/CIDR blocks.
- Support protected networks, trusted proxy ranges, and allowlists.
- Maintain separate IPv4 and IPv6 nftables sets with element timeouts.
- Provide firewall status, plan, dry-run, reconciliation, and safe emergency-disable workflows.
- Provide bounded automatic decision queueing, eligibility explanations, expiry cleanup, and durable enforcement outcomes.
- Never flush the full ruleset or alter unrelated tables / chains / sets.

**CLI**

- Expose service status, diagnostics, sources, events, detections, policies, blocks, allowlists, firewall state, audit history, and local user administration.
- Use the daemon's local Unix-socket API for application operations.
- Support machine-readable JSON output for automation.

**WebUI**

- Ship with v1 and be developed in parallel with the daemon and CLI.
- Provide authenticated local accounts, server-side sessions, and `admin`, `operator`, and `viewer` roles.
- Provide an overview dashboard for service health, Nginx sources, event rate / lag, detections, active blocks, expiring blocks, and firewall status.
- Provide filtered decision views and block / allowlist management.
- Provide policy and operating-mode visibility, diagnostics, audit history, and administrator user/session management.
- Provide bounded near-real-time updates through SSE or polling.
- Call a versioned HTTP API; never access SQLite or nftables directly.

### 7.2 Explicitly excluded from v1

- Multi-host central management or agent fleet orchestration.
- Cloud WAF, CDN, or external firewall API enforcement.
- Kubernetes, container bridge, or generic `forward`-hook enforcement.
- Remote threat-intelligence transport and automatic blocking based on feed presence.
- Request-body inspection, TLS decryption, CAPTCHA, browser challenges, or bot fingerprinting.
- Machine-learning detection as a prerequisite for useful operation.
- Permanent bans generated automatically.
- Full raw access-log analytics or long-term event warehouse.
- Arbitrary shell execution or user-defined nftables expressions through CLI or WebUI.

## 8. Core user journeys

### Journey A: First installation and safe observation

1. Administrator installs the daemon, CLI, and WebUI components.
2. Administrator runs `doctor` and validates Nginx log readability, topology, kernel capabilities, and existing firewall state.
3. Administrator configures one or more Nginx JSON log sources and protected CIDRs.
4. Administrator creates the initial WebUI administrator through a local bootstrap command or one-time local setup flow.
5. Administrator signs in and verifies source health and dashboard event activity.
6. The system remains in `observe` mode and does not create automatic bans.

**Expected result:** The operator can see traffic signals and system health without any automatic firewall mutation.

### Journey B: Review a suspicious source

1. Operator opens the decision explorer.
2. Operator filters by time, source IP, vhost, action, or reason code.
3. Operator inspects the contributing signals and policy thresholds.
4. Operator runs a policy replay or reviews observe-mode recommendations.

**Expected result:** A decision can be understood and validated before enforcement.

### Journey C: Apply a manual temporary block

1. Operator enters an IP or CIDR and a reason.
2. The system normalizes the address and checks protected / allowlisted ranges.
3. The operator reviews the duration and resulting firewall plan.
4. The system applies the set element and records the result.
5. The operator can view expiry or revoke the block early.

**Expected result:** The requested block is visible in both application state and the actual managed nftables set, or the failure is explicitly reported.

### Journey D: Enable automatic mitigation

1. Administrator reviews observe-mode recommendations over representative traffic.
2. Administrator validates the source topology and confirms direct enforcement eligibility.
3. Administrator previews the policy and configures maximum duration, active-block cap, cooldown, and protected networks.
4. Administrator explicitly changes to `enforce` mode.
5. The system applies only decisions that satisfy the configured safety gates and records each outcome.
6. Administrator can return to `observe` mode and revoke incorrect blocks.

**Expected result:** Automatic enforcement is deliberate, constrained, explainable, and reversible.

## 9. WebUI information architecture

The initial navigation should remain operational rather than becoming a generic analytics product.

| Screen | Primary content | Main actions |
|---|---|---|
| Overview | Daemon health, source health, event rate / lag, detections, active / expiring blocks, firewall status | Navigate to affected sources or decisions |
| Decisions | Recent decision records, filters, score, reason, contributing signals | Inspect decision; create a manual block where permitted |
| Blocks | Active, expired, revoked, pending, and failed blocks | Add temporary block; revoke existing block |
| Allowlists / protected ranges | Protected IPs and CIDRs with reasons | Add or remove an entry with confirmation |
| Policies | Active version, scopes, signal thresholds, operating mode | Validate / preview; admin-only policy or mode changes |
| Sources | Configured log sources, vhosts, status, last event, parser errors | Inspect diagnostics; edit operational source settings through the stored SQLite configuration and restart the daemon |
| Audit | Login outcomes and state-changing operations | Filter and inspect audit records |
| Users / sessions | Local accounts, role, enabled state, active sessions | Admin user and session administration |
| System / diagnostics | Daemon and firewall health, version, dependency checks | Run permitted diagnostics |

The WebUI must not expose raw request bodies, cookies, authorization headers, query strings, shell commands, or arbitrary firewall expressions.

## 10. Authorization model

| Capability | Viewer | Operator | Admin |
|---|:---:|:---:|:---:|
| View dashboard, sources, decisions, blocks, policies, audit | Yes | Yes | Yes |
| Add / revoke bounded temporary blocks | No | Yes | Yes |
| Manage allowlist entries | No | Yes | Yes |
| View policy validation / enforcement plan | Yes | Yes | Yes |
| Change policy or enforcement mode | No | No | Yes |
| Manage users and sessions | No | No | Yes |
| Access raw shell or arbitrary nftables expressions | No | No | No |

Authorization must be enforced server-side for every operation. Hiding a UI control is not authorization.

## 11. Functional requirements summary

The detailed, testable requirements live in `SPECIFICATION.md`. At product level, v1 must satisfy these groups:

- **Ingestion:** reliable multi-file JSON log ingestion and rotation handling.
- **Identity:** correct client / peer IP handling and explicit direct / proxied / observe-only source topology.
- **Detection:** bounded, explainable, replayable signals and policy decisions.
- **Mitigation:** manual and opt-in automatic temporary blocks with expiry, allowlists, and protected ranges.
- **Firewall safety:** owned nftables objects, dry-run, reconciliation, no global flush, IPv4 / IPv6.
- **Persistence:** SQLite for bans, decisions, policy snapshots, users, sessions, audit, and migrations; no raw request persistence by default.
- **CLI:** operational commands through a local daemon API.
- **WebUI:** authenticated v1 UI through a versioned HTTP API, developed alongside the project.
- **Observability:** structured logs, health, metrics, and diagnosable source / queue / firewall failures.

## 12. Non-functional requirements

### Security

- Run the firewall-capable daemon separately from the WebUI HTTP process.
- Grant `CAP_NET_ADMIN` only to the daemon where possible.
- Default the WebUI listener to `0.0.0.0:8080`; serve plaintext HTTP, warn operators to restrict the port to trusted networks, and support loopback binding for local-only access or TLS-terminating reverse-proxy deployments.
- Use Argon2id password hashing and opaque server-side sessions; store only session-token hashes.
- Use `HttpOnly` and `SameSite` cookies, `Secure` under HTTPS, CSRF protection, origin validation, request limits, and login rate limiting.
- Enforce roles on the server and audit all state-changing operations.
- Never accept arbitrary shell commands or raw nftables expressions.

### Reliability and recovery

- Bound queues, source cardinality, and retained in-memory counters.
- Handle daemon restart, Nginx log rotation, nftables drift, and transient database / netlink failures.
- Do not remove valid unexpired bans solely because the daemon restarted.
- Do not flush unrelated firewall resources during startup, reconciliation, uninstall, or emergency disable.

### Performance

- Process logs asynchronously from firewall mutation.
- Batch nftables updates.
- Keep the dashboard update stream bounded and avoid per-request database writes.
- Validate provisional latency and throughput objectives under representative load.

### Usability and operability

- Present normalized addresses, reason, source, duration, state, and enforcement result consistently in CLI and WebUI.
- Provide clear dry-run / plan output and explicit confirmation for broad or destructive actions.
- Include installation, backup, recovery, upgrade, and uninstall documentation.
- Provide JSON output from the CLI for scripts and automation.

### Compatibility

- Target Linux systems with Nginx and nftables.
- Publish a supported distribution / kernel matrix only after M0 validation.
- Support IPv4 and IPv6; report unavailable kernel or nftables features clearly.

## 13. Key risks and mitigations

| Risk | Product impact | Mitigation |
|---|---|---|
| Nginx client IP differs from packet source | Blocks are ineffective or disrupt a proxy | Explicit topology, trusted-proxy validation, observe-only default for proxied sources |
| False-positive detection | Legitimate visitors are blocked | Observe mode, replay, explainable signals, allowlists, duration caps, cooldowns, emergency unban |
| Existing firewall manager conflict | Traffic disruption or failed installation | Preflight inspection, owned objects, conflict detection, isolated integration tests |
| WebUI compromise or network exposure | Unauthorized policy or block changes; credentials exposed over plaintext HTTP | Separate unprivileged process, authentication, RBAC, CSRF, audit, trusted-network firewalling, or loopback backend behind TLS termination |
| High traffic / IP cardinality | Memory pressure or delayed decisions | Bounded queues and aggregators, expiry, metrics, overload behavior |
| Sensitive log fields | Privacy exposure | Safe example format, path without query by default, no raw request persistence |
| SQLite contention | UI and daemon state operations slow down | WAL mode, short transactions, bounded writes, avoid raw-event ingestion into SQLite |

## 14. Dependencies and open product decisions

The following decisions can be settled during implementation without changing the product boundary:

- Frontend framework and component library for the WebUI.
- SSE versus bounded polling for live dashboard refresh.
- Final visual hierarchy, charts, and small-screen behavior.
- Supported Linux distributions and kernel versions after testing.
- Default detection thresholds after observing representative Nginx traffic.
- Retention periods for decision and audit history.
- Whether policy editing is performed in the WebUI or remains file-based in v1; policy visibility and validation must be available either way.

These are intentionally open. They must not be used to defer the WebUI itself.

## 15. Rollout strategy

1. **Observe-first installation:** ingestion and dashboards operate without automatic bans.
2. **Manual mitigation:** enable temporary manual blocks after firewall ownership and address mapping are validated.
3. **Policy calibration:** run replay and observe-mode recommendations against real traffic.
4. **Controlled enforcement:** enable automatic mitigation only for eligible direct sources, beginning with conservative limits and a canary scope.
5. **Production hardening:** validate restart recovery, firewall drift, backup, restore, upgrade, and emergency disable.

## 16. V1 release acceptance

V1 is ready when all of the following are true:

- Supported host topology and enforcement path are documented and tested.
- Multiple Nginx sources can be observed reliably, including through log rotation.
- IPv4 / IPv6 events are normalized and client / peer addresses remain distinct.
- Detection output is explainable and replayable.
- Fresh installs default to `observe`; automatic enforcement requires explicit opt-in.
- Manual temporary blocks and revocations work and are reflected in nftables sets.
- The firewall adapter changes only verified application-owned resources.
- Protected networks and allowlists prevent unsafe automatic bans.
- The CLI and authenticated WebUI are both included in the release and use the same application services.
- WebUI dashboard, decision explorer, block / allowlist workflows, policy / mode views, audit, and administrator user management are usable.
- The WebUI process has no `CAP_NET_ADMIN` and no direct database or nftables access.
- Authentication, role checks, session expiry, CSRF, origin, cookie, and audit protections pass tests.
- Daemon restart, nftables drift, and emergency-disable procedures are tested.
- All six core project documents are updated to match the delivered behavior.

## 17. Related project documents

- `ARCHITECTURE.md` — components, process boundaries, data flow, and security model.
- `CODE_GRAPH.md` — repository map, dependency direction, and package ownership.
- `ROADMAP.md` — milestones, priorities, and release gates.
- `SCHEMA.md` — durable entities, SQLite DDL, indexes, and retention.
- `SPECIFICATION.md` — detailed functional and technical requirements.
