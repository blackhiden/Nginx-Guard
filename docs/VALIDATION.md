# Validation evidence

This document records validation evidence and unresolved deployment gates. It is not a supported-distribution matrix and does not authorize automatic enforcement.

## Evidence handling

- Run host and firewall inspections read-only.
- Run firewall mutation tests only in a disposable network namespace or VM.
- Do not commit production access logs, source addresses, hostnames, credentials, or tokens as validation evidence.
- Treat an unavailable inspection as a failed gate, not a passing result.

## 2026-12-06 development-host profile

### Environment

| Item | Result |
|---|---|
| Operating system | Ubuntu 26.04.1 LTS |
| Kernel | 7.0.0-44-generic, x86_64 |
| Nginx binary | Installed with the HTTP real-IP module |
| nftables CLI | Installed, version 1.1.6 |
| Firewall managers | `firewalld` is not installed; UFW is removed with only package configuration remaining |
| Network topology indicators | One default-route interface plus Tailscale and Docker interfaces are present |
| Privilege available to this validation | No `CAP_NET_ADMIN`; non-interactive `sudo` is unavailable |

The active host ruleset and base-chain priorities could not be listed because `nft list ruleset` requires `CAP_NET_ADMIN`. This is a blocked inspection, not evidence that the ruleset is empty or compatible.

### Nginx and topology findings

- Nginx was inactive and its installed configuration failed `nginx -t` because a configured TLS certificate file was missing.
- Existing configured access logs use the conventional non-JSON format; the current log files contain no `nginx_guard_json` records.
- Some virtual-host configuration contains `real_ip_header X-Real-IP`, but no configured `set_real_ip_from` ranges were found. A forwarded address therefore has no validated trust chain for enforcement.
- Reverse-proxy upstreams, a Tailscale interface, and a Docker bridge are present. The packet path and the equality of a logged client address and the kernel-visible packet source were not demonstrated.

**Topology decision:** this host is not eligible for a direct-source automatic-block plan. Any host-specific nginx-guard configuration must remain `observe` mode and use `topology: observe_only` until an active deployment proves the packet path, JSON source format, real-IP trust chain, and client/peer mapping. No M3 firewall integration may be applied to this host from this evidence.

### Temporary Nginx structured-log validation

An isolated, temporary Nginx configuration was tested on an ephemeral loopback port. It defined the documented `nginx_guard` JSON format, wrote one `204` record, and was removed after the test.

- `nginx -t` accepted the temporary configuration.
- The production `events replay` parser accepted the generated record.
- The canonical path was `/validation`; the query string used in the request was absent from parser output.
- The record retained the `204` status.

This validates the documented field shape and query-string omission. It does not validate the installed Nginx configuration, traffic topology, or production log permissions.

### Isolated nftables compatibility validation

The following ran in a private user and network namespace, never against the host ruleset:

1. Create a temporary `inet nginx_guard_m0_test` table.
2. Define independent IPv4 and IPv6 sets with `flags timeout` and a default timeout.
3. Add IPv4 and IPv6 elements with explicit per-element timeouts in one `nft -f` batch.
4. List the temporary table and remove only that table.
5. Verify that the namespace has no tables after removal.

The command completed successfully. The installed `nft` CLI accepts the required timeout-set syntax and the tested batch input in an isolated namespace. The later M3 test below validates the Go netlink adapter's owned-foundation path, structural ownership checks, and unrelated-resource preservation in a private namespace. Neither isolated result validates host base-chain priorities, existing host rules, or firewall-manager interaction on the development host.

## M3/M4 nftables foundation and manual-element validation

The M3 network-namespace test ran on 2026-12-06 with:

```bash
go test ./tests/networkns -v
```

The test starts a private user and network namespace with `unshare --user --map-root-user --net`; it never reads, lists, or modifies the host firewall. Inside that namespace it:

1. Creates an unrelated `inet unrelated` timeout-set table, chain, and element, then captures normalized state.
2. Uses the production Go netlink adapter to provision the typed `inet nginx_guard` foundation only: its base chain, separate `blocked_v4` / `blocked_v6` timeout sets, and family-guarded lookup/drop rules.
3. Uses the production adapter to inspect structural ownership, IPv4/IPv6 set family definitions, typed rules, timeout support, and element counts.
4. Uses the M4 typed production mutator to add IPv4 and IPv6 timeout elements in netlink batches, verifies expiry, then confirms typed removal of separate IPv4/IPv6 elements.
5. Uses the M4 verified-owned emergency-disable operation to remove only `inet nginx_guard`.
6. Confirms the unrelated table, chain, set definition, and element identity remain unchanged before and after foundation creation, element updates, expiry, removal, and emergency disable.

The test passed. It is evidence for the pinned `github.com/google/nftables v0.3.0` adapter in an isolated namespace, not approval to create resources on a deployment host. Static source checks confirm the library is imported only under `internal/firewall/nftables`; no global/chain/set flush or unrelated-resource delete API is used. M4 uses only typed set-element add/remove calls plus a single verified-owned table deletion for emergency disable. The production daemon/API/CLI performs no shell execution.

## M4 control-plane validation

Focused Go and frontend tests validate the forward-only `0001` to `0002` SQLite upgrade, foreign keys and transactional audit persistence, Argon2id hashes, hash-only session/CSRF persistence, account disable/password-reset revocation, RBAC, Unix `SO_PEERCRED` policy, malformed/oversized typed mutation requests, browser origin/cookie/CSRF/login-rate-limit forwarding, protected/allowlisted/direct-source validation, pending/active/failed/revoked/expired transitions, and SQLite-backed restart recovery through the typed mutator interface. The restart test reopens the same SQLite state, re-applies an unexpired desired block idempotently, and expires elapsed state without a mutation. These tests use SQLite temp databases and in-memory adapters except for the separate private network-namespace nftables test above.

## M5 automatic-mitigation slice validation

The current M5 implementation adds forward-only migrations `0003_automatic_control` and `0004_reconciliation_counts` and focused tests for fresh/upgrade mode state, durable mode changes and audit records, administrator-only control routes, bounded automatic eligibility, direct client/peer mapping, protected and allowlisted rejection, multiple-signal requirements, cooldown and capacity rejection, duration escalation ceilings, typed automatic batch mutation, side-effect-free simulation, automatic rollback, durable reconciliation counts, decision enforcement metadata, expiry/recovery scheduling, and authenticated WebUI mode/audit/automatic-plan client presentation. The existing private network-namespace test remains the only destructive nftables test and continues to validate that the production typed mutator preserves unrelated resources.

M5 remains open for broader full dashboard/explorer coverage and complete user/session administration workflows. The automatic simulation, durable reconciliation/drift reporting, typed rollback, bounded polling, and associated control contracts are implemented and tested. No host firewall, Nginx configuration, or system service was modified during this implementation.

## M2 performance baseline

The following benchmarks ran on the development host above with Go's standard benchmark harness:

```bash
go test -run '^$' -bench 'Benchmark(Parser|ReplayParserAndEvaluator)$' -benchtime=2s -benchmem ./internal/source/nginx ./internal/policy
```

| Benchmark | Result | Scope |
|---|---:|---|
| `BenchmarkParser` | 4,101 ns/op; 57.06 MB/s; 1,872 B/op; 24 allocs/op | One representative structured record through the production parser |
| `BenchmarkReplayParserAndEvaluator` | 2,794,379 ns/op per 256-record replay; 91,613 events/s; 18,590,709 B/op; 8,346 allocs/op | Production JSONL parser, rolling aggregation, detection, and policy evaluation across 128 source addresses |

These measurements are reproducible implementation baselines only. They are not an RPS guarantee, an end-to-end ingestion-latency measurement, or a production capacity claim. The host has no recorded expected RPS/cardinality and no active structured source from which to compare them.

## M2 false-positive calibration gate

The development host has no real `nginx_guard_json` traffic and its existing access logs are non-JSON, so real-traffic false-positive validation could not be performed. The new `policy calibrate` command provides the required safe accounting workflow:

```bash
nginx-guard policy calibrate \
  --policy /etc/nginx-guard/policies.d/web-abuse-default.yaml \
  --input /secure-review/normal-traffic.jsonl \
  --traffic-classification benign \
  --output json
```

The command uses the production parser and evaluator, writes nothing to SQLite or nftables, and outputs only a SHA-256 input fingerprint plus aggregate parse, action, and reason counts. It does not print or retain raw source records. `false_positive_candidates` is reported only when the operator explicitly classifies the input as `benign`; the value is the number of `recommend_block` outcomes requiring review, not an automatic conclusion about traffic legitimacy.

To close the gate for a deployment:

1. Export representative structured JSON logs under the deployment's approved retention and access controls.
2. Independently document why the selected period is normal traffic and record its timestamp range outside this repository.
3. Run `policy calibrate` with `--traffic-classification benign` and retain the input SHA-256 plus aggregate result in the operator's protected evidence store.
4. Investigate every recommendation with `policy test` or another approved local review process; do not commit the resulting raw data to this repository.
5. Document accepted false-positive findings, policy changes, and a repeat calibration result before any manual-to-automatic promotion.

The temporary calibration smoke test used an explicitly synthetic benign fixture only to verify command accounting. It is not calibration evidence for the default policy.

## Gate status

| Gate | Status | Reason |
|---|---|---|
| M0 environment profile | Recorded | This host is explicitly classified as observe-only and ineligible for direct enforcement |
| M0 host firewall compatibility | Blocked | Host ruleset and priorities require privileged read-only inspection |
| M0 production topology mapping | Blocked | Nginx is inactive/invalid and no client-to-peer packet mapping was demonstrated |
| M0 isolated timeout-set syntax/batch test | Passed | Private network namespace only |
| M3 typed plan, ownership, conflict, dry-run, CLI/API tests | Passed | Unit and Unix-socket tests; no host firewall mutation |
| M3 Go netlink foundation/timeout test | Passed | Private user/network namespace; unrelated table preserved |
| M4 typed element add/remove/emergency-disable | Passed | Private user/network namespace; unrelated table preserved |
| M4 repositories, auth, peer/RBAC, HTTP bridge, restart recovery | Passed | Unit, SQLite, Unix-socket, and loopback HTTP tests; no host firewall mutation |
| M3 host firewall compatibility on the development host | Not attempted | The development host remains ineligible and lacks authorized `CAP_NET_ADMIN`; no host inspection was performed |
| M2 parser/evaluator benchmark baseline | Passed | Reproducible Go benchmark results recorded above |
| M2 representative-rate and cardinality validation | Blocked | The deployment's expected RPS and active-source cardinality are not recorded |
| M2 real-traffic false-positive validation | Blocked | No reviewed structured observe-mode traffic is available |

## M6 production-hardening slice validation

The first M6 slice was validated on the development host without installing a service, changing Nginx, changing the host firewall, or granting a new host capability:

- `go test ./...` passed, including deployment artifact tests, configuration permission checks, SQLite permission/checksum tests, metrics label checks, liveness/readiness checks, and existing M3-M5 coverage.
- `go test -race ./...` passed.
- `go vet ./...`, `go build ./...`, `make verify`, and `make build` passed.
- `pnpm --dir web format`, `pnpm --dir web lint`, `pnpm --dir web test`, and `pnpm --dir web build` passed. The frontend suite reports 12 passing tests.
- `go test ./tests/networkns -v` passed in the private user/network namespace harness. No host nftables resource was changed.
- `sh -n deploy/release/build.sh deploy/release/verify.sh` passed. The release scripts build all three binaries, build frontend assets, inject version metadata, and reject runtime data or credential-like artifact content.
- `systemd-analyze verify deploy/systemd/nginx-guardd.service deploy/systemd/nginx-guard-web.service` reports only expected missing installed executable warnings because the units were not installed on this host. No systemd service was enabled or started.

The following M6 exit evidence remains intentionally open and must be collected on a supported disposable or target-representative host before claiming M6 completion: daemon crash/restart soak, reboot recovery, nftables service restart/table loss/ownership drift, SQLite outage and full-disk behavior, log rotation/copytruncate under load, migration preflight/restore on the supported distribution, and independently reviewed security and complete WebUI administration/session workflows. The current development host remains ineligible for enforcement as recorded above.

## M7 informational threat-intelligence slice validation

The selected M7 slice was validated without host firewall, Nginx, service, or capability changes. The local feed adapter tests cover:

- strict JSONL records with unknown-field rejection;
- IPv4, IPv6, host-address canonicalization, and CIDR containment;
- absolute expiry filtering and rejection of an expired-only feed;
- expired loaded snapshots changing feed health to degraded with zero active indicators;
- duplicate indicator collapse using the latest expiry;
- maximum eight matches per decision;
- malformed reload failure with retention of the last valid snapshot;
- disabled mode without a feed path;
- daemon decision enrichment while preserving the existing `allow` action and zero score.

The feed is local-file only in this slice. No outbound request, credential, retry, external action, or new dependency exists. Feed state is in memory and no SQLite migration was added. An enabled feed without a valid snapshot marks status/diagnostics degraded, but does not alter readiness's firewall safety gates or authorize any mutation. The M7 slice is complete for its selected exit criteria; the remaining M7 candidates and the open M5/M6/M2 gates are not claimed complete.

## M8 Phase U1 signed release pipeline validation (UPD-013)

The signed release pipeline was validated on the development host without installing a service, changing Nginx, changing the host firewall, or granting a new host capability:

- `sh -n deploy/release/build.sh deploy/release/verify.sh` passed.
- `./deploy/release/build.sh` built all three binaries and the WebUI and wrote `dist/release.json` with the SHA-256 and size of every bundle artifact. Without a signing key it wrote an unsigned manifest and printed a warning.
- `./deploy/release/verify.sh dist` passed and verified every artifact checksum and the allowlisted bundle layout.
- A throwaway Ed25519 key signed the bundle and `NGINX_GUARD_PUBLIC_KEY=... ./deploy/release/verify.sh dist` verified the signature and checksums.
- Appending bytes to a copied binary was rejected with an artifact size mismatch.
- Replacing `release.json.sig` with an invalid signature was rejected.
- Verifying with a different public key was rejected with a signature verification failure.
- `go test ./cmd/nginx-guard-release/... ./deploy/ ./internal/update/` passed, including sign/verify, tampered artifact, tampered signature, mismatched signature, and unsigned-manifest tests.
- `go test ./...` and `go vet ./...` passed.

The CI workflow was not executed from this repository. The workflow now requires the `NGINX_GUARD_SIGNING_KEY` secret, writes it to `$RUNNER_TEMP` with `umask 077`, signs the manifest, verifies the signature and checksums, runs the two tamper checks, and publishes `release.json` and `release.json.sig` with the tarball and checksum. The private key is never committed or uploaded. The release workflow has not yet published a release from this repository.

## M8 Phase U5 end-to-end update lifecycle validation (UPD-052)

The full update lifecycle was validated on the development host inside a disposable private user and mount namespace. The test never installed a system service, changed Nginx, changed the host firewall, or granted a new host capability.

Command:

```bash
go test ./tests/update/... -run TestUpdateLifecycleEndToEnd -v
```

Result: `PASS` (`ok github.com/nginx-guard/nginx-guard/tests/update`). The verbose child output showed the production helper completing both operations:

```text
privileged helper: completed update operation for v1.1.0
privileged helper: completed update operation for v1.1.0
```

The test re-executes itself under `unshare --user --map-root-user --mount --propagation private` and mounts disposable tmpfs filesystems over `/var`, `/usr/libexec`, `/usr/share`, and `/etc`. Inside that namespace it:

1. Installs the current `v1.0.0` versioned layout (`versions/v1.0.0` plus `current` symlinks) and its systemd units.
2. Creates the SQLite database through the production migration runner, seeds a durable `update_state` row and an audit sentinel, checkpoints the WAL, and records the schema version and migration count.
3. Publishes a signed `v1.1.0` bundle with a throwaway Ed25519 key, writes the pinned public key to `/etc/nginx-guard/update-public-key`, and writes the signed manifest source.
4. Runs the production `update.Checker` and asserts `available` for the newer compatible release.
5. Runs the production `update.Stager` and asserts the bundle is verified and staged atomically.
6. Runs the real `nginx-guard-update` helper binary with a bounded authorization marker. The helper re-verifies the marker, manifest signature, and every artifact checksum, backs up the database, installs `versions/v1.1.0`, flips the `current` symlinks, installs the changed units, runs `systemctl daemon-reload`, starts the daemon, polls the real loopback `/readyz` endpoint, then starts the WebUI.
7. Asserts the applied result, the new `current` version, the installed unit, the retained versions, the database backup, and the unchanged live database.
8. Runs the helper again with a rollback marker and asserts the restored `v1.0.0` version, the `rolled_back` result, the database backup, and the unchanged live database.
9. Reopens the database through the production migration runner and asserts the schema version and migration count are unchanged, the audit sentinel survives, and the seeded `update_state` row is intact. This confirms the database is preserved and migrations are forward-only.

The test uses a fixed-argument fake `systemctl` because systemd is not run inside the user namespace, and a local HTTP readiness endpoint on `127.0.0.1:9817` because the helper polls the documented fixed readiness URL. The helper binary is built with `CGO_ENABLED=0` so it runs after `/etc` is hidden. The test skips when `unshare`, `go`, or the readiness port is unavailable; it never falls back to the developer or production host paths.

Limitations: this is a disposable namespace test, not a full VM or a real systemd boot. It does not exercise a real service manager, a real daemon process, or a real WebUI process. The existing `internal/update` tests cover the failure, tamper, and readiness-failure paths; this test covers the successful end-to-end lifecycle and the database/migration invariants.

## M8 final verification and integration pass

This pass re-ran the complete M8 self-update verification against the exit criteria and the Update release gate on the development host. It installed no system service, changed no Nginx configuration, changed no host firewall state, and granted no new host capability. The release build used a throwaway Ed25519 key generated only for this run; the key was deleted afterward and never entered the repository.

### Command results

| Command | Result |
|---|---|
| `gofmt -l ./cmd ./internal ./tests` | Clean (no output, exit 0) |
| `go test ./...` | Pass (all packages `ok`) |
| `go test -race ./...` | Pass (exit 0) |
| `go vet ./...` | Pass (exit 0) |
| `go build ./...` | Pass (exit 0) |
| `make verify` | Pass (exit 0; Go vet + Go tests + frontend tests) |
| `pnpm --dir web format` | Exit 0; corrected pre-existing line-wrap drift in `web/src/main.ts` and `web/src/main.test.ts` (formatting only) |
| `pnpm --dir web lint` | Pass (exit 0) |
| `pnpm --dir web test` | Pass (19 tests) |
| `pnpm --dir web build` | Pass (exit 0) |
| `sh -n deploy/release/build.sh deploy/release/verify.sh deploy/debian/install.sh` | Pass (exit 0) |
| `systemd-analyze verify deploy/systemd/*.service deploy/update/*.service` | Only the expected missing-executable warnings for the not-installed `current/` binaries and helper; no unit syntax or directive errors |
| `./deploy/release/build.sh && ./deploy/release/verify.sh dist` | Pass with a throwaway signing key; `dist/` removed afterward |

The `systemd-analyze verify` exit status is non-zero only because the units reference `/usr/libexec/nginx-guard/current/...` and `/usr/libexec/nginx-guard/nginx-guard-update`, which are not installed on this development host. This matches the previously recorded M6/UPD-030 result and is not a unit defect.

### Exit-criteria evidence

| Exit criterion | Result | Evidence |
|---|---|---|
| Signed manifest + checksums verify | Pass | Signed `release.json` + `release.json.sig` built and verified with `NGINX_GUARD_PUBLIC_KEY`; `TestManifestSignAndVerify`, `TestVerifyManifestAcceptsSignedManifest`, `TestVerifyBundleAcceptsMatchingFiles` |
| Tampered/unsigned/oversized/wrong-arch/path-traversing bundles refused | Pass | Manual tamper: appended artifact byte → size mismatch; replaced `release.json.sig` → signatures differ; wrong public key → signature verification failed. Unit tests: `TestManifestVerifyRejectsTamperedPayload`, `TestVerifyArtifactRejectsOversizedArtifact`, `TestValidateBundleArchiveRejectsTraversal`, `TestValidateBundleArchiveRejectsOversizedFile`, `TestStagerRejectsOversizedBundle`, `TestCheckerReportsOversizedResponse`, checker `arch mismatch` case |
| Apply only after explicit admin confirmation and audited | Pass | `TestUpdateApplyRouteRequiresAdminCSRFAndConfirmation`, `TestApplyUpdateRequiresExplicitConfirmation`, `TestApplyUpdateWritesBoundedAuthorizationMarker`, `TestRollbackUpdateRequiresExplicitConfirmation`, `TestRollbackUpdateWritesRollbackMarker` |
| Failed readiness auto-rolls back | Pass | `TestApplierRollsBackOnReadinessFailure`, `TestApplierRollbackRestoresOnReadinessFailure` |
| WebUI never gains root/`CAP_NET_ADMIN`; daemon never accepts arbitrary shell/paths | Pass | `nginx-guard-web.service` runs as `nginx-guard-web` with an empty `CapabilityBoundingSet=`; helper runs fixed `--staging-dir`/`--marker` args only; `TestServiceArtifactsKeepPrivilegeInTheDaemonOnly`, `TestUpdateHelperUnitsAreNarrowAndRootOwned`, `TestUpdateHelperHasNoShellPath`, `TestApplyUpdateRejectsStagedPathOutsideStagingDirectory` |
| DB backup + forward-only migration preflight part of apply | Pass | `TestApplierAbortsBeforeSwapWhenBackupFails`, `TestApplierBackupIncludesDatabaseSidecars`; `TestUpdateLifecycleEndToEnd` asserts the schema version and migration count are unchanged and seeded rows survive |
| `update.enabled` false by default | Pass | `configs/config.example.yaml` ships `enabled: false`; the Debian installer copies that file and only overrides socket/database/UIDs/mode/topology/nftables, preserving `update.enabled: false` |
| Daemon `update.public_key` and helper key match the release key | Pass (procedure) | `verify.sh` with `--require-signature` verified the throwaway key; the runbook requires the same base64 key in `update.public_key` and `/etc/nginx-guard/update-public-key` |
| Operator can disable the feature and stop the `.path` unit | Pass (documented) | `docs/OPERATIONS.md` "Emergency stop" disables `nginx-guard-update.path`, sets `update.enabled: false`, and removes the marker |
| Apply/rollback/emergency-stop runbook reviewed; DB restore path tested | Pass (documented) | `docs/OPERATIONS.md` self-update runbook; the e2e test exercises the database backup and forward-only migration invariants |

The end-to-end lifecycle test also passed in this pass:

```bash
go test ./tests/update/... -run TestUpdateLifecycleEndToEnd -v
```

Result: `PASS` (`ok github.com/nginx-guard/nginx-guard/tests/update`), with the production helper completing both the apply and rollback operations for `v1.1.0`.

### Findings and limitations

- The committed `web/src/main.ts` and `web/src/main.test.ts` were not Prettier-formatted; the required `pnpm --dir web format` command rewrapped a few long lines. The change is formatting only and is retained so the tree matches the formatter output.
- The release build requires `NGINX_GUARD_VERSION`; the pass supplied `v0.1.0`, the current commit, and a UTC build date, matching `docs/RELEASE.md`.
- The CI release workflow was not executed from this repository; the local signed build/verify and the tamper checks stand in for it.
- The release bundle and Debian installer still do not package the `nginx-guard-update` helper, its units, or the public-key file; this remains the documented packaging gap (see `docs/ARCHITECTURE.md` §15 and `docs/RELEASE.md`).
- The e2e test is a disposable namespace test, not a real systemd boot or VM; it does not exercise a real service manager, daemon process, or WebUI process.

### Gate status update

| Gate | Status | Reason |
|---|---|---|
| M8 signed manifest + checksum verification | Passed | Signed build verified with a pinned public key; tamper/wrong-key refused |
| M8 bundle refusal (tampered/unsigned/oversized/wrong-arch/path-traversal) | Passed | Manual tamper checks and unit tests |
| M8 admin-confirmed, audited apply | Passed | Control-route and service tests |
| M8 readiness-gated automatic rollback | Passed | Applier tests |
| M8 privilege boundary (no WebUI root/`CAP_NET_ADMIN`, no arbitrary shell/paths) | Passed | Unit files and deploy tests |
| M8 database backup + forward-only migration preflight | Passed | Applier tests and e2e test |
| M8 helper/units/key packaging in release bundle | Open (documented) | Release bundle and installer do not yet package the helper, units, or key file |
