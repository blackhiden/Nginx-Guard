# Changelog

All notable changes to this project are recorded in this file.

## Unreleased

### Changed

- WebUI defaults to listening on `0.0.0.0:8080` and accepts valid IP addresses or `localhost`; Debian installation output warns that the default listener is plaintext HTTP and must be network-restricted.

### Fixed

- Release publishing now checks out the triggering tag in the publish job so `gh release create --verify-tag` runs inside a Git repository.

### Added

- M8 update checker (UPD-020): a typed `internal/update.Checker` that fetches a signed manifest from an HTTPS URL or local file, enforces HTTPS, a bounded response size, host-restricted redirects, and a request timeout, verifies the manifest, and reports `up_to_date`, `available`, `pinned`, `incompatible`, or `error` with stable reason codes. It reuses the existing manifest/verification primitives, never mutates state, and never auto-applies. Adds the `update.max_manifest_bytes` configuration bound (default 1 MiB, at most 16 MiB).
- Signed release manifest pipeline (UPD-013): `deploy/release/build.sh` now writes `release.json` with every bundle artifact's SHA-256 and size and, when `NGINX_GUARD_SIGNING_KEY_FILE` is set, signs it with Ed25519 and writes `release.json.sig`. `deploy/release/verify.sh` verifies the signature and checksums, and the release workflow fails on a missing key, a bad signature, or a checksum mismatch, runs tamper checks, and publishes `release.json` and `release.json.sig` alongside the tarball and checksum. The new `cmd/nginx-guard-release` build tool reuses the `internal/update` manifest schema and signing contract.

- Tag-triggered GitHub Actions release workflow: validates and builds the Linux amd64 release bundle, verifies its embedded version, and publishes a tarball plus SHA-256 checksum with generated release notes using a separate least-privilege publish job.

- Debian-based installer for built release bundles. It creates separate locked daemon, CLI, and WebUI accounts; installs the existing hardened systemd units and tmpfiles configuration; initializes an observe-only/`nftables.enabled: false` config with distinct peer UIDs; and enables both units, starting or restarting them when explicitly invoked. Existing configuration and database state are preserved, and mismatched existing config paths/UIDs fail closed.
- M7 informational threat-intelligence slice: optional bounded local JSONL feed with canonical IP/CIDR indicators, provenance and expiry, atomic reload with last-known-good retention, degraded feed diagnostics, bounded decision enrichment, and explicit non-enforcement semantics. No new dependency, SQLite migration, outbound network client, credential path, or nftables behavior was added.
- M6 production-hardening slice: strict daemon configuration and SQLite permissions, daemon-owned bounded Prometheus metrics, liveness/readiness reason codes, loopback operational endpoints, daemon-only capability systemd unit, unprivileged WebUI unit, tmpfiles layout, structured Nginx log example, reproducible release scripts, and production backup/recovery/runbook documentation. Operational failure soak evidence and full M6 exit criteria remain open.

 - M5 automatic-mitigation slice: durable effective operating modes with fresh-install `observe` default, administrator-only mode preview/transition and audit history, bounded automatic decision queue/batching, direct client/peer eligibility checks, protected/allowlist/duplicate/cooldown/capacity enforcement, bounded duration escalation, automatic decision enforcement metadata, expiry/recovery scheduling, side-effect-free automatic simulation, durable reconciliation/drift counts, typed automatic rollback, CLI mode/audit/reconcile/plan commands, bounded authenticated polling, and authenticated WebUI mode/audit/firewall-posture workflows. Broader M5 explorer and user/session administration coverage remains open.

- Observe-only foundation with daemon, CLI, WebUI server, strict configuration validation, SQLite migration infrastructure, and local status diagnostics.
- M1 Nginx JSON ingestion: bounded polling tailers, canonical parsing, rotation and truncation recovery, source health counters, bounded recent events, offline JSONL replay, and read-only CLI/API event inspection.
- M2 observe-only detection: bounded rolling aggregation, weighted request-rate, selected status-ratio, path-diversity, method-burst, and connection-request-burst signals; explainable in-memory decisions and recommendations; strict policy YAML; deterministic `policy test`; policy and decision Unix-socket routes; and fixture-backed WebUI recommendation and Decision Explorer views.
- M2 validation tooling: parser and parser-to-evaluator benchmarks, privacy-preserving `policy calibrate` aggregate replay with input fingerprinting, and documented M0/M2 environment-validation evidence and gates.
- M3 nftables foundation: typed dry-run plans for the dedicated `inet nginx_guard` table, IPv4/IPv6 timeout sets and family-guarded set-lookup/drop rules, managed-base-chain or manual-jump integration, daemon-owned read-only netlink inspection/preflight, ownership/conflict diagnostics, `firewall status` and `firewall plan` Unix-socket CLI commands, and private-network-namespace foundation tests that preserve unrelated resources.
- M4 manual mitigation and authenticated control plane: forward-only SQLite migration `0002_manual_control_plane`; repositories for policy snapshots, decisions, bans, audit records, users, hashed sessions/CSRF values, allowlists, and exact-plan authorization; Argon2id local accounts with admin/operator/viewer RBAC; peer-credential-gated Unix-socket mutations; authenticated loopback WebUI forwarding; temporary IPv4/IPv6 host blocks, allowlists, restart recovery, reviewed foundation provisioning, and verified-owned emergency disable.