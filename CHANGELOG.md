# Changelog

All notable changes to this project are recorded in this file.

## Unreleased

### Added

- Observe-only foundation with daemon, CLI, WebUI server, strict configuration validation, SQLite migration infrastructure, and local status diagnostics.
- M1 Nginx JSON ingestion: bounded polling tailers, canonical parsing, rotation and truncation recovery, source health counters, bounded recent events, offline JSONL replay, and read-only CLI/API event inspection.
- M2 observe-only detection: bounded rolling aggregation, weighted request-rate, selected status-ratio, path-diversity, method-burst, and connection-request-burst signals; explainable in-memory decisions and recommendations; strict policy YAML; deterministic `policy test`; policy and decision Unix-socket routes; and fixture-backed WebUI recommendation and Decision Explorer views.
- M2 validation tooling: parser and parser-to-evaluator benchmarks, privacy-preserving `policy calibrate` aggregate replay with input fingerprinting, and documented M0/M2 environment-validation evidence and gates.
- M3 nftables foundation: typed dry-run plans for the dedicated `inet nginx_guard` table, IPv4/IPv6 timeout sets and family-guarded set-lookup/drop rules, managed-base-chain or manual-jump integration, daemon-owned read-only netlink inspection/preflight, ownership/conflict diagnostics, `firewall status` and `firewall plan` Unix-socket CLI commands, and private-network-namespace foundation tests that preserve unrelated resources.