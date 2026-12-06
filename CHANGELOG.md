# Changelog

All notable changes to this project are recorded in this file.

## Unreleased

### Added

- Observe-only foundation with daemon, CLI, WebUI server, strict configuration validation, SQLite migration infrastructure, and local status diagnostics.
- M1 Nginx JSON ingestion: bounded polling tailers, canonical parsing, rotation and truncation recovery, source health counters, bounded recent events, offline JSONL replay, and read-only CLI/API event inspection.
- M2 observe-only detection: bounded rolling aggregation, weighted request-rate, selected status-ratio, path-diversity, method-burst, and connection-request-burst signals; explainable in-memory decisions and recommendations; strict policy YAML; deterministic `policy test`; policy and decision Unix-socket routes; and fixture-backed WebUI recommendation and Decision Explorer views.
- M2 validation tooling: parser and parser-to-evaluator benchmarks, privacy-preserving `policy calibrate` aggregate replay with input fingerprinting, and documented M0/M2 environment-validation evidence and gates.