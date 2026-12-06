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

The command completed successfully. The installed `nft` CLI accepts the required timeout-set syntax and the tested batch input in an isolated namespace. This does not validate the planned Go netlink adapter, host base-chain priorities, ownership checks, existing host rules, or firewall-manager interaction; those remain M3 work.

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
| M2 parser/evaluator benchmark baseline | Passed | Reproducible Go benchmark results recorded above |
| M2 representative-rate and cardinality validation | Blocked | The deployment's expected RPS and active-source cardinality are not recorded |
| M2 real-traffic false-positive validation | Blocked | No reviewed structured observe-mode traffic is available |
