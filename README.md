# nginx-guard

`nginx-guard` is a Linux host-level Nginx traffic observation and nftables mitigation system. It currently includes **M3 read-only nftables inspection and dry-run foundation planning**. The repository includes three separately runnable binaries:

- `nginx-guardd`: daemon that owns application state and will be the only process permitted to control nftables.
- `nginx-guard`: CLI client for the daemon's local Unix-socket API.
- `nginx-guard-web`: loopback-only unprivileged server for the WebUI static assets.

Automatic enforcement, manual blocks, durable decision storage, and authentication are not implemented yet. The daemon observes configured structured Nginx JSON log files, evaluates bounded policies in `observe` mode, and does not expose any nftables mutation command.

## Quick start

Requirements: Go 1.26+, Node.js 22+, and pnpm 10+.

```bash
pnpm --dir web install
make verify
make build
cp configs/config.example.yaml /tmp/nginx-guard.yaml
```

For a local daemon, edit the copied configuration so `runtime.socket` and `runtime.database` point to writable temporary locations, then run:

```bash
go run ./cmd/nginx-guardd --config /tmp/nginx-guard.yaml
go run ./cmd/nginx-guard status --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard doctor --socket /tmp/nginx-guard/daemon.sock --file /tmp/nginx-guard.yaml
go run ./cmd/nginx-guard events tail --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard policy status --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard decisions list --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard firewall status --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard firewall plan --socket /tmp/nginx-guard/daemon.sock
```

Start the WebUI after building it:

```bash
pnpm --dir web build
go run ./cmd/nginx-guard-web --assets ./web/dist --listen 127.0.0.1:8080
```

The WebUI starts with a visibly labeled M2 fixture preview, including source decision counts and an explainable Decision Explorer. Its **Attempt local API** action calls typed future `/api/v1` contracts and currently reports the expected disconnected state because authenticated HTTP-to-daemon forwarding is an M4 deliverable. The WebUI process opens neither SQLite nor nftables.

## CLI

```text
nginx-guard version
nginx-guard status [--socket PATH] [--output text|json]
nginx-guard doctor [--file PATH] [--socket PATH] [--output text|json]
nginx-guard config validate [--file PATH] [--output text|json]
nginx-guard sources list [--socket PATH] [--output text|json]
nginx-guard sources status [--socket PATH] [--output text|json]
nginx-guard events tail [--socket PATH] [--source ID] [--limit N] [--output text|json]
nginx-guard events replay --file EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--limit N] [--output text|json]
nginx-guard policy status [--socket PATH] [--output text|json]
nginx-guard policy test --policy POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--limit N] [--output text|json]
nginx-guard policy calibrate --policy POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--traffic-classification benign|mixed|unknown] [--output text|json]
nginx-guard decisions list [--socket PATH] [--source ID] [--client-ip IP] [--vhost HOST] [--action allow|observe|recommend_block] [--limit N] [--output text|json]
nginx-guard firewall status [--socket PATH] [--output text|json]
nginx-guard firewall plan [--socket PATH] [--output text|json]
```

`events tail` returns a bounded in-memory snapshot of canonical events, newest first. It never returns raw source lines and omits query strings. `events replay` remains parser-only. `policy test` replays JSONL through that parser, rolling aggregation, signals, and the supplied strict policy YAML in memory; it does not contact the daemon, write SQLite, or communicate with a firewall. `policy calibrate` evaluates every accepted input event but emits only aggregate action/reason counts and an input SHA-256 fingerprint. It reports `false_positive_candidates` only for input that an operator has independently classified as benign; it neither persists the input nor decides that traffic is legitimate.

## M3 firewall inspection and planning

- Set `nftables.enabled: true` only to let the privileged daemon inspect nftables through netlink. It remains safe when disabled: `firewall status` reports `disabled` and `firewall plan` still returns the validated dry-run plan.
- `firewall status` reads table, chain, set, and element metadata for the configured `inet nginx_guard` table. It reports structural ownership candidates, ownership conflicts, base-chain hook/priority collisions, known `firewalld` or UFW table indicators, timeout-set observations, and direct-source eligibility. It never claims that structural matching authorizes mutation.
- `firewall plan` prints typed IPv4 and IPv6 timeout-set definitions, their exact family-guarded source-address set-lookup/drop rules, and the selected `managed_base_chain` or `manual_jump` integration. Its JSON result always contains `dry_run: true` and `mutation_allowed: false`.
- M3 has no CLI/API route for provisioning, blocking, unblocking, reconciliation, flushing, replacing, or deleting firewall objects. The adapter contains no flush/delete/set-element mutation API. Its isolated test-only foundation provisioner creates only an absent `inet nginx_guard` table, its bounded timeout sets, configured chain, and fixed typed set-lookup/drop rules in a private network namespace.
- The plan remains review-required when no enabled source has `topology: direct`; `proxied` and `observe_only` sources are never eligible for host input-hook enforcement.

## M2 detection behavior

- The live parser feeds bounded rolling windows keyed by normalized client IP. Host scope combines configured sources and vhosts; a per-vhost override isolates its own vhost key.
- Policies support weighted request-rate, 401/403/404/429 status-ratio, path-diversity, method-burst, and Nginx connection-request-burst signals. Every active signal reports its observed value, threshold, window, weight, stable code, and explanation.
- The evaluator returns `allow`, `observe`, or `recommend_block`. `recommend_block` is an M2 recommendation only: it does not create a block, write a database row, or invoke a firewall.
- Recent decisions are held only in a fixed-capacity in-memory ring buffer (`policy.recent_decisions`, default 512, maximum 5000). Aggregation keys, events per key, and path cardinality are also bounded by the active policy.
- `GET /v1/policy` and `GET /v1/decisions` are daemon-only Unix-socket API routes. Decisions support bounded source, client IP, vhost, and action filtering.
- `configs/web-abuse-default.example.yaml` is a complete M2 policy example. The default configuration names its intended installed location; until that file exists, the daemon uses the equivalent conservative built-in observe-only policy.

## M1 ingestion behavior retained

- One polling tailer runs for each enabled file source.
- A live tailer starts at the current end of its file so daemon startup does not replay an unbounded historical access log. Use `events replay` to inspect a JSONL file offline.
- The tailer handles complete and partial lines, rename rotation, `copytruncate`, oversized records, and temporarily missing files without terminating the daemon.
- Parsed events distinguish client and peer IPs, normalize IPv4-mapped IPv6, enforce an HTTP status range of 100 to 599, and retain paths without query strings.
- The queue, source counters, invalid-record error codes, rotations, truncations, reader failures, and drops are bounded and visible through `status`, `sources status`, `doctor`, and the Unix-socket API.
- Raw lines exist only transiently between the tailer and parser. They are not written to SQLite, logs, API responses, or the WebUI fixture data.

## Security posture

- Fresh configuration defaults to `observe` mode.
- The daemon starts only in `observe` mode during this milestone.
- Only `internal/firewall/nftables` imports the pinned `github.com/google/nftables` library. CLI and WebUI remain Unix-socket/API clients and do not access netlink.
- Firewall status and plan are read-only/dry-run. No user-facing command can provision, flush, replace, delete, block, or unblock nftables resources.
- The production adapter does not shell out to `nft`; the executable is used only by the fixed-argument, disposable-network-namespace integration test.
- SQLite is opened only by `nginx-guardd`; CLI and WebUI are transport clients.
- M2 policy decisions are in-memory only. The existing SQLite `decision_events` schema remains unused until M4 repository work.
- The WebUI server accepts loopback addresses only and does not provide unauthenticated operational endpoints.
- Raw Nginx records, cookies, authorization headers, request bodies, and query strings are not persisted.

## Validation status

`docs/VALIDATION.md` records the reproducible M0/M2/M3 validation evidence and deployment gates. It includes parser/evaluator benchmark measurements, isolated Nginx structured-log tests, and isolated nftables foundation/timeout-set checks. It also records why the current development host is **not eligible for enforcement**: its host firewall cannot be inspected without privilege, its installed Nginx configuration is inactive/invalid, and no trusted client-to-peer mapping or real structured observe-mode traffic is available.

Before considering a deployment for automatic enforcement, run `policy calibrate` over independently reviewed normal traffic and preserve the result in the deployment's protected evidence store. Do not commit access logs or host-specific evidence to this repository.

## WebUI design decisions

The WebUI follows `docs/DESIGN.md`:

- A warm light workspace is used for dense operational scanning.
- The dark frosted shell separates global navigation and service context from active investigations.
- Orange is limited to active navigation, focus, and real operational emphasis.
- System fonts reduce deployment risk and keep operational text legible.
- Motion is limited to short hover and theme transitions.

## Project documentation

The product contract lives in `docs/PRD.md`, `docs/ARCHITECTURE.md`, `docs/CODE_GRAPH.md`, `docs/SPECIFICATION.md`, `docs/SCHEMA.md`, `docs/ROADMAP.md`, and `docs/DESIGN.md`. `docs/VALIDATION.md` records environment-specific validation evidence and gates.