# nginx-guard

`nginx-guard` is a Linux host-level Nginx traffic observation and nftables mitigation system. It includes the M4 authenticated control plane, the first M5 automatic-mitigation workflow, the M6 production-hardening slice, the first M7 informational threat-intelligence enrichment slice, and the M8 signed self-update lifecycle while preserving a durable observe-only default. The repository includes three separately runnable binaries:

- `nginx-guardd`: daemon that owns application state and will be the only process permitted to control nftables.
- `nginx-guard`: CLI client for the daemon's local Unix-socket API.
- `nginx-guard-web`: unprivileged server for WebUI assets and authenticated HTTP-to-daemon forwarding, listening on all IPv4 interfaces (`0.0.0.0:8080`) by default.

M5 adds durable `observe`, `manual`, and `enforce` mode state, administrator-only mode transitions, bounded automatic recommendation queueing and batching, direct-source and client/peer eligibility checks, cooldown and duration escalation bounds, automatic decision result metadata, audit inspection, automatic simulation, durable reconciliation/drift reporting, typed automatic rollback, and authenticated WebUI mode/audit/firewall-posture workflows. A fresh database still starts in `observe`; `enforce` requires an explicit administrator transition and a verified authorized firewall plan.

M6 adds loopback-only daemon liveness/readiness/metrics endpoints, bounded low-cardinality Prometheus metrics, strict daemon configuration permission checks, SQLite permission reassertion, systemd/tmpfiles deployment artifacts, separate daemon/CLI/WebUI identities, reproducible release scripts, an optional Debian systemd installer, an Nginx structured-log example, and the production runbook in `docs/OPERATIONS.md`. Builds and tests do not install or activate services; explicitly running the installer enables and starts the daemon and WebUI without modifying nftables or Nginx configuration. The WebUI listens on all IPv4 interfaces by default; it serves plaintext HTTP, so restrict port 8080 to trusted networks or use a TLS-terminating reverse proxy with direct backend access blocked.

M7 adds an optional local JSONL threat-intelligence feed. Validated IP/CIDR indicators carry a bounded provenance string and expiry time, are held only in memory, and are attached to recent decision explanations for operator review. Feed matches never change policy scores or actions, never make a source eligible, never create or extend a block, and never write nftables. An enabled feed with no valid snapshot is reported as degraded while the last valid snapshot remains available; readiness and enforcement gates remain independent of this informational signal.

M8 adds an opt-in signed self-update lifecycle. The daemon checks a signed release manifest, verifies and stages a bundle, and an administrator can apply or roll back the staged release from the CLI or WebUI. The daemon never executes the apply itself: it writes a bounded authorization marker, and a root-owned `nginx-guard-update` helper invoked by a systemd `.path`/`.service` pair performs the file replacement and service restart. The feature is disabled by default (`update.enabled: false`), the WebUI never gains root or `CAP_NET_ADMIN`, and the helper accepts only a staging directory and a marker path.

## Quick start

Requirements: Go 1.26+, Node.js 22+, and pnpm 10+.

```bash
pnpm --dir web install
make verify
make build
cp configs/config.example.yaml /tmp/nginx-guard.yaml
chmod 0640 /tmp/nginx-guard.yaml
```

### Build a Debian release bundle

On a Debian build machine, install the basic build tools:

```bash
sudo apt update
sudo apt install -y build-essential ca-certificates git golang-go nodejs npm
```

Check that the installed Go version meets the `go 1.26.0` requirement in `go.mod` and that Node.js is version 22 or newer. Debian's package versions may be older; if so, use a newer package source supported by your Debian release before continuing. Install pnpm 10 with npm:

```bash
go version
node --version
sudo npm install --global pnpm@10
pnpm --version
```

Run the following from the repository root. Replace the example release version with the version you are building:

```bash
make verify

export NGINX_GUARD_VERSION=v0.1.0
export NGINX_GUARD_COMMIT="$(git rev-parse HEAD)"
export NGINX_GUARD_BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
./deploy/release/build.sh

./deploy/release/verify.sh dist
```

The release script builds all three Go binaries and the WebUI, then writes the installable bundle to `dist/`. It installs frontend dependencies from the pinned lockfile. **It removes and recreates an existing `dist/` directory**, so move any release artifact there before rebuilding. It also writes `release.json` with every bundle artifact's SHA-256 and size; when `NGINX_GUARD_SIGNING_KEY_FILE` points at a base64 Ed25519 private key, it signs the manifest and writes `release.json.sig`. A local build without a key writes an unsigned manifest and `verify.sh` checks the checksums only; set `NGINX_GUARD_PUBLIC_KEY` (or the signing key file) to require and verify the signature. Copy the verified `dist/` bundle to the Debian systemd host where you intend to install nginx-guard. For automated GitHub Releases, push a `v*` version tag; the release workflow runs checks, signs the manifest with the `NGINX_GUARD_SIGNING_KEY` secret, rejects a bad signature or checksum, and attaches a Linux `amd64` bundle, SHA-256 checksum, `release.json`, and `release.json.sig`. See [`docs/RELEASE.md`](docs/RELEASE.md).

### Debian-based installation

From the root of the unpacked release bundle, run its installer as root:

```bash
sudo ./install-debian.sh
```

The installer creates locked `nginx-guard` (daemon), `nginx-guard-cli` (direct CLI peer), and `nginx-guard-web` (WebUI) accounts. It installs the packaged binaries, WebUI assets, configuration, policy, hardened systemd units, and tmpfiles rules, then enables both units and starts or restarts them. It initializes a missing configuration with the installed socket/database paths and distinct CLI/WebUI UIDs, but refuses an existing configuration whose paths or peer UIDs do not match instead of silently rewriting it. `--no-start` installs and enables the units but skips starting/restarting them; already-running services are left running. The installer does not configure Nginx, authorize firewall changes, or enable nftables; a new config uses `topology: observe_only` and `nftables.enabled: false`. The WebUI binds to `0.0.0.0:8080` by default, so it is reachable on all IPv4 interfaces and serves plaintext HTTP. Restrict port 8080 to trusted networks, or place a TLS-terminating reverse proxy in front of it and block direct access to the WebUI port. Do not expose the plaintext listener directly to the public Internet.

Create the first WebUI administrator by supplying the password on standard input to the reserved CLI identity:

```bash
sudo -v

read -r -s -p 'Admin password: ' password; printf '\n'
printf '%s\n' "$password" | sudo -n -u nginx-guard-cli /usr/libexec/nginx-guard/nginx-guard user bootstrap --username admin --password-stdin
unset password
```

The CLI account is locked for interactive login; use `sudo -u nginx-guard-cli` for CLI requests. The password is not placed in the command arguments. Configure and validate the structured Nginx log separately using `docs/OPERATIONS.md`. Use `--no-start` to install and enable the units while deferring their start until a later boot. For a staging installation that must not enable services, install the files and units through your package/deployment workflow without running the installer.

For a local daemon, edit the copied configuration so `runtime.socket` and `runtime.database` point to writable temporary locations, then run:

```bash
go run ./cmd/nginx-guardd --config /tmp/nginx-guard.yaml
go run ./cmd/nginx-guard status --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard doctor --socket /tmp/nginx-guard/daemon.sock --file /tmp/nginx-guard.yaml
go run ./cmd/nginx-guard events tail --socket /tmp/nginx-guard/daemon.sock
nginx-guard policy mode show --socket /tmp/nginx-guard/daemon.sock
nginx-guard policy mode preview enforce --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard policy status --socket /tmp/nginx-guard/daemon.sock
nginx-guard audit list --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard decisions list --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard firewall status --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard firewall plan --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard firewall reconcile --socket /tmp/nginx-guard/daemon.sock
go run ./cmd/nginx-guard policy automatic-plan --socket /tmp/nginx-guard/daemon.sock
```

Start the WebUI after building it:

```bash
pnpm --dir web build
go run ./cmd/nginx-guard-web --assets ./web/dist --listen 0.0.0.0:8080 --daemon-socket /tmp/nginx-guard/daemon.sock
```

Before using local control mutations, configure distinct numeric `runtime.control_uids` and `runtime.web_uids` in the daemon configuration. `control_uids` identifies local OS accounts allowed to make direct privileged CLI requests. `web_uids` identifies the separate unprivileged WebUI process. The lists must not overlap. Empty lists fail closed for M4 mutation routes.

For local development, use direct CLI control without setting `web_uids`, or run the WebUI process under a separate unprivileged OS account and configure only that account's numeric UID in `web_uids`. Do not add the daemon UID, root, or the same UID to both lists.

The WebUI starts at a daemon-backed sign-in screen. It uses `HttpOnly`, `SameSite=Strict` session cookies, a separate CSRF cookie, origin checks, and server-side roles. The WebUI process opens neither SQLite nor nftables and must not hold `CAP_NET_ADMIN`. The listener defaults to `0.0.0.0:8080`; use `--listen 127.0.0.1:8080` for local-only access. The listener serves plaintext HTTP, so restrict network access to port 8080 or use a TLS-terminating reverse proxy with direct access to the WebUI port blocked.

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
nginx-guard policy mode show|preview|set observe|manual|enforce [--socket PATH] [--output text|json]
nginx-guard policy automatic-plan [--socket PATH] [--limit N] [--output text|json]
nginx-guard policy test --policy POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--limit N] [--output text|json]
nginx-guard policy calibrate --policy POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--traffic-classification benign|mixed|unknown] [--output text|json]
nginx-guard decisions list [--socket PATH] [--source ID] [--client-ip IP] [--vhost HOST] [--action allow|observe|recommend_block] [--limit N] [--output text|json]
nginx-guard audit list [--socket PATH] [--limit N] [--operation OPERATION] [--output text|json]
nginx-guard firewall status [--socket PATH] [--output text|json]
nginx-guard firewall plan [--socket PATH] [--output text|json]
nginx-guard firewall reconcile [--socket PATH] [--output text|json]
nginx-guard firewall provision --fingerprint FINGERPRINT --yes [--socket PATH] [--output text|json]
nginx-guard firewall authorize [--socket PATH] [--output text|json]
nginx-guard firewall emergency-disable --yes [--socket PATH] [--output text|json]
nginx-guard automatic rollback --yes [--socket PATH] [--output text|json]
nginx-guard block add IP_OR_HOST_CIDR --duration DURATION --reason TEXT [--socket PATH] [--output text|json]
nginx-guard block remove IP_OR_HOST_CIDR --reason TEXT [--socket PATH] [--output text|json]
nginx-guard block list [--socket PATH] [--limit N] [--output text|json]
nginx-guard allow add IP_OR_CIDR --reason TEXT [--socket PATH] [--output text|json]
nginx-guard allow remove IP_OR_CIDR --reason TEXT [--socket PATH] [--output text|json]
nginx-guard allow list [--socket PATH] [--output text|json]
nginx-guard user bootstrap --username USER --password-stdin [--socket PATH] [--output text|json]
nginx-guard user create --username USER --role admin|operator|viewer --password-stdin [--socket PATH] [--output text|json]
nginx-guard user list [--socket PATH] [--output text|json]
nginx-guard user disable USER [--socket PATH]
nginx-guard user password-reset USER --password-stdin [--socket PATH]
nginx-guard update status [--socket PATH] [--output text|json]
nginx-guard update check [--socket PATH] [--output text|json]
nginx-guard update download [--socket PATH] [--output text|json]
nginx-guard update apply --yes [--socket PATH] [--output text|json]
nginx-guard update rollback --yes [--socket PATH] [--output text|json]
```

`events tail` returns a bounded in-memory snapshot of canonical events, newest first. It never returns raw source lines and omits query strings. `events replay` remains parser-only. `policy test` replays JSONL through that parser, rolling aggregation, signals, and the supplied strict policy YAML in memory; it does not contact the daemon, write SQLite, or communicate with a firewall. `policy calibrate` evaluates every accepted input event but emits only aggregate action/reason counts and an input SHA-256 fingerprint. It reports `false_positive_candidates` only for input that an operator has independently classified as benign; it neither persists the input nor decides that traffic is legitimate. `policy mode preview` is a server-side dry-run; `policy mode set enforce` is administrator-only and refuses unsafe topology, ownership, or authorization state. `policy automatic-plan` runs the same server-side eligibility gates without creating bans or changing nftables. `firewall reconcile` performs a fresh administrator-authorized inspection of only the configured owned resources; the WebUI reads the cached bounded result, and automatic polling also refreshes it through the daemon lifecycle. `automatic rollback --yes` removes only active automatic blocks through the typed mutator and records confirmed revocations. `update status` shows the durable update lifecycle (current version, channel, staged version, last error) and recent update history; `update check` runs the bounded manifest check; `update download` reads the release bundle from standard input and forwards it to the daemon for verification and staging. On daemon start, the daemon records the privileged helper's `result.json` outcome (`applied`/`failed`/`rolled_back`) in the append-only update history and audit log, updates the durable state, and removes the result file. `update apply --yes` requires explicit confirmation and asks the daemon to authorize the staged version; the daemon re-verifies the staged bundle, writes the bounded authorization marker, and records the audit/history entry, while the root-owned helper performs the swap. `update rollback --yes` requires explicit confirmation and asks the daemon to authorize restoring the previous version. The CLI never executes the apply or rollback itself, never bypasses the daemon, and never prints the manifest URL or staging path.

### Optional threat-intelligence feed

Set `threat_intelligence.enabled: true` and point `threat_intelligence.path` at a daemon-readable regular file. Each non-empty line must be one JSON object with exactly these fields:

```json
{"indicator":"203.0.113.8/32","source":"reviewed-feed","expires_at":"2026-12-07T13:00:00Z"}
```

The daemon validates addresses with `net/netip`, canonicalizes host addresses to `/32` or `/128`, ignores already expired records, collapses duplicates by source and indicator, and enforces the configured indicator and record-size limits. Reloads are whole-file replacements. A malformed, unreadable, oversized, or expired-only file never replaces the last valid snapshot. Feed state is in-memory and is not recovered from SQLite. Use the decisions view, `decisions list`, `status`, and `doctor` to inspect enrichment and feed health. The feed is advisory only and is never an automatic standalone ban criterion.

## Self-update workflow

The self-update feature is opt-in and disabled by default (`update.enabled: false`). When enabled, the daemon checks a signed release manifest, verifies and stages a bundle, and an administrator can apply or roll back the staged release from the CLI or WebUI. The daemon never executes the apply itself: it writes a bounded authorization marker, and a root-owned `nginx-guard-update` helper invoked by a systemd `.path`/`.service` pair performs the file replacement and service restart. The WebUI process never gains root or `CAP_NET_ADMIN`, and the helper accepts only a staging directory and a marker path, never a shell command or arbitrary filesystem path.

```yaml
update:
  enabled: false
  manifest_url: https://releases.example.test/nginx-guard/release.json
  channel: stable
  pinned_version: ""
  staging_dir: /var/lib/nginx-guard/updates
  max_bundle_bytes: 268435456
  max_manifest_bytes: 1048576
  check_interval: 6h
  public_key: "" # base64 Ed25519 release public key
  allow_prerelease: false
  source_build:
    enabled: false
    repository_url: https://github.com/blackhiden/Nginx-Guard.git
    branch: main
    build_timeout: 30m
```

Enabling the feature requires an HTTPS (or absolute local) manifest source and a base64 Ed25519 public key. The daemon pins the public key in `update.public_key`; the helper reads the matching key from the fixed root-owned `/etc/nginx-guard/update-public-key`. Releases are described by a signed `release.json` and a detached `release.json.sig`; checksum-only verification is never accepted. The apply procedure backs up the database, installs into a versioned layout, flips the `current` symlinks, restarts the daemon, waits for `/readyz`, then starts the WebUI; a failed readiness check rolls back automatically. Migrations are forward-only and rollback restores binaries only. The release bundle and Debian installer do not yet package the helper, its units, or the public-key file, so install them separately until packaging is added. See `docs/OPERATIONS.md`, `docs/RELEASE.md`, `docs/SPECIFICATION.md` §15/§16, and `docs/MERGE-PRESERVATION.md`.

The WebUI Updates view offers two administrator update methods. **Online update** ("Update now") checks the configured signed manifest, downloads and verifies the release bundle, stages it, and authorizes the privileged helper. **Fetch and build** ("Fetch & build") is an opt-in second method (`update.source_build.enabled: true`): the daemon fetches the configured HTTPS repository and branch (default `https://github.com/blackhiden/Nginx-Guard.git`, branch `main`), builds the three binaries and WebUI assets with fixed `git`, `go`, and `pnpm` commands, stages the result with a `source-build.json` manifest and artifact checksums, and authorizes the helper with a `source_apply` marker. The host must have `git`, Go (matching `go.mod`), Node.js, and pnpm installed, and the daemon's systemd sandbox must be able to run them under `/var/lib/nginx-guard/updates`. Fetch and build is a separate trust path: it does not verify the Ed25519 release signature and instead trusts the configured repository, branch, and host build toolchain. Both methods show a bounded progress bar in the WebUI and use the same backup, versioned-layout, readiness-gated apply, and rollback procedure.

## M4 manual mitigation workflow

Manual blocks are temporary exact host addresses only: an address or its explicit `/32` (IPv4) or `/128` (IPv6) form. Wider CIDRs are accepted for allowlists but deliberately refused for blocks because the M3 owned timeout sets are exact-address sets, not interval sets. Protected, trusted-proxy, loopback, link-local, multicast, unspecified, private/internal, and allowlisted targets are refused before persistence or a firewall operation.

On an approved target host, use this operator-reviewed sequence:

```bash
# 1. Review the typed plan and copy plan_fingerprint from JSON or text output.
nginx-guard firewall plan --socket /run/nginx-guard/daemon.sock --output json

# 2. Only if the dedicated table is absent and preflight is ready, create it.
nginx-guard firewall provision --fingerprint PLAN_FINGERPRINT --yes --socket /run/nginx-guard/daemon.sock

# 3. Explicitly authorize the exact current plan for element mutation.
nginx-guard firewall authorize --socket /run/nginx-guard/daemon.sock

# 4. Apply an audited temporary host block after daemon validation.
nginx-guard block add 203.0.113.8 --duration 10m --reason "reviewed incident" --socket /run/nginx-guard/daemon.sock
```

The daemon creates a pending ban and audit record first, performs a bounded typed IPv4/IPv6 set-element batch, confirms the kernel result, and only then marks the ban active. Failed application is recorded as `failed`; early removal is recorded as `revoked`; elapsed records become `expired`. On restart, unexpired desired records are reapplied only after the exact plan remains authorized and the adapter confirms the owned foundation.

For individual recovery, use `block remove`. For an emergency stop, an administrator may run `firewall emergency-disable --yes` only after the exact plan is authorized and the adapter confirms its complete owned signature. It deletes only `inet nginx_guard`; it never calls `flush ruleset` or touches unrelated resources. Re-enable requires a new plan review, provision, and authorization sequence.

### Uninstall procedure

1. While the daemon is healthy, explicitly return the effective mode to observe: `nginx-guard policy mode set observe --socket /run/nginx-guard/daemon.sock`. Confirm the audit record and status show `observe` before teardown.
2. Back up the SQLite database and record the reviewed plan/audit history required by local policy.
3. Stop the daemon using the host's approved service procedure so no new control requests race the teardown.
4. If `firewall status` confirms the exact owned structural signature and the plan is still explicitly authorized, run `nginx-guard firewall emergency-disable --yes` through the approved direct-control UID. If inspection reports drift, conflict, or unknown ownership, stop and investigate; do not force removal.
5. Remove service/config/state artifacts only through the deployment's approved package or configuration-management process.

The tool has no global flush or force-delete path. An absent, conflicting, or drifted table is intentionally not removed by the procedure.

If the daemon is unavailable while automatic enforcement is active, do not modify the host firewall manually. Stop the service through the approved deployment procedure, preserve the database and audit history, inspect the owned table in an isolated/reviewed recovery process, and use the verified-owned emergency-disable command only after the exact plan authorization and structural ownership checks succeed.

## M3/M4 firewall safety

- Set `nftables.enabled: true` to enable the privileged daemon's M4 firewall adapter. It remains safe when disabled: `firewall status` reports `disabled`, `firewall plan` still returns the validated dry-run plan, and every provision/authorization/block/unblock/emergency-disable request is refused.
- `firewall status` reads table, chain, set, and element metadata for the configured `inet nginx_guard` table. It reports structural ownership candidates, ownership conflicts, base-chain hook/priority collisions, known `firewalld` or UFW table indicators, timeout-set observations, and direct-source eligibility. It never claims that structural matching authorizes mutation.
- `firewall plan` remains a dry-run-only plan and includes a stable `plan_fingerprint`. It never itself mutates the firewall.
- M4 accepts only a reviewed plan fingerprint for foundation creation, explicit authorization for typed element changes, and administrator-confirmed emergency disable. Every mutation rechecks structural ownership and refuses absent, unowned, drifted, or conflicting state.
- The adapter batches typed IPv4/IPv6 element additions/removals, verifies kernel state after each batch, and has no raw nftables text, shell, broad flush, replacement, or unrelated-resource mutation path.
- The plan remains review-required when no enabled source has `topology: direct`; `proxied` and `observe_only` sources are never eligible for host input-hook enforcement.
- Reconciliation persists a bounded `ready`, `drift`, `conflict`, `unavailable`, or `disabled` result with desired/observed/missing/unknown element counts. A drift or conflict never authorizes mutation, and unknown kernel elements are never deleted.

### M5 automatic mitigation behavior

- The live parser feeds bounded rolling windows keyed by normalized client IP. Host scope combines configured sources and vhosts; a per-vhost override isolates its own vhost key.
- Policies support weighted request-rate, 401/403/404/429 status-ratio, path-diversity, method-burst, and Nginx connection-request-burst signals. Every active signal reports its observed value, threshold, window, weight, stable code, and explanation.
- The evaluator returns `allow`, `observe`, or `recommend_block`. In `observe` and `manual`, `recommend_block` remains informational. In `enforce`, eligible direct-source recommendations enter a bounded automatic queue and typed batch mutator; protected, allowlisted, proxied, peer-mismatched, duplicate, cooldown, capacity, drifted, and degraded decisions are skipped with durable reasons.
- Optional threat-intelligence matches are attached to bounded decision explanations with source, canonical indicator, and expiry. They are informational metadata only and do not change score, action, topology eligibility, automatic queueing, durable enforcement, or nftables state.
- Recent decisions remain in a fixed-capacity in-memory ring buffer for low-latency inspection. M4 also persists bounded decision explanations asynchronously with an immutable policy snapshot; raw log lines and sensitive fields remain excluded.
- `GET /v1/policy` and `GET /v1/decisions` are daemon-only Unix-socket API routes. Decisions support bounded source, client IP, vhost, and action filtering.
- `GET /v1/automatic` returns a bounded server-side automatic plan with eligibility explanations and no side effects. `GET /v1/firewall/reconcile` returns the cached reconciliation state; `POST /v1/firewall/reconcile` requires administrator firewall authorization and performs a fresh inspection. `POST /v1/automatic/rollback` is administrator-only and audited.
- `configs/web-abuse-default.example.yaml` is a complete M2 policy example. The default configuration names its intended installed location; until that file exists, the daemon uses the equivalent conservative built-in observe-only policy.
- Administrators can edit the detection policy (scope, window, count signals, status ratios, method bursts, decision thresholds) and mitigation bounds (minimum/default/maximum ban duration, cooldown, maximum active bans) from the WebUI System view "Detection policy" fieldset or `POST /v1/settings` (`policy` object). The daemon validates the document with the same `policy.Document.Validate()` rules, stores it inline as `policy.rules` in `runtime_configuration`, preserves policy ID, limits, and per-vhost overrides, increments the policy version only when rules change, and applies it after the next daemon start. `GET /v1/settings` returns the effective policy (`id`, `version`, `source`, `scope`, `window_seconds`, signals, decision thresholds, `vhost_overrides`) and mitigation bounds.
- Recommended starting profile for bot/crawler mitigation (calibrate with `policy calibrate` before enabling enforcement): window `60s`, `request_rate` threshold `120` weight `35`, `path_diversity` threshold `30` weight `25`, `status_ratios` 404 `0.40`/25, 401/403 `0.35`/25, 429 `0.20`/10, `observe_score: 25`, `recommendation_score: 70`, `require_multiple_signals: true`, ban bounds `1m`/`10m`/`1h`, cooldown `5m`, maximum active bans `50000`. See `docs/SPECIFICATION.md` §9 for the full profile and credential-stuffing and high-rate flood variants.

### OpenAI-compatible AI integration

- The optional `ai` configuration section points the daemon at any OpenAI-compatible chat completions endpoint: `base_url` (the API root including the version prefix, for example `https://api.openai.com/v1`), `api_key`, `model`, `timeout` (`1s..2m`, default `30s`), `max_tokens` (`1..8192`, default `512`), and `trigger_score` (`1..1000`, default `70`). It is disabled by default, and `base_url` must be HTTPS or HTTP on a loopback host.
- Administrators edit the URL, API key, model, timeout, token bound, and trigger score freely from the WebUI System view; changes apply after a daemon restart. The API key is write-only: the WebUI shows only whether a key is stored, an empty field keeps the stored key, and a checkbox clears it. Audit records store only the key-set flag.
- When enabled, a decision whose weighted score reaches `ai.trigger_score` (excluding `allow`) enters a bounded asynchronous advice queue and receives advisory guidance through the configured OpenAI-compatible endpoint. A fixed queue and the configured `policy.cooldown` per client boundary keep the integration bounded; full queue or cooldown produces `failed`/`skipped` status instead of blocking ingestion. Prompts contain only sanitized decision fields (policy, source, vhost, scope, action, score, reason, explanation, signal evidence) and never client/peer addresses, raw logs, query strings, headers, cookies, credentials, or the key. The decision explorer shows the bounded advice (`ai_advice`, `ai_advice_status`, `ai_advice_error_code`) with an explicit advisory-only note; it never changes policy, mode, bans, allowlists, authorization, or firewall state and is not persisted to SQLite.
- `POST /v1/ai/test` (admin, CSRF for browser peers) sends one bounded fixed-prompt request with the stored settings, records an `ai.test` audit entry, and returns a bounded reply preview with latency. Failures return a specific stable code (`ai_endpoint_unauthorized`, `ai_endpoint_not_found`, `ai_endpoint_rejected`, `ai_endpoint_timeout`, `ai_endpoint_unreachable`, `ai_endpoint_rate_limited`, `ai_endpoint_invalid_response`, `ai_endpoint_error`) with a bounded, key-redacted detail that includes the upstream error message when present, so a wrong base URL path, a rejected key, or an unsupported model is visible in the WebUI. A `base_url` may be the API root (`https://api.openai.com/v1`) or the full `.../chat/completions` endpoint. It never mutates firewall state, policy, or stored configuration, and the AI integration has no policy, mitigation, or enforcement authority.

## M1 ingestion behavior retained

- One polling tailer runs for each enabled file source.
- A live tailer starts at the current end of its file so daemon startup does not replay an unbounded historical access log. Use `events replay` to inspect a JSONL file offline.
- The tailer handles complete and partial lines, rename rotation, `copytruncate`, oversized records, and temporarily missing files without terminating the daemon.
- Parsed events distinguish client and peer IPs, normalize IPv4-mapped IPv6, enforce an HTTP status range of 100 to 599, and retain paths without query strings.
- The queue, source counters, invalid-record error codes, rotations, truncations, reader failures, and drops are bounded and visible through `status`, `sources status`, `doctor`, and the Unix-socket API.
- Raw lines exist only transiently between the tailer and parser. They are not written to SQLite, logs, API responses, or the WebUI.

## Security posture

- Fresh SQLite state defaults to `observe` mode. YAML cannot implicitly enable persisted enforcement on a fresh install or restart.
- `manual` permits operator-controlled mitigation but never automatic mutation. `enforce` requires an explicit administrator transition and remains degraded when safety gates are not satisfied.
- Only `internal/firewall/nftables` imports the pinned `github.com/google/nftables` library. CLI and WebUI remain Unix-socket/API clients and do not access netlink.
- Explicit administrator/operator routes provision reviewed foundations and manage manual blocks; only administrators can transition operating mode. Automatic enforcement uses the same daemon-owned typed mutator and cannot bypass ownership, plan authorization, protection, or confirmation checks.
- The production adapter does not shell out to `nft`; the executable is used only by the fixed-argument, disposable-network-namespace integration test.
- SQLite is opened only by `nginx-guardd`; CLI and WebUI are transport clients.
- SQLite stores policy snapshots, bounded decisions, bans, allowlists, audit records, users, hash-only session/CSRF values, and plan authorizations through versioned migrations.
- Passwords use Argon2id (`m=65536 KiB`, `t=3`, `p=1`); browser session and CSRF tokens are opaque and only their hashes are persisted.
- The WebUI accepts IP addresses or `localhost` as its listener. It defaults to `0.0.0.0:8080` (all IPv4 interfaces) and serves plaintext HTTP; restrict port 8080 to trusted networks or use a TLS-terminating reverse proxy with direct backend access blocked. All operational browser routes require an authenticated server-side session; state changes also require CSRF and same-origin validation.
- Raw Nginx records, cookies, authorization headers, request bodies, and query strings are not persisted.
- Threat-intelligence indicators are not persisted. The daemon retains only the bounded current in-memory snapshot and exposes no configured feed filesystem path through status, diagnostics, CLI, or WebUI.

## Validation status

`docs/VALIDATION.md` records the reproducible M0/M2/M3 validation evidence and deployment gates. It includes parser/evaluator benchmark measurements, isolated Nginx structured-log tests, and isolated nftables foundation/timeout-set checks. It also records why the current development host is **not eligible for enforcement**: its host firewall cannot be inspected without privilege, its installed Nginx configuration is inactive/invalid, and no trusted client-to-peer mapping or real structured observe-mode traffic is available.

Before considering a deployment for automatic enforcement, run `policy calibrate` over independently reviewed normal traffic and preserve the result in the deployment's protected evidence store. Do not commit access logs or host-specific evidence to this repository.

## Production hardening

See `docs/OPERATIONS.md` for installation, identity and permission requirements, backup/restore, migrations, Nginx deployment validation, firewall/mode gates, restart recovery, drift handling, emergency rollback, and uninstall. See `docs/RELEASE.md` for reproducible binaries, frontend asset builds, release layout, and artifact verification. The optional daemon endpoints are `/livez`, `/readyz`, and `/metrics`; the default configuration keeps metrics disabled until explicitly enabled.

## Debug logging

`nginx-guardd` emits structured JSON logs to stderr/journald. Set `runtime.log_level: debug` in the configuration to enable bounded debug diagnostics; the default `info` level suppresses them. Debug records cover daemon lifecycle, source tailer startup, per-record parse failures, evaluated decisions, automatic-queue outcomes, decision persistence, operating-mode changes, and firewall inspection/reconciliation.

The `firewall_plan_built` record lists the expected table, chain, hook, priority, and each timeout set's `default_timeout_ms` and `max_elements`. The `firewall_reconcile_inspect` and `firewall_diagnostics` records list the observed sets and chains. Compare the expected and observed records to diagnose ownership conflicts, such as a set whose observed `default_timeout_ms` is `0` because it was created without a default `timeout` value. Debug records never include raw access-log lines, query strings, credentials, session tokens, or CSRF values. Return the level to `info` after diagnosis to avoid high-volume logging.

## WebUI runtime settings and daemon restart

The complete effective configuration is stored in SQLite (`runtime_configuration`, migration `0008_runtime_configuration`). A fresh database imports the validated legacy `/etc/nginx-guard/config.yaml` once (and any pre-existing `runtime_settings` overrides), records `configuration.import`, and then treats SQLite as authoritative; later YAML edits are ignored except the bootstrap database path. YAML is deprecated for removal in the next release. The WebUI System view lets an administrator edit `nftables.enabled`, the bounded `ingestion` values, and the configured sources, and restart `nginx-guardd.service` without SSH. Changes are validated against the complete stored configuration, preserve unrelated fields, are audited as `settings.update`, and apply on the next daemon start; the view reports `restart_required` until then. Enabling `nftables.enabled` makes M3 inspection and planning available but never enables automatic enforcement. The restart control records an audit entry and asks the daemon to exit cleanly; the packaged unit uses `Restart=always` so systemd starts it again. The WebUI process remains unprivileged, never opens SQLite, never writes the bootstrap YAML, and never calls systemd directly. See `docs/OPERATIONS.md`.

When `nftables.enabled` is true and the dedicated `inet nginx_guard` table is absent, the System view shows the typed firewall plan, the preflight state, and each conflict, plus a "Create owned nftables foundation" button for administrators when preflight is `ready` or `review_required` (warning-only conflicts). The daemon re-checks the exact plan fingerprint, refuses error conflicts, creates only the owned table, chain, and timeout sets, and never modifies existing nftables resources. Once the foundation is a verified structural candidate, administrators can authorize the current plan from the same view; typed mutations are refused until the exact plan fingerprint is authorized.

The Updates view offers an "Update now" button that checks the configured manifest, downloads the release bundle from the conventional location next to the manifest source (`nginx-guard-<version>-<arch>.tar.gz`), verifies and stages it, and authorizes the privileged helper to apply it, so no manual bundle upload is required. Manual bundle staging remains available as an optional fallback.

## WebUI design decisions

The WebUI follows `docs/DESIGN.md`:

- A warm light workspace is used for dense operational scanning.
- The dark frosted shell separates global navigation and service context from active investigations.
- Orange is limited to active navigation, focus, and real operational emphasis.
- System fonts reduce deployment risk and keep operational text legible.
- Motion is limited to short hover and theme transitions.

## Project documentation

The product contract lives in `docs/PRD.md`, `docs/ARCHITECTURE.md`, `docs/CODE_GRAPH.md`, `docs/SPECIFICATION.md`, `docs/SCHEMA.md`, `docs/ROADMAP.md`, and `docs/DESIGN.md`. `docs/VALIDATION.md` records environment-specific validation evidence and gates.