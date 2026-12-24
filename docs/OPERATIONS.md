# nginx-guard production runbook

This runbook describes a supported Linux deployment shape for the current M6 hardening slice, the selected M7 informational threat-intelligence slice, and the opt-in M8 self-update lifecycle. It does not authorize automatic enforcement on a host. Use the separate target-host validation record for topology, Nginx, kernel, and firewall approval.

## WebUI runtime settings and daemon restart

The WebUI System view exposes an administrator-only configuration form and a restart control. The form edits `nftables.enabled`, the bounded `ingestion` values (`queue_capacity`, `max_record_bytes`, `poll_interval`, `recent_events`), and the configured sources (`id`, `path`, `enabled`, `topology`, `default_vhost`). The complete effective configuration is stored in the daemon-owned SQLite row `runtime_configuration` (migration `0008_runtime_configuration`). Saving validates the complete configuration with the same rules as `nginx-guard config validate`, preserves unrelated fields, stores the complete document, and records a bounded `settings.update` audit entry. The running daemon keeps its startup configuration until it is restarted; the view reports `restart_required` until then.

Use the form to resolve a degraded ingestion source (for example, correct a wrong log path or disable a source) or to enable `nftables.enabled` so M3 inspection and planning become available. Enabling `nftables.enabled` does not enable automatic enforcement: the durable operating mode remains authoritative, and `enforce` still requires an explicit administrator transition and plan authorization.

The "Restart nginx-guardd.service" control records a `system.restart` audit entry and asks the daemon to exit cleanly. The packaged `nginx-guardd.service` uses `Restart=always`, so systemd starts the daemon again after `RestartSec`; an explicit `systemctl stop` still stops the unit. The WebUI polls until the daemon returns and then refreshes the view. The daemon never invokes `systemctl` or a shell, and the WebUI process never writes the YAML configuration or gains privilege. If the daemon is not running under a service manager that restarts it, the restart request exits the process and the operator must start it again.

Legacy `/etc/nginx-guard/config.yaml` is imported once into SQLite on the first daemon start against a fresh database (including any pre-existing `runtime_settings` overrides from earlier releases) and that import is audited as `configuration.import`. After the row exists, SQLite is authoritative: editing the YAML file later does not change effective configuration, and invalid non-bootstrap YAML fields are ignored. The bootstrap file remains necessary in this release only to locate `runtime.database` and to initialize a fresh database; YAML is deprecated for removal in the next release. The settings view reports `nftables_source` as `sqlite`.

## WebUI firewall foundation and automatic update

When `nftables.enabled` is true and the dedicated `inet nginx_guard` table is absent, the System view shows the typed firewall plan, the preflight state, and each conflict, plus a "Create owned nftables foundation" button for administrators. The button is available when preflight is `ready` or `review_required` (warning-only conflicts such as no eligible direct source or a detected firewall manager); `conflict` (error) and `unavailable` preflights are refused. The button sends the current plan fingerprint to `POST /v1/firewall/provision`; the daemon re-checks the fingerprint, creates only the owned table, chain, and timeout sets, confirms the structural signature, and audits the result. Existing nftables tables, chains, and rules are never modified. If the table exists with a different signature, the daemon refuses and reports a conflict.

After the foundation exists and matches the structural signature, the System view shows the plan authorization state and an "Authorize firewall plan" button for administrators. The button calls `POST /v1/firewall/authorize`, which records a `firewall.authorize` audit entry bound to the exact plan fingerprint. Typed set-element mutations (manual blocks, automatic blocks, rollback, recovery) are refused until the current plan is authorized; any change to the plan changes the fingerprint and invalidates the authorization.

## Ingestion diagnostics

The System view's ingestion check names each degraded source with its stable error code (`source_not_found`, `source_permission_denied`, or `source_read_error`), a bounded single-line error detail, and the last error time. The overview source rows show the same last error. Correct the source path or permissions in the WebUI settings form (or disable the source) and restart the daemon to clear the warning.

The Updates view offers an "Update now" button for administrators. It checks the configured manifest, downloads the release bundle from the conventional location next to the manifest source (`nginx-guard-<version>-<arch>.tar.gz`), verifies and stages it, and authorizes the privileged helper to apply it. The download uses the same HTTPS-only, host-restricted redirect policy as the manifest and is bounded by `update.max_bundle_bytes`. Manual bundle staging remains available as an optional fallback for local or air-gapped bundles.

The Updates view also offers an opt-in "Fetch & build" button when `update.source_build.enabled` is true. The daemon fetches the configured repository and branch (default `https://github.com/blackhiden/Nginx-Guard.git`, branch `main`), builds the release with fixed `git`, `go`, and `pnpm` commands, stages it with a `source-build.json` manifest, and authorizes the privileged helper with a `source_apply` marker. The host must provide `git`, Go, Node.js, and pnpm, and the daemon's systemd sandbox must allow the build under `/var/lib/nginx-guard/updates`. This mode does not use the signed release manifest; it trusts the configured repository, branch, and build toolchain. Both update methods show a bounded progress bar and use the same backup, versioned-layout, readiness-gated apply, and rollback procedure.

## Target-host restrictions

- Run the daemon only on a validated Linux host where the Nginx logged client address is the address visible at the intended nftables input hook.
- Keep proxied and observe-only sources ineligible for automatic blocks.
- Do not modify the host firewall or Nginx configuration from this repository checkout. System services are installed only when an operator explicitly runs the packaged Debian installer.
- Never run `nft flush ruleset`, broad table deletion, arbitrary nftables expressions, or shell fragments supplied by an operator.
- Run destructive firewall tests only in the private user/network-namespace harness or a disposable VM.
- Treat the optional threat-intelligence feed as operator context only. It never authorizes a block, changes a score, or makes a proxied/observe-only source enforceable.

## Installation layout and identities

Create these identities through the distribution's account-management procedure, not by copying passwords into this repository:

| Identity | Purpose | Access |
|---|---|---|
| `nginx-guard` | privileged daemon | SQLite state, daemon socket, Nginx log read group, nftables through `CAP_NET_ADMIN` |
| `nginx-guard-web` | browser-facing HTTP bridge | WebUI assets and daemon socket; no SQLite, no nftables, no capabilities |
| CLI operator | local API client | daemon socket only, according to `runtime.control_uids` and socket permissions |
| `nginx-guard-logs` | read-only Nginx log group | Nginx access-log files only |
| `nginx-guard-cli` | locked direct-control CLI peer | daemon socket and the UID in `runtime.control_uids` |

For Debian-based systems running systemd, release bundles include `install-debian.sh`. Run it as root from the unpacked bundle to create the daemon, CLI, and WebUI identities, install binaries/assets/configuration/policy and the existing hardened service units, then enable both units and start or restart both services. `--no-start` installs and enables both units but skips starting/restarting them; already-running services are left running. The installer does not change Nginx configuration or nftables state. A fresh config remains observe-only, sets `nftables.enabled: false`, uses `topology: observe_only`, and contains distinct numeric UIDs for the CLI and WebUI peers.

The installer does not replace an existing config or database. It validates an existing config and refuses to activate services if the socket path, database path, or configured peer UIDs differ from its installed layout. Review those values and update the config intentionally before rerunning. The CLI service account has no interactive login; invoke CLI commands with `sudo -u nginx-guard-cli /usr/libexec/nginx-guard/nginx-guard ...`. Bootstrap the first administrator with `user bootstrap --password-stdin`; the installer never creates or prints credentials.

The installer creates the `nginx-guard-logs` group but does not edit Nginx or grant the daemon write access to log/configuration files. Configure the target Nginx log with the documented structured format and ensure the daemon can read it through the approved log group before expecting source events.

The WebUI defaults to `0.0.0.0:8080` and serves plaintext HTTP on all IPv4 interfaces. Restrict port 8080 to trusted networks. For remote administration through a TLS-terminating reverse proxy, set the WebUI systemd unit to `--listen 127.0.0.1:8080` and block direct access to port 8080. The installer prints a warning and a reachable-address hint; it does not configure host firewall rules or TLS.

Install the binaries under `/usr/libexec/nginx-guard/versions/<version>/` with a `current` symlink, static assets under `/usr/share/nginx-guard/web/versions/<version>/` with a `current` symlink, configuration under `/etc/nginx-guard/`, and durable state under `/var/lib/nginx-guard/`. The systemd units execute `current/nginx-guardd` and `current/nginx-guard-web` and pass `--assets /usr/share/nginx-guard/web/current`. Install the unit files under the host's systemd unit directory and the tmpfiles file under the host's tmpfiles.d directory.

### Privileged update helper

The self-update feature installs a separate root-owned helper and two systemd units. `nginx-guard-update.path` watches `/var/lib/nginx-guard/updates/authorization.json`; `nginx-guard-update.service` is a `Type=oneshot`, `User=root` unit with `ProtectSystem=strict` and `ReadWritePaths` limited to `/usr/libexec/nginx-guard`, `/usr/share/nginx-guard/web`, `/var/lib/nginx-guard/updates`, `/var/backups/nginx-guard`, and `/etc/systemd/system`. The helper accepts only `--staging-dir` and `--marker`, reads the pinned Ed25519 release public key from `/etc/nginx-guard/update-public-key`, and never invokes a shell. Provision that key file as `root:root` mode `0644` (or stricter) with the base64 public key before enabling the units; the service refuses to run without it. The tmpfiles file creates `/var/lib/nginx-guard/updates` and `/var/backups/nginx-guard` owned by `nginx-guard`. The daemon authorizes an admin-confirmed apply or rollback by writing the bounded marker; the helper re-verifies the marker, manifest signature, and every artifact checksum, backs up the database and its sidecars into `/var/backups/nginx-guard/<timestamp>/`, installs the verified bundle into `versions/<version>`, flips the `current` symlinks, installs changed units, runs `systemctl daemon-reload`, starts the daemon, polls `/readyz` with a bounded timeout, then starts the WebUI. A failed readiness check restores the previous version, restarts both services, and writes a bounded `result.json`; the daemon records that result on its next start and removes the file. Rollback restores the immediately previous versioned install with the same readiness gate, and retention keeps the current and one previous version under the binary, asset, and staging roots. The helper never opens SQLite, never invokes a shell, and never flushes firewall state. Migrations remain forward-only; rollback restores binaries only. The release bundle and Debian installer do not yet package the helper, its units, or the public-key file, so install them through the deployment's approved configuration-management process until packaging is added.

The helper enforces the key-file boundary: `update.ReadPublicKeyFile` rejects a key file that is not a regular file, is group- or world-writable, or (when the helper runs as root) is not owned by root. The helper unit allows `AF_UNIX AF_INET AF_INET6` so its loopback readiness request to `http://127.0.0.1:9817/readyz` can connect; it makes no outbound connection. After copying the verified bundle into the versioned layout, the helper re-verifies the installed binaries, WebUI assets, and systemd units against the signed manifest before flipping the `current` symlinks and running `systemctl daemon-reload`, so a file swapped in the daemon-writable staging directory after verification cannot be installed.


Expected permissions:

- Configuration files: owned by `root:nginx-guard`, mode `0640` or stricter. They must not be group- or world-writable.
- Configuration directories: mode `0750` or stricter.
- SQLite directory: `0750` or stricter, owned by `nginx-guard`.
- SQLite database: `0600`, owned by `nginx-guard`. WAL and shared-memory files inherit the database directory boundary.
- Daemon socket: `0660`, owned by `nginx-guard` and its approved control group. `SO_PEERCRED` remains authoritative for mutation routes.
- Nginx access logs: readable by the daemon through `nginx-guard-logs`, not writable by the daemon. Nginx configuration must not be writable by that group.
- Logs: send structured service logs to journald or another protected local sink. Do not include passwords, session tokens, CSRF values, cookies, request bodies, query strings, full user agents, or raw access-log lines.

### Debug logging

Set `runtime.log_level: debug` in the stored SQLite configuration (a fresh database imports the value once from the bootstrap YAML; later YAML edits are ignored) to emit bounded structured diagnostics to stderr/journald. Debug output is opt-in; the default `info` level suppresses it. Debug records include daemon lifecycle, source tailer startup, per-record parse failures, evaluated decisions, automatic-queue outcomes, decision persistence, operating-mode changes, and firewall inspection/reconciliation. The `firewall_plan_built` record lists the expected table, chain, hook, priority, and each timeout set's `default_timeout_ms` and `max_elements`; the `firewall_reconcile_inspect` and `firewall_diagnostics` records list the observed sets and chains. Compare the two to diagnose ownership conflicts such as a set whose observed `default_timeout_ms` is `0` because it was created without a default `timeout` value. Debug records never include raw access-log lines, query strings, credentials, session tokens, or CSRF values. Return the level to `info` after diagnosis to avoid high-volume logging.

The daemon unit is the only unit with `CAP_NET_ADMIN` and access to the nftables netlink family. The WebUI unit has an empty capability bounding set and uses the daemon socket. The CLI has no service unit and no capability grant.

## Initial validation

1. Install a copied configuration with the approved paths and distinct numeric `runtime.control_uids` and `runtime.web_uids`.
2. Set `runtime.mode: observe`; a fresh database remains durably `observe` regardless of YAML mode.
3. Run `nginx-guard config validate --file /etc/nginx-guard/config.yaml` to validate the bootstrap/import file. On first daemon start against a fresh database the complete configuration is imported into SQLite and audited as `configuration.import`; later YAML edits are ignored.
4. Run `nginx-guard doctor --file /etc/nginx-guard/config.yaml --socket /run/nginx-guard/daemon.sock` after the daemon starts.
5. Check `GET /livez` and `GET /readyz` on the local metrics listener. Liveness only means the process is serving. Readiness also requires database, ingestion, topology, ownership, authorization, and reconciliation safety.
6. Scrape `/metrics` from the local monitoring agent. Metric labels are intentionally bounded and never contain IP addresses, paths, user agents, credentials, or tokens.

## Database bootstrap, backup, and restore

The daemon creates the database directory and file with restrictive modes, enables foreign keys and WAL, sets a five-second busy timeout, and applies forward-only embedded migrations before serving the control API.

Before an upgrade, perform a migration preflight against a reviewed backup in a disposable state directory. Start a copy of the daemon with a copied configuration and socket, then run `doctor`, inspect the migration count, verify foreign keys, and confirm the durable mode, audit history, blocks, and reconciliation row before touching the production database. A preflight that cannot start cleanly is a failed upgrade gate.

Stop the daemon before copying a database so the main file and WAL state are consistent:

```bash
systemctl stop nginx-guard-web.service nginx-guardd.service
install -d -m 0750 -o nginx-guard -g nginx-guard /var/backups/nginx-guard
sqlite3 /var/lib/nginx-guard/guard.db '.backup "/var/backups/nginx-guard/guard-$(date -u +%Y%m%dT%H%M%SZ).db"'
chmod 0600 /var/backups/nginx-guard/guard-*.db
chown nginx-guard:nginx-guard /var/backups/nginx-guard/guard-*.db
```

If the `sqlite3` utility is unavailable, use a deployment-approved SQLite backup method while the daemon is stopped. Never copy only `guard.db` while a WAL file may contain committed state.

Restore verification must use a disposable path before replacing production state:

```bash
install -d -m 0750 /tmp/nginx-guard-restore
cp /var/backups/nginx-guard/guard-REVIEWED.db /tmp/nginx-guard-restore/guard.db
chmod 0600 /tmp/nginx-guard-restore/guard.db
nginx-guardd --config /tmp/nginx-guard-restore/config.yaml
nginx-guard doctor --file /tmp/nginx-guard-restore/config.yaml --socket /tmp/nginx-guard-restore/daemon.sock
```

Verify schema migrations, foreign keys, audit rows, durable mode, active/pending blocks, and reconciliation state before an approved replacement. SQLite migrations are forward-only. There is no automatic destructive downgrade. If an upgrade fails, preserve the failed database and logs, restore the pre-migration backup to a new path, and investigate before retrying.

## Nginx deployment

Use `deploy/nginx/access-log.example.conf` as a reviewed example. It emits one JSON object per line, uses `$uri` rather than `$request_uri`, and therefore omits query strings by default. Do not add cookies, authorization headers, request bodies, or arbitrary forwarded headers.

### Optional threat-intelligence feed

When approved by local operations, configure a daemon-readable regular file such as `/etc/nginx-guard/threat-intelligence.jsonl`:

```json
{"indicator":"203.0.113.8/32","source":"reviewed-feed","expires_at":"2026-12-07T13:00:00Z"}
```

Keep the file owner and mode within the daemon's configuration/state boundary. The daemon reloads the complete file at the configured interval. Malformed, unreadable, oversized, or expired-only updates are rejected without replacing the prior valid snapshot. Verify `status` and `doctor`: an enabled feed without a valid snapshot is degraded. Do not use feed matches as a substitute for target-host topology validation or the manual-to-automatic gate. The feed is not backed up as SQLite state and no raw feed line is returned by the API.

The daemon needs read access to the log file and its parent directories, but must not have write access to Nginx configuration or log files. Configure `set_real_ip_from` only for explicitly trusted proxy ranges. A forwarded address without a validated trusted chain is not eligible for automatic enforcement.

After the host administrator installs the reviewed fragment, validate it with:

```bash
nginx -t
```

Then make a controlled request and verify a sanitized record with `events replay`. Do not commit host logs or credentials. Rename rotation is supported. For `copytruncate`, keep the polling tailer enabled and verify truncation counters in `sources status`; avoid copytruncate when the local Nginx deployment can use rename-and-reopen rotation.

## Firewall plan and mode gates

1. Keep `nftables.enabled: false` until host topology and ownership are approved.
2. Review `nginx-guard firewall plan` and `nginx-guard firewall status`.
3. On an approved host, provision only the absent exact typed foundation with the reviewed fingerprint.
4. Run `nginx-guard firewall authorize` through the approved administrator peer.
5. Use `policy mode preview enforce`. The daemon must report direct-source eligibility, verified ownership, authorization, and reconciliation safety.
6. Move from `observe` to `manual` first. Review decisions and run `policy calibrate` against independently reviewed normal traffic.
7. Move from `manual` to `enforce` only after the manual-to-automatic gate is satisfied. Automatic blocks remain temporary, bounded, auditable, and reversible.

If readiness reports `firewall_ownership_ambiguous`, `firewall_unavailable`, `firewall_reconciliation_degraded`, or `topology_ineligible`, do not mutate the firewall. Inspect the exact plan and use the documented recovery path.

## Monitoring and recovery

Monitor:

- `/livez` for process liveness;
- `/readyz` for safe operational readiness;
- source health and lag metrics;
- invalid records, queue depth, and queue drops;
- detection signals and decisions;
- automatic outcomes;
- active blocks by IPv4/IPv6 family;
- firewall operations and reconciliation errors;
- WebUI daemon connectivity.
- Threat-intelligence feed state and active indicator count, when the optional feed is enabled.

For a daemon crash, systemd restarts `nginx-guardd`. Existing nftables timeout elements remain in the kernel. On restart, SQLite durable blocks are reconciled only after ownership and authorization checks. A database outage disables new automatic mutation while preserving existing kernel state. A lost, drifted, conflicting, or unavailable firewall table is reported as degraded and is not repaired by deleting unknown resources.

For WebUI disconnects, the bridge reports a daemon-unavailable state. The frontend stops polling after logout or session expiry and reconnects only after a new authenticated session. Do not bypass the daemon with direct SQLite or nftables commands.

## Emergency rollback and disable

- Revoke an individual block with `block remove` after confirming the target and reason.
- Roll back active automatic blocks with `automatic rollback --yes` through the administrator control path.
- Return the durable mode to `observe` before planned teardown.
- Use `firewall emergency-disable --yes` only after a fresh complete ownership check, exact plan authorization, and administrator review. It removes only the verified owned `inet nginx_guard` table.
- If ownership is ambiguous or the daemon is unavailable, stop and preserve state. Do not run a global flush or manually delete resources outside the approved recovery process.

## Upgrade and uninstall

1. Review the release manifest, version metadata, dependency inventory, and release verification output.
2. Back up SQLite and record the current mode, plan fingerprint, reconciliation state, and audit checkpoint.
3. Stop WebUI, then daemon. Do not disable or delete firewall state as part of a routine package upgrade.
4. Install binaries, assets, configuration templates, and units with the documented ownership and modes.
5. Start the daemon, verify migrations, `/livez`, `/readyz`, `doctor`, status, audit history, block state, and firewall posture.
6. Start the WebUI and verify authenticated session, RBAC, logout, and reconnect behavior.

For uninstall, return to `observe`, back up the database, stop services, and remove only verified owned firewall resources using the emergency-disable route. Remove files through the package manager or configuration-management system. Never remove a drifted or unowned table to force an uninstall.

## Self-update runbook (opt-in)

The M8 self-update lifecycle is disabled by default. Enabling it is a security change: the daemon gains an outbound HTTPS client for the configured manifest source (or reads an absolute local manifest path), and a root-owned helper becomes able to replace binaries and restart services after an administrator-authorized apply. Installation, migration, restart, and configuration fallback never enable it.

### Default state and safety model

- `update.enabled: false` is the shipped default in `configs/config.example.yaml` and the installer's first-run configuration. The daemon reports `disabled`, and `POST /v1/update/check`, `/download`, `/apply`, and `/rollback` return `update_disabled`.
- `GET /v1/update` is readable by any authenticated role. Check, download, apply, and rollback require the `admin` role (`PermissionManageUpdates`); browser requests additionally require a valid CSRF token, and apply and rollback require `confirm: true` (`--yes` on the CLI).
- The daemon never applies an update. It re-verifies the staged bundle, writes the bounded `authorization.json` marker, and records audit and history. The root-owned `nginx-guard-update` helper performs the swap and restart.
- The WebUI process never gains root or `CAP_NET_ADMIN` and never buffers the bundle.
- The current implementation runs a manifest check only when an operator invokes `update check`. `update.check_interval` is validated (`1m..24h`) but no background scheduler is implemented yet; do not rely on automatic checks.
- Staged bundles, the authorization marker, and the helper result live under `update.staging_dir` (`/var/lib/nginx-guard/updates`). The daemon never returns that path through the API.

### Enablement checklist

Complete every item before setting `update.enabled: true`:

- [ ] The host is a validated deployment (M0) and `doctor`, `/livez`, and `/readyz` are healthy.
- [ ] The release pipeline publishes `release.json` and `release.json.sig`, and the matching base64 Ed25519 public key is available out of band.
- [ ] The `nginx-guard-update` helper binary, `deploy/update/nginx-guard-update.path`, `deploy/update/nginx-guard-update.service`, and the tmpfiles entry are installed through approved configuration management. The release bundle and Debian installer do not package them yet.
- [ ] `/etc/nginx-guard/update-public-key` exists as a regular `root:root` file, mode `0644` or stricter, and is not group- or world-writable.
- [ ] `update.staging_dir` is an absolute path owned by `nginx-guard` (mode `0750` or stricter) with room for at least two bundles plus the database backups.
- [ ] `/var/backups/nginx-guard` exists and is writable by the helper.
- [ ] An `admin` account exists and the operator can authenticate to the CLI or WebUI.
- [ ] A current database backup exists and the restore procedure in this runbook has been reviewed.
- [ ] The change is scheduled as a maintenance window; apply restarts both services.
- [ ] A canary host or vhost is used first.

Then:

1. Install the helper, units, tmpfiles entry, and key file as root, then run `systemctl daemon-reload`.
2. Set the `update:` section in `/etc/nginx-guard/config.yaml`:

   ```yaml
   update:
     enabled: true
     manifest_url: https://releases.example.test/nginx-guard/release.json
     channel: stable
     pinned_version: ""
     staging_dir: /var/lib/nginx-guard/updates
     max_bundle_bytes: 268435456
     max_manifest_bytes: 1048576
     check_interval: 6h
     public_key: "<base64 Ed25519 public key>"
     allow_prerelease: false
   ```

   Keep `allow_prerelease: false` unless prereleases are explicitly approved. `manifest_url` must be an `https://` URL, an absolute local path, or a `file://` URL with an absolute path.
3. Run `nginx-guard config validate --file /etc/nginx-guard/config.yaml`. Validation rejects `enabled: true` without a valid source and public key, a non-absolute staging directory, out-of-range bounds, and a check interval outside `1m..24h`.
4. Enable the marker watcher only after the key file is in place: `systemctl enable --now nginx-guard-update.path`.
5. Restart the daemon and confirm `nginx-guard update status` reports `ENABLED true`. The durable state stays `disabled` until the first check moves it to `idle`, `available`, or `failed`.
6. Run `nginx-guard update check` and confirm a stable result (`up_to_date` or `available`). A `signature_invalid` result means the pinned key does not match the release key.

### Signing-key setup

- The Ed25519 private key is held only in CI secrets (`NGINX_GUARD_SIGNING_KEY_FILE`) and never enters the repository or the host.
- The base64 public key must be identical in two places:
  - `update.public_key` in the daemon configuration, used by the checker and the daemon's re-verification.
  - `/etc/nginx-guard/update-public-key`, read by the root helper from a fixed path with no override.
- Verify a release before staging it:

  ```bash
  NGINX_GUARD_PUBLIC_KEY="$(cat /path/to/public-key)" \
    go run ./cmd/nginx-guard-release verify --dir dist --require-signature
  ```

- Rotation uses a transition window: publish a manifest signed by the new key, distribute the new public key to both locations, restart the daemon, then retire the old key. A mismatch fails checks with `signature_invalid`, and the helper refuses the marker.
- Never place the private key on the host and never pass it through the CLI or WebUI.

### Operating the lifecycle

| Action | CLI | Role | Notes |
|---|---|---|---|
| Status | `nginx-guard update status` | any authenticated | Read-only; includes bounded history |
| Check | `nginx-guard update check` | `admin` | Bounded manifest fetch; never mutates |
| Stage | `nginx-guard update download < bundle.tar.gz` | `admin` | Reads the bundle from stdin; verifies and stages |
| Apply | `nginx-guard update apply --yes` | `admin` | Writes the marker; the helper swaps |
| Rollback | `nginx-guard update rollback --yes` | `admin` | Restores the previous version |

The WebUI `update` route exposes the same actions. Non-admins see a read-only status. Every action is authorized and audited by the daemon.

Durable states are `disabled`, `idle`, `checking`, `available`, `downloading`, `staged`, `applying`, `applied`, `failed`, and `rolled_back`. `applying` means the daemon has authorized the operation and the helper is running. The daemon restarts during apply, so `update status` may be briefly unavailable; the WebUI keeps the last known state and shows a waiting notice instead of a stale success. The helper writes `result.json` after the new daemon is ready, and the daemon records it on its next start, so `update status` can keep showing `applying` until that restart.

### Apply runbook

1. Confirm `update status` shows `staged` with the expected version, and review the release notes and schema compatibility.
2. Confirm a current database backup exists. The helper also backs up the database and its `-wal`/`-shm` sidecars into `/var/backups/nginx-guard/<timestamp>/` before swapping.
3. Announce the maintenance window; both services restart.
4. Run `nginx-guard update apply --yes`, or use the WebUI apply control with explicit confirmation.
5. Watch the helper and daemon:

   ```bash
   systemctl status nginx-guard-update.service
   journalctl -u nginx-guard-update.service -u nginx-guardd -f
   ```

6. The helper writes `result.json` after the new daemon is ready, and the daemon records it on its next start. Restart the daemon once to record the outcome, then verify `update status` shows `applied`, the new current version, and a history row; check `/readyz`, `doctor`, `firewall status`, and the audit log.
7. If readiness fails, the helper restores the previous version automatically and writes a `failed` result. The daemon records it on its next start. Verify `update status` shows the restored version and the failure detail, and investigate before retrying.
8. After the service is inactive, remove the processed marker so a later boot does not retrigger the watcher:

   ```bash
   systemctl status nginx-guard-update.service   # must be inactive
   rm -f /var/lib/nginx-guard/updates/authorization.json
   ```

   The helper rejects a stale marker, but removing it keeps the boot path quiet.

### Rollback runbook

1. Confirm `update status` shows `applied`. Rollback is refused with `update_not_applied` in any other state.
2. Confirm the previous version directory still exists. Retention keeps the current and one previous version under the binary, asset, and staging roots.
3. Run `nginx-guard update rollback --yes`, or use the WebUI rollback control with explicit confirmation.
4. The helper restores the immediately previous version, backs up the database, restarts the daemon, waits for readiness, then starts the WebUI. A failed readiness check flips back to the version it rolled back from and writes a `failed` result.
5. The helper writes `result.json` after the restored daemon is ready, and the daemon records it on its next start. Restart the daemon once to record the outcome, then verify `update status` shows `rolled_back` and the restored version, and check `/readyz`, `doctor`, and the audit log. Remove the processed marker as in the apply runbook.

Migrations are forward-only; rollback restores binaries only and never the schema. If the previous binary cannot start against the migrated schema, the helper flips back and records `failed`, and automated rollback is then refused. Recover by fixing forward with the healthy new version, or by a reviewed manual restore:

```bash
systemctl stop nginx-guard-web.service nginx-guardd.service
install -m 0600 -o nginx-guard -g nginx-guard \
  /var/backups/nginx-guard/<timestamp>/guard.db /var/lib/nginx-guard/guard.db
# Copy guard.db-wal and guard.db-shm from the same backup when present.
ln -sfn versions/<previous-version> /usr/libexec/nginx-guard/current
ln -sfn versions/<previous-version> /usr/share/nginx-guard/web/current
systemctl start nginx-guardd.service nginx-guard-web.service
```

Use the manual restore only with services stopped, a reviewed backup, and the exact previous version directory. Verify `/readyz`, `doctor`, and the audit log afterwards.

### Emergency stop

Use this when an apply must not proceed or the update path must be taken out of service immediately:

1. Stop the marker watcher so no new authorization marker can trigger the root helper:

   ```bash
   systemctl disable --now nginx-guard-update.path
   ```

2. If `nginx-guard-update.service` is already running, let it finish rather than killing it mid-swap. It is health-gated and restores the previous version on failure. Confirm it is inactive afterwards.
3. Disable the feature in the daemon configuration and restart the daemon:

   ```bash
   # Set update.enabled: false in /etc/nginx-guard/config.yaml.
   nginx-guard config validate --file /etc/nginx-guard/config.yaml
   systemctl restart nginx-guardd.service
   ```

   `update status` then reports `ENABLED false` (the durable state keeps its last value), and check, download, apply, and rollback return `update_disabled`.
4. Remove a leftover marker only after the helper service is inactive:

   ```bash
   rm -f /var/lib/nginx-guard/updates/authorization.json
   ```

5. Review `update status`, the audit log, and `/var/backups/nginx-guard/` before re-enabling. Re-enabling requires the full enablement checklist again.

Disabling the feature does not delete staged bundles or backups. Remove them only after review, through the approved configuration-management process, and never delete the `current` symlinks or installed version directories by hand outside a reviewed recovery.