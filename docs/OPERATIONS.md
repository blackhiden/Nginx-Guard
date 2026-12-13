# nginx-guard production runbook

This runbook describes a supported Linux deployment shape for the current M6 hardening slice and the selected M7 informational threat-intelligence slice. It does not authorize automatic enforcement on a host. Use the separate target-host validation record for topology, Nginx, kernel, and firewall approval.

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

The self-update feature installs a separate root-owned helper and two systemd units. `nginx-guard-update.path` watches `/var/lib/nginx-guard/updates/authorization.json`; `nginx-guard-update.service` is a `Type=oneshot`, `User=root` unit with `ProtectSystem=strict` and `ReadWritePaths` limited to `/usr/libexec/nginx-guard`, `/usr/share/nginx-guard/web`, `/var/lib/nginx-guard/updates`, `/var/backups/nginx-guard`, and `/etc/systemd/system`. The helper accepts only `--staging-dir` and `--marker`, reads the pinned Ed25519 release public key from `/etc/nginx-guard/update-public-key`, and never invokes a shell. Provision that key file as `root:root` mode `0644` (or stricter) with the base64 public key before enabling the units; the service refuses to run without it. The tmpfiles file creates `/var/lib/nginx-guard/updates` and `/var/backups/nginx-guard` owned by `nginx-guard`. UPD-030 implements the verification gate and units; UPD-031 implements the apply procedure: it stops the WebUI then the daemon, backs up the database and its sidecars into `/var/backups/nginx-guard/<timestamp>/`, installs the verified bundle into `versions/<version>`, flips the `current` symlinks, installs changed units, runs `systemctl daemon-reload`, starts the daemon, polls `/readyz` with a bounded timeout, then starts the WebUI. A failed readiness check restores the previous version, restarts both services, and writes a bounded `result.json`. The helper never opens SQLite, never invokes a shell, and never flushes firewall state. UPD-032 implements the daemon apply authorization route and marker writer, so an authorized administrator can request an apply and the daemon writes the bounded marker. UPD-033 makes the daemon read `result.json` on its next start, record the outcome in `update_history` and `audit_log`, update `update_state`, and remove the file; the helper writes the file mode `0644` so the unprivileged daemon can read it, and the file contains no secrets. UPD-034 implements admin rollback and bounded retention.
The self-update feature installs a separate root-owned helper and two systemd units. `nginx-guard-update.path` watches `/var/lib/nginx-guard/updates/authorization.json`; `nginx-guard-update.service` is a `Type=oneshot`, `User=root` unit with `ProtectSystem=strict` and `ReadWritePaths` limited to `/usr/libexec/nginx-guard`, `/usr/share/nginx-guard/web`, and `/var/lib/nginx-guard/updates`. The helper accepts only `--staging-dir` and `--marker`, reads the pinned Ed25519 release public key from `/etc/nginx-guard/update-public-key`, and never invokes a shell. Provision that key file as `root:root` mode `0644` (or stricter) with the base64 public key before enabling the units; the service refuses to run without it. The tmpfiles file creates `/var/lib/nginx-guard/updates` owned by `nginx-guard`. UPD-030 implements the verification gate and units; UPD-032 implements the daemon apply authorization route and marker writer, so an authorized administrator can request an apply and the daemon writes the bounded marker. UPD-031 implements the apply procedure and UPD-033 records its result on the next daemon start. UPD-034 implements admin rollback and bounded retention: `POST /v1/update/rollback` requires `admin`, CSRF for browser peers, and `confirm: true`; the helper restores the immediately previous versioned install with a readiness gate, and retention keeps the current and one previous version under the binary, asset, and staging roots. `nginx-guard update rollback --yes` is the CLI client. Migrations remain forward-only; rollback restores binaries only.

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

Set `runtime.log_level: debug` (or run `nginx-guardd --config ...` with that value) to emit bounded structured diagnostics to stderr/journald. Debug output is opt-in; the default `info` level suppresses it. Debug records include daemon lifecycle, source tailer startup, per-record parse failures, evaluated decisions, automatic-queue outcomes, decision persistence, operating-mode changes, and firewall inspection/reconciliation. The `firewall_plan_built` record lists the expected table, chain, hook, priority, and each timeout set's `default_timeout_ms` and `max_elements`; the `firewall_reconcile_inspect` and `firewall_diagnostics` records list the observed sets and chains. Compare the two to diagnose ownership conflicts such as a set whose observed `default_timeout_ms` is `0` because it was created without a default `timeout` value. Debug records never include raw access-log lines, query strings, credentials, session tokens, or CSRF values. Return the level to `info` after diagnosis to avoid high-volume logging.

The daemon unit is the only unit with `CAP_NET_ADMIN` and access to the nftables netlink family. The WebUI unit has an empty capability bounding set and uses the daemon socket. The CLI has no service unit and no capability grant.

## Initial validation

1. Install a copied configuration with the approved paths and distinct numeric `runtime.control_uids` and `runtime.web_uids`.
2. Set `runtime.mode: observe`; a fresh database remains durably `observe` regardless of YAML mode.
3. Run `nginx-guard config validate --file /etc/nginx-guard/config.yaml`.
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