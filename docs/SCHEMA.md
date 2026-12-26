# nginx-guard Data Schema

**Status:** Draft for brainstorming  
**Primary persistence:** SQLite  
**Configuration source:** Authoritative SQLite `runtime_configuration` row; legacy `/etc/nginx-guard/config.yaml` is a one-time import/bootstrap file deprecated for removal in the next release
**Runtime counters:** In-memory, bounded windows  
**Raw request retention:** Disabled by default

## 1. Data ownership model

The system has three distinct state layers:

| Layer | Owns | Role |
|---|---|---|
| Legacy YAML configuration | Database locator and initial complete configuration for import | Transitional bootstrap only; ignored after the SQLite row exists |
| SQLite | Complete effective configuration, policy snapshots, ban records, decisions, local users, web sessions, audit history, migrations | Durable control-plane, configuration, and WebUI identity state |
| nftables | Current kernel set elements and owned chain/table | Live packet enforcement |

The rolling counters used by detection live in memory. Do not persist every request by default. SQLite is not intended to replace Loki, Elasticsearch, ClickHouse, or another log analytics system.

## 2. Schema conventions

- Database file: `/var/lib/nginx-guard/guard.db`.
- Enable `PRAGMA foreign_keys = ON` for every connection.
- Use `journal_mode = WAL` and a bounded `busy_timeout`.
- Store timestamps as UTC Unix epoch milliseconds (`INTEGER`).
- Store IPs and CIDRs in canonical textual form (`TEXT`), and store IP family separately (`4` or `6`).
- Use UUID strings for durable entity IDs.
- Store JSON only for bounded, structured snapshots or before/after audit values.
- Do not store arbitrary Nginx log lines or raw query strings in the default schema.
- Use parameterized SQL for every value.
- Use migrations tracked by `schema_migrations`.

### Foundation implementation status

Migration `0001_foundation` is shipped and immutable. M4 adds forward-only migration `0002_manual_control_plane`, which creates `allow_entries` and `firewall_authorizations` and adds hash-only `csrf_hash` to `web_sessions`. M5 adds forward-only migrations `0003_automatic_control` and `0004_reconciliation_counts`, which create durable `operating_mode` and `reconciliation_state` records, extend decision records with mode, eligibility, enforcement reason, and duration metadata, and add bounded reconciliation element counts. Fresh `operating_mode` state is explicitly inserted as `observe`. M8 adds `0005_update_state`, `0006_runtime_settings`, `0007_update_source_build`, and `0008_runtime_configuration`; `0008` makes SQLite the authoritative complete-configuration store. `nginx-guardd` is the only current binary that opens SQLite. It creates and reasserts the database directory with mode `0750`, restricts the database file to mode `0600`, enables WAL and a five-second busy timeout, verifies foreign-key enforcement, and applies migrations transactionally. M6 documents backup-before-migration, restore verification, and forward-only recovery; it does not add destructive downgrade migrations.

M4 implements repositories for policy snapshots, decision events, bans, audit records, users, browser sessions, allowlists, and typed-plan authorization. Policy snapshots and bounded decision explanations are persisted asynchronously; the live in-memory decision buffer remains bounded. Ban creation records `pending`, then becomes `active` only after confirmed kernel state; failed/revoked/expired records are preserved. Raw access-log lines are transient parser input and are never inserted into SQLite. Retention cleanup beyond expiry state remains later hardening work.

## 3. Entity relationship overview

```mermaid
erDiagram
    POLICY_VERSIONS ||--o{ DECISION_EVENTS : evaluated_by
    BAN_ENTRIES ||--o{ DECISION_EVENTS : may_result_in
    POLICY_VERSIONS ||--o{ BAN_ENTRIES : created_under
    SCHEMA_MIGRATIONS {
        integer version PK
        text name
        integer applied_at_ms
    }
    POLICY_VERSIONS {
        text id PK
        integer version
        text content_hash
        text document_json
        integer loaded_at_ms
        integer active
    }
    BAN_ENTRIES {
        text id PK
        integer family
        text cidr
        text state
        text origin
        integer created_at_ms
        integer expires_at_ms
    }
    DECISION_EVENTS {
        text id PK
        integer occurred_at_ms
        text mode
        text source_ip
        text action
        text reason_code
        text eligibility_result
        text enforcement_reason
        integer duration_ms
    }
    AUDIT_LOG {
        text id PK
        integer occurred_at_ms
        text actor_user_id FK
        text operation
        text target_type
        text target_id
    }
    USERS {
        text id PK
        text username UK
        text password_hash
        text role
        integer enabled
    }
    WEB_SESSIONS {
        text id PK
        text user_id FK
        text token_hash UK
        text csrf_hash
        integer expires_at_ms
        integer revoked_at_ms
    }
    USERS ||--o{ WEB_SESSIONS : owns
    USERS ||--o{ AUDIT_LOG : performs
    ALLOW_ENTRIES {
        text id PK
        integer family
        text cidr
        text reason
    }
    FIREWALL_AUTHORIZATIONS {
        text plan_fingerprint PK
        text table_name
        text authorized_by
    }
```

`POLICY_VERSIONS` and `SCHEMA_MIGRATIONS` describe durable configuration and schema history. `BAN_ENTRIES` records desired block state. `DECISION_EVENTS` explains detection outcomes. `USERS` and `WEB_SESSIONS` support authenticated WebUI access. `AUDIT_LOG` records operator and daemon actions.

## 4. SQLite DDL proposal

The following is a starting migration, not a promise that every field is final. Review constraints and indexes against the implementation before shipping.

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version         INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    checksum        TEXT NOT NULL,
    applied_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_versions (
    id              TEXT PRIMARY KEY,
    version         INTEGER NOT NULL,
    content_hash    TEXT NOT NULL UNIQUE,
    document_json   TEXT NOT NULL CHECK (json_valid(document_json)),
    loaded_at_ms    INTEGER NOT NULL,
    active          INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_versions_active
    ON policy_versions(active)
    WHERE active = 1;

CREATE TABLE IF NOT EXISTS ban_entries (
    id                  TEXT PRIMARY KEY,
    family              INTEGER NOT NULL CHECK (family IN (4, 6)),
    cidr                TEXT NOT NULL,
    state               TEXT NOT NULL CHECK (
                            state IN ('pending', 'active', 'expired', 'revoked', 'failed')
                        ),
    origin              TEXT NOT NULL CHECK (
                            origin IN ('manual', 'automatic', 'import')
                        ),
    reason_code         TEXT NOT NULL,
    reason_text         TEXT NOT NULL,
    source_id           TEXT,
    vhost_scope         TEXT,
    policy_version_id  TEXT REFERENCES policy_versions(id),
    created_by          TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    applied_at_ms       INTEGER,
    expires_at_ms       INTEGER,
    revoked_at_ms       INTEGER,
    updated_at_ms       INTEGER NOT NULL,
    nft_sync_error      TEXT,
    CHECK (expires_at_ms IS NULL OR expires_at_ms >= created_at_ms)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ban_entries_active_cidr
    ON ban_entries(family, cidr)
    WHERE state IN ('pending', 'active');

CREATE INDEX IF NOT EXISTS idx_ban_entries_state_expiry
    ON ban_entries(state, expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_ban_entries_created
    ON ban_entries(created_at_ms DESC);

CREATE TABLE IF NOT EXISTS decision_events (
    id                  TEXT PRIMARY KEY,
    occurred_at_ms      INTEGER NOT NULL,
    source_id           TEXT NOT NULL,
    vhost               TEXT,
    client_ip           TEXT NOT NULL,
    peer_ip             TEXT,
    family              INTEGER NOT NULL CHECK (family IN (4, 6)),
    action              TEXT NOT NULL CHECK (
                            action IN ('allow', 'observe', 'recommend_block', 'block', 'error')
                        ),
    score               REAL NOT NULL DEFAULT 0,
    reason_code         TEXT NOT NULL,
    explanation_json    TEXT NOT NULL CHECK (json_valid(explanation_json)),
    policy_version_id  TEXT REFERENCES policy_versions(id),
    ban_entry_id        TEXT REFERENCES ban_entries(id),
    enforcement_result  TEXT NOT NULL DEFAULT 'not_attempted' CHECK (
                            enforcement_result IN ('not_attempted', 'applied', 'failed', 'skipped')
                        )
);

CREATE INDEX IF NOT EXISTS idx_decision_events_time
    ON decision_events(occurred_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_decision_events_source_time
    ON decision_events(client_ip, occurred_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_decision_events_action_time
    ON decision_events(action, occurred_at_ms DESC);


CREATE TABLE IF NOT EXISTS audit_log (
    id              TEXT PRIMARY KEY,
    occurred_at_ms  INTEGER NOT NULL,
    actor           TEXT NOT NULL,
    actor_uid       INTEGER,
    actor_user_id   TEXT REFERENCES users(id),
    operation       TEXT NOT NULL,
    target_type     TEXT NOT NULL,
    target_id       TEXT,
    reason          TEXT,
    before_json     TEXT CHECK (before_json IS NULL OR json_valid(before_json)),
    after_json      TEXT CHECK (after_json IS NULL OR json_valid(after_json)),
    request_id      TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_log_time
    ON audit_log(occurred_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_target
    ON audit_log(target_type, target_id, occurred_at_ms DESC);

-- Local WebUI identities. Roles are intentionally fixed in v1.
CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL,
    last_login_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_users_enabled_role
    ON users(enabled, role);

-- Store only a hash of the opaque random session token, never the token itself.
CREATE TABLE IF NOT EXISTS web_sessions (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,
    created_at_ms   INTEGER NOT NULL,
    last_seen_at_ms INTEGER NOT NULL,
    expires_at_ms   INTEGER NOT NULL,
    revoked_at_ms   INTEGER,
    user_agent      TEXT,
    remote_addr     TEXT,
    CHECK (expires_at_ms > created_at_ms)
);

CREATE INDEX IF NOT EXISTS idx_web_sessions_user_expiry
    ON web_sessions(user_id, expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_web_sessions_expiry
    ON web_sessions(expires_at_ms);
```

### M4 forward migration additions

```sql
CREATE TABLE allow_entries (
    id TEXT PRIMARY KEY,
    family INTEGER NOT NULL CHECK (family IN (4, 6)),
    cidr TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (family, cidr)
);

ALTER TABLE web_sessions ADD COLUMN csrf_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE firewall_authorizations (
    plan_fingerprint TEXT PRIMARY KEY,
    table_family TEXT NOT NULL CHECK (table_family = 'inet'),
    table_name TEXT NOT NULL CHECK (table_name = 'nginx_guard'),
    authorized_by TEXT NOT NULL,
    authorized_at_ms INTEGER NOT NULL
);
```

### M5 forward migration additions

Migrations `0003_automatic_control` and `0004_reconciliation_counts` are append-only. They insert a durable `observe` mode for fresh state, extend decisions with automatic eligibility/enforcement metadata, and persist reconciliation state plus bounded desired/observed/missing/unknown element counts:

```sql
CREATE TABLE operating_mode (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL CHECK (mode IN ('observe', 'manual', 'enforce')),
    changed_at_ms INTEGER NOT NULL,
    changed_by TEXT NOT NULL
);

INSERT INTO operating_mode(id, mode, changed_at_ms, changed_by)
VALUES (1, 'observe', 0, 'system:fresh_install');

ALTER TABLE decision_events ADD COLUMN mode TEXT NOT NULL DEFAULT 'observe';
ALTER TABLE decision_events ADD COLUMN eligibility_result TEXT NOT NULL DEFAULT 'not_evaluated';
ALTER TABLE decision_events ADD COLUMN enforcement_reason TEXT;
ALTER TABLE decision_events ADD COLUMN duration_ms INTEGER;

CREATE TABLE reconciliation_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL,
    checked_at_ms   INTEGER NOT NULL,
    desired_elements INTEGER NOT NULL DEFAULT 0,
    observed_elements INTEGER NOT NULL DEFAULT 0,
    missing_elements INTEGER NOT NULL DEFAULT 0,
    unknown_elements INTEGER NOT NULL DEFAULT 0
    checked_at_ms INTEGER NOT NULL
);
```

The implementation applies stricter checks to the new mode and eligibility values. Reconciliation state is updated after bounded owned-resource inspections and remains advisory for mutation safety: absent, drifted, conflicting, or unavailable ownership never authorizes a firewall write.

### M8 forward migration additions

Migration `0005_update_state` is forward-only. It creates the single-row `update_state` table and the append-only `update_history` table:

```sql
CREATE TABLE update_state (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    current_version     TEXT NOT NULL DEFAULT '',
    staged_version      TEXT NOT NULL DEFAULT '',
    staged_path         TEXT NOT NULL DEFAULT '',
    staged_sha256       TEXT NOT NULL DEFAULT '',
    state               TEXT NOT NULL DEFAULT 'disabled' CHECK (
                            state IN ('disabled', 'idle', 'checking', 'available', 'downloading', 'staged', 'applying', 'applied', 'failed', 'rolled_back')
                        ),
    last_check_at_ms    INTEGER,
    last_error          TEXT NOT NULL DEFAULT '',
    updated_at_ms       INTEGER NOT NULL
);

INSERT INTO update_state(id, state, updated_at_ms)
VALUES (1, 'disabled', 0);

CREATE TABLE update_history (
    id              TEXT PRIMARY KEY,
    from_version    TEXT NOT NULL,
    to_version      TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (
                        state IN ('disabled', 'idle', 'checking', 'available', 'downloading', 'staged', 'applying', 'applied', 'failed', 'rolled_back')
                    ),
    actor           TEXT NOT NULL,
    occurred_at_ms  INTEGER NOT NULL,
    detail          TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_update_history_time
    ON update_history(occurred_at_ms DESC);
```

`update_state` is a single row (`id = 1`) that records the current and staged versions, the staged path and SHA-256, the lifecycle state, the last check time, and the last error. `update_history` is append-only and records each lifecycle transition with the actor and detail. The migration never stores the manifest URL, the raw artifact bytes, or credentials. Rollback is binary-only; the schema is forward-only.

On daemon start, the daemon records the privileged helper's `result.json` outcome as one `update_history` row and one `update.result` audit record, and updates `update_state` with the current version and last result. The recording is atomic and idempotent: the history ID is a stable hash of the result content, so a restart cannot duplicate rows. The result file never contains the manifest URL, staging path, or artifact bytes.

### Runtime settings migration additions

Migration `0006_runtime_settings` is forward-only. It created the legacy single-row `runtime_settings` override table used by the earlier YAML-base-plus-overrides design:

```sql
CREATE TABLE runtime_settings (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    nftables_enabled    INTEGER CHECK (nftables_enabled IS NULL OR nftables_enabled IN (0, 1)),
    queue_capacity      INTEGER CHECK (queue_capacity IS NULL OR queue_capacity > 0),
    max_record_bytes    INTEGER CHECK (max_record_bytes IS NULL OR max_record_bytes > 0),
    poll_interval_ms    INTEGER CHECK (poll_interval_ms IS NULL OR poll_interval_ms > 0),
    recent_events       INTEGER CHECK (recent_events IS NULL OR recent_events > 0),
    sources_json        TEXT CHECK (sources_json IS NULL OR json_valid(sources_json)),
    updated_at_ms       INTEGER NOT NULL,
    updated_by          TEXT NOT NULL DEFAULT ''
);

INSERT INTO runtime_settings(id, updated_at_ms, updated_by)
VALUES (1, 0, '');
```

A `NULL` column kept a YAML value effective; a non-`NULL` value was an explicit operator override. On upgrade, `0008_runtime_configuration` imports any existing legacy override row once into the complete stored configuration. The legacy table is retained for forward migration history and is no longer consulted after `runtime_configuration` exists. The table never stores credentials, session tokens, or raw log lines.

### Authoritative configuration migration additions

Migration `0008_runtime_configuration` is forward-only. It creates the single-row `runtime_configuration` table:

```sql
CREATE TABLE runtime_configuration (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version      INTEGER NOT NULL CHECK (schema_version > 0),
    config_json         TEXT NOT NULL CHECK (json_valid(config_json)),
    updated_at_ms       INTEGER NOT NULL,
    updated_by          TEXT NOT NULL DEFAULT '',
    imported_from_yaml  INTEGER NOT NULL DEFAULT 0 CHECK (imported_from_yaml IN (0, 1))
);
```

`config_json` stores the complete validated effective configuration (runtime, sources, ingestion, network, aggregation, policy, nftables, metrics, threat intelligence, and update settings) as one bounded JSON document. On a fresh database the daemon validates the legacy YAML bootstrap configuration, applies any legacy `runtime_settings` overrides, validates the result again, stores the complete row, and records a `configuration.import` audit entry. `imported_from_yaml` records that the row originated from the one-time YAML import. After that row exists, all effective configuration comes from SQLite; later YAML edits are ignored except the bootstrap `runtime.database` locator used to open the database file. Operator updates replace the complete validated document in one transaction with a bounded `settings.update` audit entry; `GET /v1/settings` reports `restart_required` while the stored document differs from the running daemon's applied configuration (mode differences are handled by `operating_mode`). The `policy.rules` field optionally stores the complete detection policy document inline (id, version, limits, default rules, and per-vhost overrides) so the WebUI/API can edit detection thresholds without writing YAML; when present it takes precedence over `policy.rules_file`. The row never stores credentials, session tokens, or raw log lines.

### Source build migration additions

Migration `0007_update_source_build` is forward-only. SQLite cannot alter a `CHECK` constraint in place, so the migration recreates `update_state` and `update_history` with the expanded state set and copies every existing row. The new states are `fetching` and `building`, used by the opt-in fetch-and-build update mode:

```sql
state IN ('disabled', 'idle', 'checking', 'available', 'fetching', 'building',
          'downloading', 'staged', 'applying', 'applied', 'failed', 'rolled_back')
```

The migration preserves the single-row `update_state` invariant, the append-only `update_history` rows, and the `idx_update_history_time` index. It adds no columns and stores no new data. The source-build manifest and artifact checksums live only in the staged bundle under `update.staging_dir/versions/<version>`; the database stores only the staged version, path, and manifest hash as before.

### DDL notes

- The partial unique index prevents two simultaneously pending / active entries for the same family and CIDR. If a block is re-applied after expiration, create a new history row.
- The active policy partial index permits only one active policy snapshot.
- The database stores the normalized CIDR as text. Application validation must verify that `family` agrees with the parsed CIDR and that host addresses are canonicalized.
- `users.password_hash` contains an Argon2id password hash with its encoded parameters and salt; never store plaintext passwords.
- `web_sessions.token_hash` is a cryptographic hash of a high-entropy opaque token. The raw token is returned once to the HTTP adapter and placed only in a protected browser cookie.
- `web_sessions.csrf_hash` is a hash of a separate opaque CSRF value. Its raw value is emitted only to the local HTTP adapter in a `SameSite=Strict` non-`HttpOnly` cookie so browser JavaScript can return it on state-changing same-origin requests.
- `allow_entries` stores normalized operator exemptions. Removing an allow entry never creates a ban.
- `firewall_authorizations` records explicit approval of one complete SHA-256 typed-plan fingerprint. Structural ownership by itself does not create this record or authorize mutation.
- `users.role` is fixed to `admin`, `operator`, or `viewer` in v1. A separate role-permission schema is unnecessary until custom roles are required.
- Disable and revoke sessions when a user is disabled, a password is reset, or an administrator explicitly revokes a session. Session expiry must also be enforced by the application, not only by cleanup.
- Manual permanent blocks may use `expires_at_ms = NULL`, but v1 CLI should default to a required duration. If permanent blocks are disallowed in v1, enforce `expires_at_ms IS NOT NULL` in application logic for all new records.
- The `source_id` should refer to a stable source identifier from config. A later version may add a normalized `event_sources` table if sources need database-managed lifecycle.
- SQLite JSON functions are included in standard modern SQLite builds, but the application should check support at startup. If not guaranteed by the target, remove `json_valid` checks and validate JSON in Go.
- Add triggers or application safeguards to prevent updates to historical audit rows. A database owner can still alter SQLite files, so this is tamper-evident operational history, not cryptographic non-repudiation.

## 5. Configuration schema

SQLite `runtime_configuration.config_json` is the operator-facing configuration and is validated into typed Go structs before the daemon starts or serves settings. The legacy YAML document uses the same schema only as the one-time bootstrap/import input until YAML is removed in the next release; `nginx-guard config validate --file` validates that import file.

### Top-level keys

| Key | Type | Required | Description |
|---|---|---:|---|
| `version` | integer | Yes | Config schema version |
| `runtime` | object | Yes | Socket, database, logging, mode |
| `sources` | array | Yes | Nginx access-log inputs |
| `ingestion` | object | No | Bounded tailer, queue, record, and recent-event settings |
| `network` | object | Yes | Protected networks and proxy trust |
| `aggregation` | object | Yes | Window and memory bounds |
| `policy` | object | Yes | Rule file, optional inline detection policy document, and ban limits |
| `nftables` | object | Yes | Owned resources and integration mode |
| `metrics` | object | No | Metrics endpoint and enablement |
| `update` | object | No | Self-update settings |
| `ai` | object | No | OpenAI-compatible AI endpoint settings |

### Runtime peer authorization

```yaml
runtime:
  control_uids: [1001] # Direct CLI peer UIDs allowed to mutate
  web_uids: [1002]     # Separate nginx-guard-web process UID
```

Both lists default to empty, which keeps M4 mutation routes fail-closed. Values must be non-negative and unique, and no UID may appear in both lists. Socket filesystem permissions remain necessary but do not replace Linux `SO_PEERCRED` checks. The Debian installer sets `control_uids` to its locked `nginx-guard-cli` account and `web_uids` to its separate locked `nginx-guard-web` account; the daemon UID is in neither list.

### Source record

```yaml
- id: nginx-main
  type: file
  path: /var/log/nginx/nginx-guard.json
  format: nginx_guard_json
  topology: direct       # direct | proxied | observe_only
  enabled: true
  default_vhost: example.test
```

Source IDs must be unique. The path must be readable by the daemon. `topology: direct` is an explicit operator assertion that the address used for enforcement is the address visible to the firewall. The doctor command should verify configuration consistency but cannot infer every network topology from logs alone.

### Ingestion record

```yaml
ingestion:
  queue_capacity: 4096
  max_record_bytes: 65536
  poll_interval: 250ms
  recent_events: 512
```

All values are bounded in the parser and validator. `queue_capacity` limits transient raw-record backpressure, `max_record_bytes` limits one complete JSONL line, `poll_interval` bounds polling latency and retry cadence, and `recent_events` limits the canonical in-memory event view. Omitted values use the shown safe defaults. These records are never persisted as raw SQLite events.

### Network record

```yaml
network:
  protected_cidrs:
    - 127.0.0.0/8
    - ::1/128
  trusted_proxies: []
  enforce_client_ip_only_when_peer_matches: true
```

Protected CIDRs are excluded from automated bans. Trusted proxies are used to validate the source identity chain, not as a reason to block the proxy. In proxied mode the default enforcement action is disabled.

### Aggregation bounds

```yaml
aggregation:
  window: 60s
  cleanup_interval: 10s
  max_tracked_sources: 100000
  max_events_per_source_window: 10000
```

All memory-affecting values require upper bounds and validation. When the cap is reached, the system must use a documented eviction / drop strategy and increment a metric.

### M2 policy and decision bounds

```yaml
policy:
  rules_file: /etc/nginx-guard/policies.d/web-abuse-default.yaml
  recent_decisions: 512
```

`recent_decisions` defaults to `512` and is limited to `1..5000`. It sizes an in-memory ring buffer only; no M2 decision is stored in SQLite. The policy file is one strict YAML document with a policy ID, version, aggregation limits, default `host` or `vhost` rules, signal thresholds and weights, decision thresholds, and optional lower-case `vhosts` overrides. A missing configured path uses the conservative built-in observe-only policy for M1 configuration compatibility; a present policy file must parse and validate before daemon startup. The same document can be stored inline under `policy.rules` in `runtime_configuration.config_json` and edited through `POST /v1/settings` or the WebUI System view; inline rules take precedence over `policy.rules_file`, preserve the policy ID, limits, and per-vhost overrides, and increment the document `version` only when the default rules change. The inline document is validated with the same `policy.Document.Validate()` rules as a policy file.

### M3 nftables foundation record

```yaml
nftables:
  enabled: false
  family: inet
  table: nginx_guard
  chain: input
  hook: input
  priority: -10
  integration: managed_base_chain # managed_base_chain | manual_jump
  ipv4_set: blocked_v4
  ipv6_set: blocked_v6
```

`enabled: true` enables the daemon-owned M4 adapter. Inspection and `firewall plan` remain dry-run-only; mutation still requires a reviewed plan fingerprint, explicit authorization, configured peer credentials, and a fresh verified ownership signature. When disabled, all firewall mutation routes refuse requests. M3 requires `family: inet`, `table: nginx_guard`, distinct nonempty IPv4/IPv6 set names, a priority from `-1000` through `1000`, and positive policy defaults for timeout and active-element cap. `managed_base_chain` is constrained to `hook: input`; `manual_jump` omits hook/priority behavior from the typed plan. This configuration stores no raw nftables syntax.

### M8 update configuration record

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
  public_key: ""
  allow_prerelease: false
  source_build:
    enabled: false
    repository_url: https://github.com/blackhiden/Nginx-Guard.git
    branch: main
    build_timeout: 30m
```

`enabled` defaults to `false`. When enabled, `manifest_url` must be an HTTPS URL or an absolute local path, `public_key` must be a base64 Ed25519 key, `staging_dir` must be absolute, `max_bundle_bytes` must be positive and at most 1 GiB, `max_manifest_bytes` must be positive and at most 16 MiB (default 1 MiB), and `check_interval` must be within `1m..24h`. `channel` is `stable` or `prerelease`; `pinned_version` is an optional semantic version. When `source_build.enabled` is true, `manifest_url` and `public_key` may be omitted (source-only mode); when either is present, both are validated. `source_build.repository_url` must be an HTTPS URL without embedded credentials, `source_build.branch` must be a safe branch name, and `source_build.build_timeout` must be within `1m..2h`. The manifest URL and raw artifact bytes are never persisted. The daemon-owned `update_state` row stores the staged version, staging path, and staged SHA-256 so the daemon can re-verify the staged bundle before an apply or rollback; the control API never returns the manifest URL, staging path, or artifact bytes. The source-build manifest and artifact checksums live only in the staged bundle under `update.staging_dir/versions/<version>`.

### OpenAI-compatible AI configuration record

```yaml
ai:
  enabled: false
  base_url: https://api.openai.com/v1
  api_key: ""
  model: gpt-4o-mini
  timeout: 30s
  max_tokens: 512
  trigger_score: 70
```

`enabled` defaults to `false`. `base_url` is the API root including the version prefix; the daemon appends `/chat/completions`, and a URL that already ends in `/chat/completions` is used unchanged. It must be an HTTPS URL without embedded credentials, query, or fragment, or an HTTP URL only when the host is `localhost` or a loopback address. `timeout` defaults to `30s` and must be within `1s..2m`; `max_tokens` defaults to `512` and must be within `1..8192`; `trigger_score` defaults to `70` and must be within `1..1000`. When `enabled` is true, `base_url` and `model` are required; `model` is a single-line value of at most 128 characters and `api_key` a single-line value of at most 4096 characters. The API key is a secret stored inside the same `runtime_configuration.config_json` document: the control API and WebUI never return it (`GET /v1/settings` reports only `api_key_set`), audit records store only `api_key_set`, and it is never logged. The AI section grants no policy, mitigation, firewall, or authorization authority. Advisory AI guidance for recent decisions is held only in the daemon's bounded in-memory decision ring (`ai_advice_status`, `ai_advice`, `ai_advice_error_code`) and is not written to `decision_events`; persisting it would require a forward-only migration.

## 6. Nginx normalized event schema

The preferred input format is one JSON object per line. The canonical internal event can be represented as:

```json
{
  "event_id": "generated-by-agent",
  "occurred_at_ms": 1796500000000,
  "source_id": "nginx-main",
  "client_ip": "203.0.113.20",
  "peer_ip": "203.0.113.20",
  "vhost": "www.example.test",
  "method": "GET",
  "uri_path": "/admin/login",
  "status": 404,
  "request_length": 412,
  "bytes_sent": 153,
  "request_time_ms": 14,
  "upstream_status": "-",
  "connection_id": "8172",
  "connection_requests": 1
}
```

This is illustrative. The timestamp, IPs, status, and source ID are the fields most important for v1. Optional metrics must not cause the whole event to be rejected. `uri_path` must not include a query string unless the operator explicitly opts into a carefully reviewed field-level capture policy.

The agent may attach additional internal fields such as parser version, ingestion timestamp, event lag, and source file identity. Do not expose raw input lines in normal logs or audit records.

## 7. In-memory aggregation model

The first version should not create SQL rows for every request. M2 maintains bounded data structures keyed by normalized client address and scope:

```text
host scope:  (normalized_source_ip)
vhost scope: (vhost, normalized_source_ip)
```

Host scope deliberately combines a client across configured sources and vhosts. Each decision still records the source and vhost of the triggering event. A vhost override isolates aggregation by vhost.

Per key, keep only the counters needed by active policies, such as:

- total requests in current / previous buckets;
- counts by status class or selected status codes;
- unique path hash count or bounded approximate cardinality;
- selected status counts, method counters, and the largest valid optional Nginx `connection_requests` value;
- first-seen and last-seen timestamps;
- current score / cooldown state.

M2 stores timestamp-sorted canonical events per key up to the policy limit, evaluates the half-open interval `(event_time - window, event_time]`, and evicts the least-recently-seen key when key capacity is reached. Inactive keys expire on the configured cleanup interval. Do not retain an unlimited set of URI strings: M2 builds a bounded per-snapshot path set and records only its count. A later design may use a dedicated stream-processing store if scale requires it.

## 8. State transitions

### Ban entry

```text
pending -> active -> expired
    |         |
    |         +------> revoked
    |
    +----------------> failed
```

- `pending`: persisted intent that has not yet been confirmed in nftables.
- `active`: nftables set update succeeded.
- `expired`: TTL elapsed or cleanup confirmed the entry is no longer active.
- `revoked`: operator removed the block.
- `failed`: application could not apply the intended firewall state; error details are stored.

A firewall write must not be reported as successful until the backend returns success. Reconciliation may transition a failed or pending entry to active after a later successful apply.

### Decision event

- Possible actions: `allow`, `observe`, `recommend_block`, `block`, `error`.

A decision is an explanation record, not a packet log. Store only enough data to reproduce the policy outcome and support the operator's investigation.

In `observe` and `manual`, `recommend_block` is informational and does not create a ban. In `enforce`, eligible direct-source recommendations enter a bounded queue and may create a temporary automatic ban only after topology, client/peer, protection, allowlist, duration, cooldown, duplicate, capacity, ownership, authorization, and confirmed-kernel checks. The durable decision row records eligibility and enforcement result; skipped or failed decisions never become active blocks.

## 9. Retention and privacy

Proposed defaults:

| Data | Default retention | Notes |
|---|---:|---|
| Active ban entries | Until expiry / revoke | Required for recovery |
| Historical ban entries | 90 days | Configurable |
| Decision events | 30 days | Configurable; can be aggregated later |
| Audit log | 1 year or operator-defined | Do not silently purge security administration history |
| Policy snapshots | Keep current + prior versions | Retain enough versions for rollback and audit |
| Raw Nginx access events | Not persisted | Read from source file only |
| In-memory counters | Window + cooldown lifetime | Expire automatically |

These are initial operational defaults, not legal retention guidance. Deployments must set retention according to their own privacy and audit requirements.

## 10. Future schema extensions

The following are not required for the single-host v1 WebUI and should be added only when the use case is confirmed:

- `event_sources`: database-managed source configuration and health history.
- `host_agents`: remote agent inventory for multi-host management.
- Custom `roles` and `permissions` tables: v1 uses the fixed roles `admin`, `operator`, and `viewer`.
- `api_tokens`: if non-browser integrations need scoped credentials.
- `external_enforcement_jobs`: CDN / cloud firewall update queue.
- `event_aggregates`: durable hourly / daily summaries for dashboards.
- `threat_intel_sources`: provenance and freshness for imported feeds.

The selected M7 slice does not add `threat_intel_sources` or any other SQLite table. Threat-intelligence indicators are intentionally operator-file and in-memory state only. The existing `decision_events.explanation_json` can carry bounded match metadata for a decision, but the current implementation does not create a separate durable feed record or feed history.

## 11. Migration policy

- Every schema change gets a monotonic migration version.
- Migrations run before the daemon begins enforcement.
- Backup the database before migrations that rewrite data.
- Do not silently drop columns or history.
- Test migrations against empty, current, and previous supported database versions.
- Keep downgrade plans documented, but prefer forward corrective migrations over automatic destructive rollback.
