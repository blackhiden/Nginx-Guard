CREATE TABLE policy_versions (
    id              TEXT PRIMARY KEY,
    version         INTEGER NOT NULL,
    content_hash    TEXT NOT NULL UNIQUE,
    document_json   TEXT NOT NULL CHECK (json_valid(document_json)),
    loaded_at_ms    INTEGER NOT NULL,
    active          INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1))
);

CREATE UNIQUE INDEX uq_policy_versions_active
    ON policy_versions(active)
    WHERE active = 1;

CREATE TABLE ban_entries (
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
    policy_version_id   TEXT REFERENCES policy_versions(id),
    created_by          TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    applied_at_ms       INTEGER,
    expires_at_ms       INTEGER,
    revoked_at_ms       INTEGER,
    updated_at_ms       INTEGER NOT NULL,
    nft_sync_error      TEXT,
    CHECK (expires_at_ms IS NULL OR expires_at_ms >= created_at_ms)
);

CREATE UNIQUE INDEX uq_ban_entries_active_cidr
    ON ban_entries(family, cidr)
    WHERE state IN ('pending', 'active');

CREATE INDEX idx_ban_entries_state_expiry
    ON ban_entries(state, expires_at_ms);

CREATE INDEX idx_ban_entries_created
    ON ban_entries(created_at_ms DESC);

CREATE TABLE decision_events (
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
    policy_version_id   TEXT REFERENCES policy_versions(id),
    ban_entry_id        TEXT REFERENCES ban_entries(id),
    enforcement_result  TEXT NOT NULL DEFAULT 'not_attempted' CHECK (
                            enforcement_result IN ('not_attempted', 'applied', 'failed', 'skipped')
                        )
);

CREATE INDEX idx_decision_events_time
    ON decision_events(occurred_at_ms DESC);

CREATE INDEX idx_decision_events_source_time
    ON decision_events(client_ip, occurred_at_ms DESC);

CREATE INDEX idx_decision_events_action_time
    ON decision_events(action, occurred_at_ms DESC);

CREATE TABLE users (
    id                  TEXT PRIMARY KEY,
    username            TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash       TEXT NOT NULL,
    role                TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    last_login_at_ms    INTEGER
);

CREATE INDEX idx_users_enabled_role
    ON users(enabled, role);

CREATE TABLE audit_log (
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

CREATE INDEX idx_audit_log_time
    ON audit_log(occurred_at_ms DESC);

CREATE INDEX idx_audit_log_target
    ON audit_log(target_type, target_id, occurred_at_ms DESC);

CREATE TABLE web_sessions (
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

CREATE INDEX idx_web_sessions_user_expiry
    ON web_sessions(user_id, expires_at_ms);

CREATE INDEX idx_web_sessions_expiry
    ON web_sessions(expires_at_ms);