-- Expand the update lifecycle state constraint with the source-build states
-- (fetching, building). SQLite cannot alter a CHECK constraint in place, so the
-- two update tables are recreated and their rows copied. The migration is
-- forward-only and preserves all existing rows.

CREATE TABLE update_state_new (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    current_version     TEXT NOT NULL DEFAULT '',
    staged_version      TEXT NOT NULL DEFAULT '',
    staged_path         TEXT NOT NULL DEFAULT '',
    staged_sha256       TEXT NOT NULL DEFAULT '',
    state               TEXT NOT NULL DEFAULT 'disabled' CHECK (
                            state IN ('disabled', 'idle', 'checking', 'available', 'fetching', 'building', 'downloading', 'staged', 'applying', 'applied', 'failed', 'rolled_back')
                        ),
    last_check_at_ms    INTEGER,
    last_error          TEXT NOT NULL DEFAULT '',
    updated_at_ms       INTEGER NOT NULL
);

INSERT INTO update_state_new(id, current_version, staged_version, staged_path, staged_sha256, state, last_check_at_ms, last_error, updated_at_ms)
SELECT id, current_version, staged_version, staged_path, staged_sha256, state, last_check_at_ms, last_error, updated_at_ms
FROM update_state;

DROP TABLE update_state;
ALTER TABLE update_state_new RENAME TO update_state;

CREATE TABLE update_history_new (
    id              TEXT PRIMARY KEY,
    from_version    TEXT NOT NULL,
    to_version      TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (
                        state IN ('disabled', 'idle', 'checking', 'available', 'fetching', 'building', 'downloading', 'staged', 'applying', 'applied', 'failed', 'rolled_back')
                    ),
    actor           TEXT NOT NULL,
    occurred_at_ms  INTEGER NOT NULL,
    detail          TEXT NOT NULL DEFAULT ''
);

INSERT INTO update_history_new(id, from_version, to_version, state, actor, occurred_at_ms, detail)
SELECT id, from_version, to_version, state, actor, occurred_at_ms, detail
FROM update_history;

DROP TABLE update_history;
ALTER TABLE update_history_new RENAME TO update_history;

CREATE INDEX idx_update_history_time
    ON update_history(occurred_at_ms DESC);
