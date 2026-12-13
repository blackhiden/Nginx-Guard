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
