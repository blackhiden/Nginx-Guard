CREATE TABLE operating_mode (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    mode            TEXT NOT NULL CHECK (mode IN ('observe', 'manual', 'enforce')),
    changed_at_ms   INTEGER NOT NULL,
    changed_by      TEXT NOT NULL
);

INSERT INTO operating_mode(id, mode, changed_at_ms, changed_by)
VALUES (1, 'observe', 0, 'system:fresh_install');

ALTER TABLE decision_events ADD COLUMN mode TEXT NOT NULL DEFAULT 'observe'
    CHECK (mode IN ('observe', 'manual', 'enforce'));
ALTER TABLE decision_events ADD COLUMN eligibility_result TEXT NOT NULL DEFAULT 'not_evaluated'
    CHECK (eligibility_result IN ('not_evaluated', 'eligible', 'ineligible', 'protected', 'allowlisted', 'duplicate', 'cooldown', 'capacity', 'degraded'));
ALTER TABLE decision_events ADD COLUMN enforcement_reason TEXT;
ALTER TABLE decision_events ADD COLUMN duration_ms INTEGER;

CREATE TABLE reconciliation_state (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    state           TEXT NOT NULL,
    detail          TEXT NOT NULL,
    checked_at_ms   INTEGER NOT NULL
);

INSERT INTO reconciliation_state(id, state, detail, checked_at_ms)
VALUES (1, 'unknown', 'reconciliation has not completed', 0);