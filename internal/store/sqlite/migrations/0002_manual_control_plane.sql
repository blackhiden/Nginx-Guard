CREATE TABLE allow_entries (
    id              TEXT PRIMARY KEY,
    family          INTEGER NOT NULL CHECK (family IN (4, 6)),
    cidr            TEXT NOT NULL,
    reason          TEXT NOT NULL,
    created_by      TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    UNIQUE (family, cidr)
);

CREATE INDEX idx_allow_entries_family_cidr
    ON allow_entries(family, cidr);

ALTER TABLE web_sessions ADD COLUMN csrf_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE firewall_authorizations (
    plan_fingerprint    TEXT PRIMARY KEY,
    table_family        TEXT NOT NULL CHECK (table_family = 'inet'),
    table_name          TEXT NOT NULL CHECK (table_name = 'nginx_guard'),
    authorized_by       TEXT NOT NULL,
    authorized_at_ms    INTEGER NOT NULL
);