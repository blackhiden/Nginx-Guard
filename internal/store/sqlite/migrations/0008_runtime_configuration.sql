-- The complete effective configuration is owned by SQLite. YAML is retained
-- only as a one-time legacy bootstrap/import source for existing installs.
CREATE TABLE runtime_configuration (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version      INTEGER NOT NULL CHECK (schema_version > 0),
    config_json         TEXT NOT NULL CHECK (json_valid(config_json)),
    updated_at_ms       INTEGER NOT NULL,
    updated_by          TEXT NOT NULL DEFAULT '',
    imported_from_yaml  INTEGER NOT NULL DEFAULT 0 CHECK (imported_from_yaml IN (0, 1))
);
