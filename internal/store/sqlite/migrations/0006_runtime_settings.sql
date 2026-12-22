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
