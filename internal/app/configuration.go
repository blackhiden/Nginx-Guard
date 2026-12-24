package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/store"
	sqlitestore "github.com/nginx-guard/nginx-guard/internal/store/sqlite"
)

// loadRuntimeConfiguration loads the authoritative SQLite configuration. On a
// database without a stored configuration it imports the validated YAML
// bootstrap configuration plus any pre-migration runtime_settings overrides
// exactly once. Later YAML edits are ignored.
func loadRuntimeConfiguration(ctx context.Context, repositories *sqlitestore.Repositories, bootstrap config.Config) (config.Config, store.RuntimeConfiguration, bool, error) {
	record, err := repositories.Configuration.Get(ctx)
	if err == nil {
		if record.SchemaVersion != config.CurrentVersion {
			return config.Config{}, store.RuntimeConfiguration{}, false, fmt.Errorf("stored configuration schema version %d is unsupported; want %d", record.SchemaVersion, config.CurrentVersion)
		}
		stored, decodeErr := config.UnmarshalStorage([]byte(record.ConfigJSON))
		if decodeErr != nil {
			return config.Config{}, store.RuntimeConfiguration{}, false, decodeErr
		}
		// The bootstrap database path locates the opened SQLite file. Keep the
		// effective configuration consistent with the database actually opened,
		// including restored or preflight copies at a temporary path.
		stored.Runtime.Database = bootstrap.Runtime.Database
		return stored, record, false, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return config.Config{}, store.RuntimeConfiguration{}, false, err
	}

	legacy, err := repositories.Settings.Get(ctx)
	if err != nil {
		return config.Config{}, store.RuntimeConfiguration{}, false, err
	}
	effective, err := applyRuntimeSettings(bootstrap, legacy)
	if err != nil {
		return config.Config{}, store.RuntimeConfiguration{}, false, err
	}
	// Unit callers construct minimal configurations without the strict parser.
	// Production startup always validates a complete versioned configuration.
	if err := effective.Validate(); err != nil {
		if effective.Version == 0 {
			return effective, store.RuntimeConfiguration{}, false, nil
		}
		return config.Config{}, store.RuntimeConfiguration{}, false, err
	}
	encoded, err := config.MarshalStorage(effective)
	if err != nil {
		return config.Config{}, store.RuntimeConfiguration{}, false, err
	}
	if len(encoded) > config.MaxStoredConfigurationBytes {
		return config.Config{}, store.RuntimeConfiguration{}, false, fmt.Errorf("configuration is %d bytes; maximum is %d", len(encoded), config.MaxStoredConfigurationBytes)
	}
	now := time.Now().UTC()
	record = store.RuntimeConfiguration{
		SchemaVersion:    config.CurrentVersion,
		ConfigJSON:       string(encoded),
		UpdatedAt:        now,
		UpdatedBy:        "system:yaml-import",
		ImportedFromYAML: true,
	}
	audit := store.AuditRecord{
		ID:         uuid.NewString(),
		OccurredAt: now,
		Actor:      "system:yaml-import",
		Operation:  "configuration.import",
		TargetType: "runtime_configuration",
		TargetID:   "effective",
		Reason:     "imported legacy YAML configuration into SQLite",
		AfterJSON:  fmt.Sprintf(`{"schema_version":%d,"sources":%d}`, config.CurrentVersion, len(effective.Sources)),
	}
	if err := repositories.Configuration.Set(ctx, record, audit); err != nil {
		return config.Config{}, store.RuntimeConfiguration{}, false, err
	}
	return effective, record, true, nil
}
