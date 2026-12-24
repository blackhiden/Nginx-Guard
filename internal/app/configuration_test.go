package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/store"
	sqlitestore "github.com/nginx-guard/nginx-guard/internal/store/sqlite"
)

func TestNewImportsConfigurationOnceAndIgnoresLaterBootstrapChanges(t *testing.T) {
	t.Parallel()

	context := context.Background()
	bootstrap := validSettingsTestConfiguration(t)
	daemon, err := New(context, bootstrap)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	first := daemon.Configuration()
	if first.NFTables.Enabled || first.Ingestion.QueueCapacity != 128 || len(first.Sources) != 1 || first.Sources[0].ID != "nginx-main" {
		t.Fatalf("imported configuration = %#v, want bootstrap values", first)
	}
	record, err := daemon.repositories.Configuration.Get(context)
	if err != nil {
		t.Fatalf("Configuration.Get() returned an error: %v", err)
	}
	if !record.ImportedFromYAML || record.UpdatedBy != "system:yaml-import" || record.SchemaVersion != config.CurrentVersion {
		t.Fatalf("imported record = %#v, want YAML import metadata", record)
	}
	if err := daemon.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}

	changed := bootstrap
	changed.NFTables.Enabled = true
	changed.Ingestion.QueueCapacity = 512
	changed.Sources = []config.SourceConfig{{ID: "changed-source", Type: "file", Path: "/tmp/nginx-guard/changed.json", Format: "nginx_guard_json", Topology: "observe_only", Enabled: true}}
	restarted, err := New(context, changed)
	if err != nil {
		t.Fatalf("New() after bootstrap change returned an error: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	stored := restarted.Configuration()
	if stored.NFTables.Enabled || stored.Ingestion.QueueCapacity != 128 || len(stored.Sources) != 1 || stored.Sources[0].ID != "nginx-main" {
		t.Fatalf("restarted configuration = %#v, want stored SQLite configuration", stored)
	}
	records, err := restarted.repositories.Audit.List(context, store.AuditFilter{Operation: "configuration.import", Limit: 10})
	if err != nil || len(records) != 1 {
		t.Fatalf("configuration.import audit records = %#v, %v, want one import", records, err)
	}
}

func TestNewImportsLegacyRuntimeSettingsOverridesWithConfiguration(t *testing.T) {
	t.Parallel()

	context := context.Background()
	bootstrap := validSettingsTestConfiguration(t)
	database, err := sqlitestore.Open(context, bootstrap.Runtime.Database)
	if err != nil {
		t.Fatalf("Open() returned an error: %v", err)
	}
	repositories := sqlitestore.NewRepositories(database)
	enabled := true
	queueCapacity := 256
	maxRecordBytes := 4096
	pollInterval := 50 * time.Millisecond
	recentEvents := 25
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	legacy := store.RuntimeSettings{
		NFTablesEnabled: &enabled,
		QueueCapacity:   &queueCapacity,
		MaxRecordBytes:  &maxRecordBytes,
		PollInterval:    &pollInterval,
		RecentEvents:    &recentEvents,
		Sources: []store.SourceOverride{{
			ID: "nginx-migrated", Path: "/tmp/nginx-guard/migrated.json", Topology: "observe_only", Enabled: true, DefaultVHost: "migrated.invalid",
		}},
		UpdatedAt: now,
		UpdatedBy: "system:legacy-test",
	}
	if err := repositories.Settings.Set(context, legacy, store.AuditRecord{ID: "legacy-settings", OccurredAt: now, Actor: "test", Operation: "settings.update", TargetType: "runtime_settings", TargetID: "effective"}); err != nil {
		t.Fatalf("Settings.Set() returned an error: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}

	daemon, err := New(context, bootstrap)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	configuration := daemon.Configuration()
	if !configuration.NFTables.Enabled || configuration.Ingestion.QueueCapacity != 256 || configuration.Ingestion.MaxRecordBytes != 4096 || configuration.Ingestion.PollInterval != 50*time.Millisecond || configuration.Ingestion.RecentEvents != 25 {
		t.Fatalf("imported configuration = %#v, want legacy runtime settings applied", configuration)
	}
	if len(configuration.Sources) != 1 || configuration.Sources[0].ID != "nginx-migrated" || configuration.Sources[0].Path != "/tmp/nginx-guard/migrated.json" {
		t.Fatalf("imported sources = %#v, want legacy source override", configuration.Sources)
	}
	records, err := daemon.repositories.Audit.List(context, store.AuditFilter{Operation: "configuration.import", Limit: 10})
	if err != nil || len(records) != 1 {
		t.Fatalf("configuration.import audit records = %#v, %v, want one import", records, err)
	}
}

func TestNewBindsEffectiveDatabasePathToOpenedBootstrapDatabase(t *testing.T) {
	t.Parallel()

	context := context.Background()
	bootstrap := validSettingsTestConfiguration(t)
	daemon, err := New(context, bootstrap)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	record, err := daemon.repositories.Configuration.Get(context)
	if err != nil {
		t.Fatalf("Configuration.Get() returned an error: %v", err)
	}
	stored, err := config.UnmarshalStorage([]byte(record.ConfigJSON))
	if err != nil {
		t.Fatalf("UnmarshalStorage() returned an error: %v", err)
	}
	stored.Runtime.Database = filepath.Join(t.TempDir(), "old.db")
	encoded, err := config.MarshalStorage(stored)
	if err != nil {
		t.Fatalf("MarshalStorage() returned an error: %v", err)
	}
	record.ConfigJSON = string(encoded)
	if err := daemon.repositories.Configuration.Set(context, record, store.AuditRecord{ID: "mismatch", OccurredAt: time.Now().UTC(), Actor: "test", Operation: "test.mismatch", TargetType: "test", TargetID: "effective"}); err != nil {
		t.Fatalf("Configuration.Set() returned an error: %v", err)
	}
	if err := daemon.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}

	restarted, err := New(context, bootstrap)
	if err != nil {
		t.Fatalf("New() returned an error for restored database path: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if restarted.Configuration().Runtime.Database != bootstrap.Runtime.Database {
		t.Fatalf("effective database = %q, want opened bootstrap path %q", restarted.Configuration().Runtime.Database, bootstrap.Runtime.Database)
	}
}
