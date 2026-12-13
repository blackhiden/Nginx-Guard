package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/store"
)

func TestOpenAppliesMigrationsAndEnablesForeignKeys(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open() returned an error: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	var foreignKeys int
	if err := database.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, want 1", foreignKeys)
	}

	var migrationCount int
	if err := database.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&migrationCount); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations() returned an error: %v", err)
	}
	if migrationCount != len(migrations) {
		t.Fatalf("migration count = %d, want %d", migrationCount, len(migrations))
	}

	if _, err := database.Exec("INSERT INTO web_sessions(id, user_id, token_hash, created_at_ms, last_seen_at_ms, expires_at_ms) VALUES ('session', 'missing-user', 'hash', 1, 1, 2)"); err == nil {
		t.Fatal("insert with missing user succeeded, want foreign key failure")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("database mode = %o, want 600", info.Mode().Perm())
	}
	directoryInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if directoryInfo.Mode().Perm() != 0o750 {
		t.Fatalf("database directory mode = %o, want 750", directoryInfo.Mode().Perm())
	}
}

func TestOpenPreservesMigrationStateOnRestart(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "guard.db")
	first, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("first Open() returned an error: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first database: %v", err)
	}

	second, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("second Open() returned an error: %v", err)
	}
	t.Cleanup(func() { second.Close() })

	var count int
	if err := second.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil && err != sql.ErrNoRows {
		t.Fatalf("count migrations after restart: %v", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations() returned an error: %v", err)
	}
	if count != len(migrations) {
		t.Fatalf("migration count after restart = %d, want %d", count, len(migrations))
	}
}

func TestOpenRejectsMigrationChecksumDrift(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	tampered, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tampered.Exec("UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1"); err != nil {
		tampered.Close()
		t.Fatal(err)
	}
	if err := tampered.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), path); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Open() error = %v, want checksum mismatch", err)
	}
}

func TestOpenUpgradesFoundationDatabaseToManualControlPlane(t *testing.T) {
	t.Parallel()

	context := context.Background()
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open foundation database: %v", err)
	}
	foundation, err := migrationByVersion(1)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if _, err := database.Exec(foundation.sql); err != nil {
		database.Close()
		t.Fatalf("apply foundation migration: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at_ms INTEGER NOT NULL)`); err != nil {
		database.Close()
		t.Fatalf("create migration state: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO schema_migrations(version, name, checksum, applied_at_ms) VALUES (?, ?, ?, 1)`, foundation.version, foundation.name, foundation.checksum); err != nil {
		database.Close()
		t.Fatalf("record foundation migration: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close foundation database: %v", err)
	}

	upgraded, err := Open(context, path)
	if err != nil {
		t.Fatalf("Open() upgrade returned an error: %v", err)
	}
	t.Cleanup(func() { upgraded.Close() })

	for _, table := range []string{"allow_entries", "firewall_authorizations"} {
		var name string
		if err := upgraded.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name); err != nil {
			t.Fatalf("upgraded database is missing %q: %v", table, err)
		}
	}
	for _, table := range []string{"operating_mode", "reconciliation_state"} {
		var name string
		if err := upgraded.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name); err != nil {
			t.Fatalf("upgraded database is missing %q: %v", table, err)
		}
	}
	var mode string
	if err := upgraded.QueryRow("SELECT mode FROM operating_mode WHERE id = 1").Scan(&mode); err != nil {
		t.Fatalf("read fresh effective mode: %v", err)
	}
	if mode != store.ModeObserve {
		t.Fatalf("fresh effective mode = %q, want observe", mode)
	}
	var count int
	if err := upgraded.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatalf("count upgraded migrations: %v", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations() returned an error: %v", err)
	}
	if count != len(migrations) {
		t.Fatalf("upgraded migration count = %d, want %d", count, len(migrations))
	}
}

func TestOpenUpgradesToUpdateState(t *testing.T) {
	t.Parallel()

	context := context.Background()
	path := filepath.Join(t.TempDir(), "guard.db")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at_ms INTEGER NOT NULL)`); err != nil {
		database.Close()
		t.Fatalf("create migration state: %v", err)
	}
	for version := 1; version <= 4; version++ {
		migration, err := migrationByVersion(version)
		if err != nil {
			database.Close()
			t.Fatal(err)
		}
		if _, err := database.Exec(migration.sql); err != nil {
			database.Close()
			t.Fatalf("apply migration %d: %v", version, err)
		}
		if _, err := database.Exec(`INSERT INTO schema_migrations(version, name, checksum, applied_at_ms) VALUES (?, ?, ?, 1)`, migration.version, migration.name, migration.checksum); err != nil {
			database.Close()
			t.Fatalf("record migration %d: %v", version, err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}

	upgraded, err := Open(context, path)
	if err != nil {
		t.Fatalf("Open() upgrade returned an error: %v", err)
	}
	t.Cleanup(func() { upgraded.Close() })

	for _, table := range []string{"update_state", "update_history"} {
		var name string
		if err := upgraded.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name); err != nil {
			t.Fatalf("upgraded database is missing %q: %v", table, err)
		}
	}
	var state string
	if err := upgraded.QueryRow("SELECT state FROM update_state WHERE id = 1").Scan(&state); err != nil {
		t.Fatalf("read fresh update state: %v", err)
	}
	if state != store.UpdateStateDisabled {
		t.Fatalf("fresh update state = %q, want disabled", state)
	}
}

func migrationByVersion(version int) (migration, error) {
	migrations, err := loadMigrations()
	if err != nil {
		return migration{}, err
	}
	for _, value := range migrations {
		if value.version == version {
			return value, nil
		}
	}
	return migration{}, fmt.Errorf("migration %d not found", version)
}
