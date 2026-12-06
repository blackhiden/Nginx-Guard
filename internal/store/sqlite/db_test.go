package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestOpenAppliesMigrationsAndEnablesForeignKeys(t *testing.T) {
	t.Parallel()

	database, err := Open(context.Background(), filepath.Join(t.TempDir(), "guard.db"))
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
	if migrationCount != 1 {
		t.Fatalf("migration count = %d, want 1", migrationCount)
	}

	if _, err := database.Exec("INSERT INTO web_sessions(id, user_id, token_hash, created_at_ms, last_seen_at_ms, expires_at_ms) VALUES ('session', 'missing-user', 'hash', 1, 1, 2)"); err == nil {
		t.Fatal("insert with missing user succeeded, want foreign key failure")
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
	if count != 1 {
		t.Fatalf("migration count after restart = %d, want 1", count)
	}
}
