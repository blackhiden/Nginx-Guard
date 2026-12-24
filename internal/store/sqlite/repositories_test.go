package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/store"
)

func TestRepositoriesPersistBanStateAndAuditAtomically(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ban := store.Ban{
		ID:         "ban-1",
		Family:     4,
		CIDR:       "203.0.113.8/32",
		Origin:     store.BanOriginManual,
		ReasonCode: "manual_operator_request",
		ReasonText: "validated incident response",
		CreatedBy:  "local:1000",
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Hour),
		UpdatedAt:  now,
	}
	if err := repositories.Bans.CreatePending(context, ban, audit("audit-pending", now, "block.create.pending", ban.ID)); err != nil {
		t.Fatalf("CreatePending() returned an error: %v", err)
	}
	if err := repositories.Bans.CreatePending(context, ban, audit("audit-duplicate", now, "block.create.pending", ban.ID)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate CreatePending() error = %v, want conflict", err)
	}
	if err := repositories.Bans.MarkActive(context, ban.ID, now.Add(time.Second), audit("audit-active", now, "block.create.active", ban.ID)); err != nil {
		t.Fatalf("MarkActive() returned an error: %v", err)
	}
	current, err := repositories.Bans.FindCurrent(context, ban.Family, ban.CIDR)
	if err != nil {
		t.Fatalf("FindCurrent() returned an error: %v", err)
	}
	if current.State != store.BanStateActive || current.AppliedAt.IsZero() {
		t.Fatalf("current ban = %#v, want active with application time", current)
	}
	if err := repositories.Bans.MarkRevoked(context, ban.ID, now.Add(2*time.Second), audit("audit-revoked", now, "block.remove.revoked", ban.ID)); err != nil {
		t.Fatalf("MarkRevoked() returned an error: %v", err)
	}
	if _, err := repositories.Bans.FindCurrent(context, ban.Family, ban.CIDR); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindCurrent() after revoke error = %v, want not found", err)
	}

	var auditCount int
	if err := database.QueryRow("SELECT COUNT(*) FROM audit_log WHERE target_id = ?", ban.ID).Scan(&auditCount); err != nil {
		t.Fatalf("count ban audits: %v", err)
	}
	if auditCount != 3 {
		t.Fatalf("ban audit count = %d, want 3", auditCount)
	}
}

func TestBanRepositoryEnforcesActiveLimitWithPendingInsertAtomically(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	first := store.Ban{ID: "ban-first", Family: 4, CIDR: "203.0.113.8/32", Origin: store.BanOriginManual, ReasonCode: "manual_operator_request", ReasonText: "incident", CreatedBy: "local:1000", CreatedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now}
	if err := repositories.Bans.CreatePendingWithinLimit(context, first, 1, audit("audit-first", now, "block.create.pending", first.ID)); err != nil {
		t.Fatalf("CreatePendingWithinLimit(first) returned an error: %v", err)
	}
	second := first
	second.ID = "ban-second"
	second.CIDR = "203.0.113.9/32"
	if err := repositories.Bans.CreatePendingWithinLimit(context, second, 1, audit("audit-second", now, "block.create.pending", second.ID)); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("CreatePendingWithinLimit(second) error = %v, want capacity", err)
	}
	var bans, audits int
	if err := database.QueryRow("SELECT COUNT(*) FROM ban_entries").Scan(&bans); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if bans != 1 || audits != 1 {
		t.Fatalf("rows after capacity rejection: bans=%d audits=%d, want one each", bans, audits)
	}
}

func TestRepositoriesPersistAllowlistsAndSessionsWithoutPlainTokens(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	user := store.User{ID: "user-1", Username: "operator", PasswordHash: "$argon2id$encoded-hash", Role: store.RoleOperator, Enabled: true, CreatedAt: now, UpdatedAt: now}
	if err := repositories.Users.Create(context, user, audit("audit-user", now, "user.create", user.ID)); err != nil {
		t.Fatalf("Users.Create() returned an error: %v", err)
	}
	session := store.Session{ID: "session-1", UserID: user.ID, TokenHash: "session-token-sha256", CSRFHash: "csrf-token-sha256", CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := repositories.Sessions.Create(context, session, audit("audit-login", now, "auth.login.success", user.ID)); err != nil {
		t.Fatalf("Sessions.Create() returned an error: %v", err)
	}
	identity, err := repositories.Sessions.FindActiveByTokenHash(context, session.TokenHash, now)
	if err != nil {
		t.Fatalf("FindActiveByTokenHash() returned an error: %v", err)
	}
	if identity.User.PasswordHash != user.PasswordHash || identity.Session.TokenHash != session.TokenHash || identity.Session.CSRFHash != session.CSRFHash {
		t.Fatalf("session identity = %#v", identity)
	}
	var storedToken, storedCSRF string
	if err := database.QueryRow("SELECT token_hash, csrf_hash FROM web_sessions WHERE id = ?", session.ID).Scan(&storedToken, &storedCSRF); err != nil {
		t.Fatalf("read stored hashes: %v", err)
	}
	if storedToken != session.TokenHash || storedCSRF != session.CSRFHash || storedToken == "raw-session-token" || storedCSRF == "raw-csrf-token" {
		t.Fatalf("stored session values = %q, %q", storedToken, storedCSRF)
	}
	if err := repositories.Users.DisableAndRevoke(context, user.ID, now.Add(time.Minute), audit("audit-disable", now, "user.disable", user.ID)); err != nil {
		t.Fatalf("DisableAndRevoke() returned an error: %v", err)
	}
	if _, err := repositories.Sessions.FindActiveByTokenHash(context, session.TokenHash, now.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled session lookup error = %v, want not found", err)
	}

	allow := store.AllowEntry{ID: "allow-1", Family: 6, CIDR: "2001:db8::9/128", Reason: "verified monitor", CreatedBy: "local:1000", CreatedAt: now}
	if err := repositories.Allows.Create(context, allow, audit("audit-allow", now, "allow.create", allow.ID)); err != nil {
		t.Fatalf("Allows.Create() returned an error: %v", err)
	}
	entries, err := repositories.Allows.List(context)
	if err != nil || len(entries) != 1 || entries[0].CIDR != allow.CIDR {
		t.Fatalf("Allows.List() = %#v, %v", entries, err)
	}
	if err := repositories.Allows.Remove(context, allow.Family, allow.CIDR, audit("audit-allow-remove", now, "allow.remove", allow.ID)); err != nil {
		t.Fatalf("Allows.Remove() returned an error: %v", err)
	}
}

func TestPolicyDecisionAndFirewallAuthorizationRepositories(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	snapshot, err := repositories.Policies.Activate(context, store.PolicySnapshot{ID: "policy-1", Version: 1, ContentHash: "hash-1", DocumentJSON: `{"id":"policy"}`, LoadedAt: now})
	if err != nil {
		t.Fatalf("Policies.Activate() returned an error: %v", err)
	}
	if !snapshot.Active {
		t.Fatalf("policy snapshot = %#v, want active", snapshot)
	}
	if err := repositories.Decisions.Create(context, store.DecisionEvent{ID: "decision-1", OccurredAt: now, SourceID: "nginx", ClientIP: "203.0.113.7", Family: 4, Action: "observe", ReasonCode: "test", ExplanationJSON: `{}`, PolicyVersionID: snapshot.ID, EnforcementResult: "not_attempted"}); err != nil {
		t.Fatalf("Decisions.Create() returned an error: %v", err)
	}
	authorization := store.FirewallAuthorization{PlanFingerprint: "plan-sha256", TableFamily: "inet", TableName: "nginx_guard", AuthorizedBy: "local:1000", AuthorizedAt: now}
	if err := repositories.Firewalls.Authorize(context, authorization, audit("audit-authorize", now, "firewall.authorize", authorization.PlanFingerprint)); err != nil {
		t.Fatalf("Firewalls.Authorize() returned an error: %v", err)
	}
	authorized, err := repositories.Firewalls.IsAuthorized(context, authorization.PlanFingerprint)
	if err != nil || !authorized {
		t.Fatalf("IsAuthorized() = %t, %v", authorized, err)
	}
	reconciliation := store.ReconciliationState{State: "drift", Detail: "one owned element is missing", CheckedAt: now, DesiredElements: 2, ObservedElements: 1, MissingElements: 1}
	if err := repositories.Reconcile.Set(context, reconciliation); err != nil {
		t.Fatalf("Reconcile.Set() returned an error: %v", err)
	}
	storedReconciliation, err := repositories.Reconcile.Get(context)
	if err != nil || storedReconciliation.State != reconciliation.State || storedReconciliation.MissingElements != 1 {
		t.Fatalf("Reconcile.Get() = %#v, %v", storedReconciliation, err)
	}
}

func TestUpdateRepositoryPersistsStateAndHistory(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	initial, err := repositories.Update.GetState(context)
	if err != nil {
		t.Fatalf("Update.GetState() returned an error: %v", err)
	}
	if initial.State != store.UpdateStateDisabled {
		t.Fatalf("initial update state = %q, want disabled", initial.State)
	}

	state := store.UpdateState{
		CurrentVersion: "v1.0.0",
		StagedVersion:  "v1.1.0",
		StagedPath:     "/var/lib/nginx-guard/updates/v1.1.0",
		StagedSHA256:   strings.Repeat("a", 64),
		State:          store.UpdateStateStaged,
		LastCheckAt:    now,
		UpdatedAt:      now,
	}
	if err := repositories.Update.SetState(context, state); err != nil {
		t.Fatalf("Update.SetState() returned an error: %v", err)
	}
	stored, err := repositories.Update.GetState(context)
	if err != nil {
		t.Fatalf("Update.GetState() returned an error: %v", err)
	}
	if stored.State != store.UpdateStateStaged || stored.StagedVersion != "v1.1.0" || stored.StagedSHA256 != state.StagedSHA256 {
		t.Fatalf("stored update state = %#v", stored)
	}

	history := store.UpdateHistory{ID: "history-1", FromVersion: "v1.0.0", ToVersion: "v1.1.0", State: store.UpdateStateStaged, Actor: "user:admin", OccurredAt: now, Detail: "staged"}
	if err := repositories.Update.AppendHistory(context, history); err != nil {
		t.Fatalf("Update.AppendHistory() returned an error: %v", err)
	}
	records, err := repositories.Update.ListHistory(context, 10)
	if err != nil {
		t.Fatalf("Update.ListHistory() returned an error: %v", err)
	}
	if len(records) != 1 || records[0].ID != "history-1" || records[0].ToVersion != "v1.1.0" {
		t.Fatalf("update history = %#v", records)
	}
}

func TestUpdateRepositoryRecordsResultAtomicallyAndIdempotently(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	history := store.UpdateHistory{ID: "update-result-1", FromVersion: "v1.0.0", ToVersion: "v1.1.0", State: store.UpdateStateApplied, Actor: "update-helper", OccurredAt: now, Detail: "applied"}
	auditRecord := store.AuditRecord{ID: "update-result-1-audit", OccurredAt: now, Actor: "update-helper", Operation: "update.result", TargetType: "update", TargetID: "v1.1.0", Reason: store.UpdateStateApplied}
	state := store.UpdateState{CurrentVersion: "v1.1.0", State: store.UpdateStateApplied, UpdatedAt: now}
	if err := repositories.Update.RecordResult(context, history, auditRecord, state); err != nil {
		t.Fatalf("RecordResult() returned an error: %v", err)
	}
	stored, err := repositories.Update.GetState(context)
	if err != nil {
		t.Fatalf("GetState() returned an error: %v", err)
	}
	if stored.State != store.UpdateStateApplied || stored.CurrentVersion != "v1.1.0" {
		t.Fatalf("stored update state = %#v", stored)
	}
	records, err := repositories.Update.ListHistory(context, 10)
	if err != nil {
		t.Fatalf("ListHistory() returned an error: %v", err)
	}
	if len(records) != 1 || records[0].ID != history.ID || records[0].State != store.UpdateStateApplied {
		t.Fatalf("update history = %#v", records)
	}
	if count := countAuditOperation(t, database, "update.result"); count != 1 {
		t.Fatalf("update.result audit count = %d, want 1", count)
	}

	// Re-recording the same result is idempotent and records nothing.
	if err := repositories.Update.RecordResult(context, history, auditRecord, state); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate RecordResult() error = %v, want conflict", err)
	}
	records, err = repositories.Update.ListHistory(context, 10)
	if err != nil {
		t.Fatalf("ListHistory() after duplicate returned an error: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("update history after duplicate = %#v, want one record", records)
	}
	if count := countAuditOperation(t, database, "update.result"); count != 1 {
		t.Fatalf("update.result audit count after duplicate = %d, want 1", count)
	}
}

func countAuditOperation(t *testing.T, database interface {
	QueryRow(string, ...any) *sql.Row
}, operation string) int {
	t.Helper()
	var count int
	if err := database.QueryRow("SELECT COUNT(*) FROM audit_log WHERE operation = ?", operation).Scan(&count); err != nil {
		t.Fatalf("count audit operation %q: %v", operation, err)
	}
	return count
}

func TestRuntimeSettingsStorePersistsOverridesAndAudit(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	fresh, err := repositories.Settings.Get(context)
	if err != nil {
		t.Fatalf("Get() on fresh database returned an error: %v", err)
	}
	if fresh.NFTablesEnabled != nil || fresh.QueueCapacity != nil || fresh.Sources != nil {
		t.Fatalf("fresh runtime settings = %#v, want empty overrides", fresh)
	}

	enabled := true
	queueCapacity := 256
	maxRecordBytes := 4096
	pollInterval := 50 * time.Millisecond
	recentEvents := 25
	settings := store.RuntimeSettings{
		NFTablesEnabled: &enabled,
		QueueCapacity:   &queueCapacity,
		MaxRecordBytes:  &maxRecordBytes,
		PollInterval:    &pollInterval,
		RecentEvents:    &recentEvents,
		Sources: []store.SourceOverride{{
			ID: "nginx-fixed", Path: "/var/log/nginx/fixed.json", Topology: "observe_only", Enabled: true, DefaultVHost: "fixed.invalid",
		}},
		UpdatedAt: now,
		UpdatedBy: "user:admin",
	}
	if err := repositories.Settings.Set(context, settings, audit("audit-settings", now, "settings.update", "effective")); err != nil {
		t.Fatalf("Set() returned an error: %v", err)
	}
	stored, err := repositories.Settings.Get(context)
	if err != nil {
		t.Fatalf("Get() returned an error: %v", err)
	}
	if stored.NFTablesEnabled == nil || !*stored.NFTablesEnabled || stored.QueueCapacity == nil || *stored.QueueCapacity != 256 {
		t.Fatalf("stored runtime settings = %#v, want applied overrides", stored)
	}
	if stored.PollInterval == nil || *stored.PollInterval != 50*time.Millisecond || stored.RecentEvents == nil || *stored.RecentEvents != 25 {
		t.Fatalf("stored ingestion overrides = %#v, want poll interval and recent events", stored)
	}
	if len(stored.Sources) != 1 || stored.Sources[0].ID != "nginx-fixed" || stored.Sources[0].Path != "/var/log/nginx/fixed.json" {
		t.Fatalf("stored source overrides = %#v, want nginx-fixed", stored.Sources)
	}
	if stored.UpdatedBy != "user:admin" || !stored.UpdatedAt.Equal(now) {
		t.Fatalf("stored metadata = %#v, want actor and timestamp", stored)
	}
	records, err := repositories.Audit.List(context, store.AuditFilter{Operation: "settings.update", Limit: 10})
	if err != nil || len(records) != 1 {
		t.Fatalf("audit records = %#v, %v, want one settings.update record", records, err)
	}
}

func TestRuntimeConfigurationStorePersistsCompleteConfigurationAndAudit(t *testing.T) {
	t.Parallel()

	context := context.Background()
	database, err := Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := NewRepositories(database)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	if _, err := repositories.Configuration.Get(context); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("fresh Configuration.Get() error = %v, want ErrNotFound", err)
	}
	configuration := store.RuntimeConfiguration{
		SchemaVersion:    1,
		ConfigJSON:       `{"version":1,"sources":[]}`,
		UpdatedAt:        now,
		UpdatedBy:        "system:yaml-import",
		ImportedFromYAML: true,
	}
	if err := repositories.Configuration.Set(context, configuration, audit("audit-configuration-import", now, "configuration.import", "effective")); err != nil {
		t.Fatalf("Configuration.Set() returned an error: %v", err)
	}
	stored, err := repositories.Configuration.Get(context)
	if err != nil {
		t.Fatalf("Configuration.Get() returned an error: %v", err)
	}
	if stored.SchemaVersion != 1 || stored.ConfigJSON != configuration.ConfigJSON || stored.UpdatedBy != "system:yaml-import" || !stored.ImportedFromYAML || !stored.UpdatedAt.Equal(now) {
		t.Fatalf("stored configuration = %#v, want complete configuration row", stored)
	}
	if count := countAuditOperation(t, database, "configuration.import"); count != 1 {
		t.Fatalf("configuration.import audit count = %d, want 1", count)
	}
	configuration.ConfigJSON = `{"version":1,"sources":[{"id":"updated"}]}`
	configuration.UpdatedBy = "user:admin"
	configuration.UpdatedAt = now.Add(time.Minute)
	if err := repositories.Configuration.Set(context, configuration, audit("audit-settings-update", now.Add(time.Minute), "settings.update", "effective")); err != nil {
		t.Fatalf("Configuration.Set() update returned an error: %v", err)
	}
	stored, err = repositories.Configuration.Get(context)
	if err != nil {
		t.Fatalf("Configuration.Get() after update returned an error: %v", err)
	}
	if stored.ConfigJSON != configuration.ConfigJSON || stored.UpdatedBy != "user:admin" || !stored.UpdatedAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("updated configuration = %#v, want replaced row", stored)
	}
	if count := countAuditOperation(t, database, "configuration.import"); count != 1 {
		t.Fatalf("configuration.import audit count after update = %d, want preserved 1", count)
	}
}

func audit(id string, at time.Time, operation, targetID string) store.AuditRecord {
	return store.AuditRecord{ID: id, OccurredAt: at, Actor: "local:1000", Operation: operation, TargetType: "test", TargetID: targetID}
}
