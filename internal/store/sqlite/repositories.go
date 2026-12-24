package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/store"
)

// Repositories provides the daemon-owned SQLite implementations of control-plane repositories.
type Repositories struct {
	Bans          *BanStore
	Allows        *AllowStore
	Policies      *PolicyStore
	Decisions     *DecisionStore
	Audit         *AuditStore
	Mode          *OperatingModeStore
	Reconcile     *ReconciliationStore
	Firewalls     *FirewallAuthorizationStore
	Users         *UserStore
	Sessions      *SessionStore
	Update        *UpdateStore
	Settings      *RuntimeSettingsStore
	Configuration *RuntimeConfigurationStore
}

// NewRepositories binds durable control-plane repositories to an initialized daemon database.
func NewRepositories(database *sql.DB) *Repositories {
	return &Repositories{
		Bans:          &BanStore{database: database},
		Allows:        &AllowStore{database: database},
		Policies:      &PolicyStore{database: database},
		Decisions:     &DecisionStore{database: database},
		Audit:         &AuditStore{database: database},
		Mode:          &OperatingModeStore{database: database},
		Reconcile:     &ReconciliationStore{database: database},
		Firewalls:     &FirewallAuthorizationStore{database: database},
		Users:         &UserStore{database: database},
		Sessions:      &SessionStore{database: database},
		Update:        &UpdateStore{database: database},
		Settings:      &RuntimeSettingsStore{database: database},
		Configuration: &RuntimeConfigurationStore{database: database},
	}
}

// BanStore persists ban state transitions.
type BanStore struct{ database *sql.DB }

// AllowStore persists allowlist exemptions.
type AllowStore struct{ database *sql.DB }

// PolicyStore persists immutable policy snapshots.
type PolicyStore struct{ database *sql.DB }

// DecisionStore persists policy decision explanations.
type DecisionStore struct{ database *sql.DB }

// AuditStore appends audit records.
type AuditStore struct{ database *sql.DB }

// OperatingModeStore persists the effective operating mode.
type OperatingModeStore struct{ database *sql.DB }

// ReconciliationStore persists the last owned-resource inspection.
type ReconciliationStore struct{ database *sql.DB }

// FirewallAuthorizationStore persists explicit typed firewall plan approvals.
type FirewallAuthorizationStore struct{ database *sql.DB }

// UserStore persists local account lifecycle operations.
type UserStore struct{ database *sql.DB }

// SessionStore persists only hashes of opaque browser session tokens.
type SessionStore struct{ database *sql.DB }

// RuntimeSettingsStore persists operator-managed runtime overrides.
type RuntimeSettingsStore struct{ database *sql.DB }

// RuntimeConfigurationStore persists the complete effective configuration.
type RuntimeConfigurationStore struct{ database *sql.DB }

// CountActiveByFamily returns current unexpired desired blocks grouped by IP family.
func (repositories *BanStore) CountActiveByFamily(ctx context.Context, at time.Time) (map[int]int, error) {
	rows, err := repositories.database.QueryContext(ctx, `
SELECT family, COUNT(*)
FROM ban_entries
WHERE state IN (?, ?) AND expires_at_ms IS NOT NULL AND expires_at_ms > ?
GROUP BY family`, store.BanStatePending, store.BanStateActive, milliseconds(at))
	if err != nil {
		return nil, fmt.Errorf("count active bans by family: %w", err)
	}
	defer rows.Close()
	counts := map[int]int{4: 0, 6: 0}
	for rows.Next() {
		var family, count int
		if err := rows.Scan(&family, &count); err != nil {
			return nil, fmt.Errorf("scan active ban family count: %w", err)
		}
		counts[family] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active ban family counts: %w", err)
	}
	return counts, nil
}

// CreatePending persists a desired ban and its pending audit record atomically.
func (repositories *BanStore) CreatePending(ctx context.Context, ban store.Ban, audit store.AuditRecord) error {
	return repositories.createPending(ctx, ban, 0, audit)
}

// CreatePendingWithinLimit atomically enforces the configured active-ban limit before inserting pending state.
func (repositories *BanStore) CreatePendingWithinLimit(ctx context.Context, ban store.Ban, maximum int, audit store.AuditRecord) error {
	if maximum <= 0 {
		return store.ErrCapacity
	}
	return repositories.createPending(ctx, ban, maximum, audit)
}

func (repositories *BanStore) createPending(ctx context.Context, ban store.Ban, maximum int, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		if maximum > 0 {
			var active int
			if err := transaction.QueryRowContext(ctx, `
SELECT COUNT(*) FROM ban_entries
WHERE state IN (?, ?) AND expires_at_ms IS NOT NULL AND expires_at_ms > ?`,
				store.BanStatePending, store.BanStateActive, milliseconds(ban.CreatedAt),
			).Scan(&active); err != nil {
				return fmt.Errorf("count active bans before pending insert: %w", err)
			}
			if active >= maximum {
				return store.ErrCapacity
			}
		}
		_, err := transaction.ExecContext(ctx, `
INSERT INTO ban_entries (
    id, family, cidr, state, origin, reason_code, reason_text, source_id, vhost_scope,
    policy_version_id, created_by, created_at_ms, expires_at_ms, updated_at_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ban.ID, ban.Family, ban.CIDR, store.BanStatePending, ban.Origin, ban.ReasonCode, ban.ReasonText,
			nullableString(ban.SourceID), nullableString(ban.VHostScope), nullableString(ban.PolicyVersionID), ban.CreatedBy,
			milliseconds(ban.CreatedAt), milliseconds(ban.ExpiresAt), milliseconds(ban.UpdatedAt),
		)
		if err != nil {
			return classifyWriteError("create pending ban", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// MarkActive records only a confirmed kernel result.
func (repositories *BanStore) MarkActive(ctx context.Context, id string, at time.Time, audit store.AuditRecord) error {
	return repositories.transition(ctx, `
UPDATE ban_entries
SET state = ?, applied_at_ms = ?, nft_sync_error = NULL, updated_at_ms = ?
WHERE id = ? AND state = ?`, []any{store.BanStateActive, milliseconds(at), milliseconds(at), id, store.BanStatePending}, audit)
}

// MarkFailed records a refused or failed pending kernel operation.
func (repositories *BanStore) MarkFailed(ctx context.Context, id, failure string, at time.Time, audit store.AuditRecord) error {
	return repositories.transition(ctx, `
UPDATE ban_entries
SET state = ?, nft_sync_error = ?, updated_at_ms = ?
WHERE id = ? AND state = ?`, []any{store.BanStateFailed, failure, milliseconds(at), id, store.BanStatePending}, audit)
}

// MarkRevoked records an early removal only after its kernel absence is confirmed.
func (repositories *BanStore) MarkRevoked(ctx context.Context, id string, at time.Time, audit store.AuditRecord) error {
	return repositories.transition(ctx, `
UPDATE ban_entries
SET state = ?, revoked_at_ms = ?, nft_sync_error = NULL, updated_at_ms = ?
WHERE id = ? AND state = ?`, []any{store.BanStateRevoked, milliseconds(at), milliseconds(at), id, store.BanStateActive}, audit)
}

// MarkExpiredBefore transitions elapsed desired entries without deleting historical records.
func (repositories *BanStore) MarkExpiredBefore(ctx context.Context, at time.Time) error {
	_, err := repositories.database.ExecContext(ctx, `
UPDATE ban_entries
SET state = ?, updated_at_ms = ?
WHERE state IN (?, ?) AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?`,
		store.BanStateExpired, milliseconds(at), store.BanStatePending, store.BanStateActive, milliseconds(at),
	)
	if err != nil {
		return fmt.Errorf("mark elapsed bans expired: %w", err)
	}
	return nil
}

// RecordSyncError keeps an active desired ban active while preserving an audited recovery failure.
func (repositories *BanStore) RecordSyncError(ctx context.Context, id, failure string, at time.Time, audit store.AuditRecord) error {
	return repositories.transition(ctx, `
UPDATE ban_entries
SET nft_sync_error = ?, updated_at_ms = ?
WHERE id = ? AND state = ?`, []any{failure, milliseconds(at), id, store.BanStateActive}, audit)
}

func (repositories *BanStore) transition(ctx context.Context, statement string, arguments []any, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		result, err := transaction.ExecContext(ctx, statement, arguments...)
		if err != nil {
			return fmt.Errorf("transition ban: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count ban transition: %w", err)
		}
		if changed != 1 {
			return store.ErrConflict
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// FindCurrent returns a pending or active ban for one normalized address.
func (repositories *BanStore) FindCurrent(ctx context.Context, family int, cidr string) (store.Ban, error) {
	row := repositories.database.QueryRowContext(ctx, banSelect+`
WHERE family = ? AND cidr = ? AND state IN (?, ?)
ORDER BY created_at_ms DESC LIMIT 1`, family, cidr, store.BanStatePending, store.BanStateActive)
	ban, err := scanBan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Ban{}, store.ErrNotFound
	}
	if err != nil {
		return store.Ban{}, fmt.Errorf("find current ban: %w", err)
	}
	return ban, nil
}

// List returns a bounded newest-first ban history.
func (repositories *BanStore) List(ctx context.Context, filter store.BanFilter) ([]store.Ban, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	arguments := make([]any, 0, len(filter.States)+1)
	query := banSelect
	if len(filter.States) > 0 {
		placeholders := make([]string, 0, len(filter.States))
		for _, state := range filter.States {
			placeholders = append(placeholders, "?")
			arguments = append(arguments, state)
		}
		query += " WHERE state IN (" + strings.Join(placeholders, ",") + ")"
	}
	if filter.Origin != "" {
		if strings.Contains(query, " WHERE ") {
			query += " AND origin = ?"
		} else {
			query += " WHERE origin = ?"
		}
		arguments = append(arguments, filter.Origin)
	}
	if filter.Target != "" {
		if strings.Contains(query, " WHERE ") {
			query += " AND cidr = ?"
		} else {
			query += " WHERE cidr = ?"
		}
		arguments = append(arguments, filter.Target)
	}
	arguments = append(arguments, limit)
	query += " ORDER BY created_at_ms DESC LIMIT ?"
	rows, err := repositories.database.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("list bans: %w", err)
	}
	defer rows.Close()
	return scanBans(rows)
}

// ListDesiredActive returns unexpired desired bans for restart recovery.
func (repositories *BanStore) ListDesiredActive(ctx context.Context, at time.Time) ([]store.Ban, error) {
	rows, err := repositories.database.QueryContext(ctx, banSelect+`
WHERE state IN (?, ?) AND expires_at_ms IS NOT NULL AND expires_at_ms > ?
ORDER BY created_at_ms ASC`, store.BanStatePending, store.BanStateActive, milliseconds(at))
	if err != nil {
		return nil, fmt.Errorf("list desired active bans: %w", err)
	}
	defer rows.Close()
	return scanBans(rows)
}

// CountDesiredActive counts non-expired pending and active bans for the configured cap.
func (repositories *BanStore) CountDesiredActive(ctx context.Context, at time.Time) (int, error) {
	var count int
	err := repositories.database.QueryRowContext(ctx, `
SELECT COUNT(*) FROM ban_entries
WHERE state IN (?, ?) AND expires_at_ms IS NOT NULL AND expires_at_ms > ?`,
		store.BanStatePending, store.BanStateActive, milliseconds(at),
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count desired active bans: %w", err)
	}
	return count, nil
}

// Create persists an allowlist exemption and its audit event atomically.
func (repositories *AllowStore) Create(ctx context.Context, entry store.AllowEntry, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		_, err := transaction.ExecContext(ctx, `
INSERT INTO allow_entries(id, family, cidr, reason, created_by, created_at_ms)
VALUES (?, ?, ?, ?, ?, ?)`, entry.ID, entry.Family, entry.CIDR, entry.Reason, entry.CreatedBy, milliseconds(entry.CreatedAt))
		if err != nil {
			return classifyWriteError("create allow entry", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// Remove deletes one current exemption while preserving its audit history.
func (repositories *AllowStore) Remove(ctx context.Context, family int, cidr string, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		result, err := transaction.ExecContext(ctx, "DELETE FROM allow_entries WHERE family = ? AND cidr = ?", family, cidr)
		if err != nil {
			return fmt.Errorf("remove allow entry: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count allow entry removal: %w", err)
		}
		if changed != 1 {
			return store.ErrNotFound
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// List returns all current allowlist entries in canonical family/address order.
func (repositories *AllowStore) List(ctx context.Context) ([]store.AllowEntry, error) {
	rows, err := repositories.database.QueryContext(ctx, `
SELECT id, family, cidr, reason, created_by, created_at_ms
FROM allow_entries ORDER BY family, cidr`)
	if err != nil {
		return nil, fmt.Errorf("list allow entries: %w", err)
	}
	defer rows.Close()
	entries := make([]store.AllowEntry, 0)
	for rows.Next() {
		var entry store.AllowEntry
		var createdAt int64
		if err := rows.Scan(&entry.ID, &entry.Family, &entry.CIDR, &entry.Reason, &entry.CreatedBy, &createdAt); err != nil {
			return nil, fmt.Errorf("scan allow entry: %w", err)
		}
		entry.CreatedAt = timeFromMilliseconds(createdAt)
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate allow entries: %w", err)
	}
	return entries, nil
}

// Activate persists an immutable policy snapshot and makes it the sole active snapshot.
func (repositories *PolicyStore) Activate(ctx context.Context, snapshot store.PolicySnapshot) (store.PolicySnapshot, error) {
	err := withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		var existingID string
		err := transaction.QueryRowContext(ctx, "SELECT id FROM policy_versions WHERE content_hash = ?", snapshot.ContentHash).Scan(&existingID)
		switch {
		case err == nil:
			snapshot.ID = existingID
			if _, err := transaction.ExecContext(ctx, "UPDATE policy_versions SET active = 0 WHERE active = 1 AND id <> ?", snapshot.ID); err != nil {
				return fmt.Errorf("deactivate prior policy snapshots: %w", err)
			}
			if _, err := transaction.ExecContext(ctx, "UPDATE policy_versions SET active = 1 WHERE id = ?", snapshot.ID); err != nil {
				return fmt.Errorf("activate existing policy snapshot: %w", err)
			}
		case errors.Is(err, sql.ErrNoRows):
			if _, err := transaction.ExecContext(ctx, "UPDATE policy_versions SET active = 0 WHERE active = 1"); err != nil {
				return fmt.Errorf("deactivate prior policy snapshots: %w", err)
			}
			if _, err := transaction.ExecContext(ctx, `
INSERT INTO policy_versions(id, version, content_hash, document_json, loaded_at_ms, active)
VALUES (?, ?, ?, ?, ?, 1)`, snapshot.ID, snapshot.Version, snapshot.ContentHash, snapshot.DocumentJSON, milliseconds(snapshot.LoadedAt)); err != nil {
				return classifyWriteError("create policy snapshot", err)
			}
		default:
			return fmt.Errorf("find policy snapshot: %w", err)
		}
		return nil
	})
	if err != nil {
		return store.PolicySnapshot{}, err
	}
	snapshot.Active = true
	return snapshot, nil
}

// Create stores one bounded decision explanation.
func (repositories *DecisionStore) Create(ctx context.Context, decision store.DecisionEvent) error {
	_, err := repositories.database.ExecContext(ctx, `
	INSERT INTO decision_events(
    id, occurred_at_ms, mode, source_id, vhost, client_ip, peer_ip, family, action, score,
    reason_code, explanation_json, policy_version_id, ban_entry_id, enforcement_result,
    eligibility_result, enforcement_reason, duration_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		decision.ID, milliseconds(decision.OccurredAt), defaultMode(decision.Mode), decision.SourceID, nullableString(decision.VHost), decision.ClientIP,
		nullableString(decision.PeerIP), decision.Family, decision.Action, decision.Score, decision.ReasonCode,
		decision.ExplanationJSON, nullableString(decision.PolicyVersionID), nullableString(decision.BanEntryID), defaultDecisionResult(decision.EnforcementResult),
		defaultEligibilityResult(decision.EligibilityResult), nullableString(decision.EnforcementReason), millisecondsDuration(decision.Duration),
	)
	if err != nil {
		return classifyWriteError("create decision event", err)
	}
	return nil
}

// UpdateEnforcement records the durable result of one automatic decision.
func (repositories *DecisionStore) UpdateEnforcement(ctx context.Context, id, result, eligibility, reason, banID string, duration time.Duration) error {
	_, err := repositories.database.ExecContext(ctx, `
UPDATE decision_events
SET enforcement_result = ?, eligibility_result = ?, enforcement_reason = ?, ban_entry_id = ?, duration_ms = ?
WHERE id = ?`, defaultDecisionResult(result), defaultEligibilityResult(eligibility), nullableString(reason), nullableString(banID), millisecondsDuration(duration), id)
	if err != nil {
		return fmt.Errorf("update decision enforcement: %w", err)
	}
	return nil
}

// Record appends an audit record.
func (repositories *AuditStore) Record(ctx context.Context, audit store.AuditRecord) error {
	if err := insertAudit(ctx, repositories.database, audit); err != nil {
		return err
	}
	return nil
}

// List returns bounded newest-first audit history without exposing credential material.
func (repositories *AuditStore) List(ctx context.Context, filter store.AuditFilter) ([]store.AuditRecord, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `
SELECT id, occurred_at_ms, actor, actor_uid, actor_user_id, operation, target_type, target_id,
       reason, before_json, after_json, request_id
FROM audit_log`
	arguments := make([]any, 0, 3)
	conditions := make([]string, 0, 2)
	if filter.Operation != "" {
		conditions = append(conditions, "operation = ?")
		arguments = append(arguments, filter.Operation)
	}
	if filter.TargetType != "" {
		conditions = append(conditions, "target_type = ?")
		arguments = append(arguments, filter.TargetType)
	}
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY occurred_at_ms DESC LIMIT ?"
	arguments = append(arguments, limit)
	rows, err := repositories.database.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("list audit records: %w", err)
	}
	defer rows.Close()
	result := make([]store.AuditRecord, 0, limit)
	for rows.Next() {
		var record store.AuditRecord
		var occurredAt int64
		var actorUID sql.NullInt64
		var actorUserID, targetID, reason, beforeJSON, afterJSON, requestID sql.NullString
		if err := rows.Scan(&record.ID, &occurredAt, &record.Actor, &actorUID, &actorUserID, &record.Operation, &record.TargetType, &targetID, &reason, &beforeJSON, &afterJSON, &requestID); err != nil {
			return nil, fmt.Errorf("scan audit record: %w", err)
		}
		record.OccurredAt = timeFromMilliseconds(occurredAt)
		if actorUID.Valid {
			uid := int(actorUID.Int64)
			record.ActorUID = &uid
		}
		record.ActorUserID = actorUserID.String
		record.TargetID = targetID.String
		record.Reason = reason.String
		record.BeforeJSON = beforeJSON.String
		record.AfterJSON = afterJSON.String
		record.RequestID = requestID.String
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit records: %w", err)
	}
	return result, nil
}

// Get returns the effective durable mode. A fresh migration always inserts observe.
func (repositories *OperatingModeStore) Get(ctx context.Context) (store.OperatingMode, error) {
	var mode, changedBy string
	var changedAt int64
	if err := repositories.database.QueryRowContext(ctx, "SELECT mode, changed_at_ms, changed_by FROM operating_mode WHERE id = 1").Scan(&mode, &changedAt, &changedBy); err != nil {
		return store.OperatingMode{}, fmt.Errorf("get operating mode: %w", err)
	}
	return store.OperatingMode{Mode: mode, ChangedAt: timeFromMilliseconds(changedAt), ChangedBy: changedBy}, nil
}

// Set changes the effective durable mode and appends its audit record atomically.
func (repositories *OperatingModeStore) Set(ctx context.Context, mode store.OperatingMode, audit store.AuditRecord) error {
	if mode.Mode != store.ModeObserve && mode.Mode != store.ModeManual && mode.Mode != store.ModeEnforce {
		return store.ErrConflict
	}
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		if _, err := transaction.ExecContext(ctx, "UPDATE operating_mode SET mode = ?, changed_at_ms = ?, changed_by = ? WHERE id = 1", mode.Mode, milliseconds(mode.ChangedAt), mode.ChangedBy); err != nil {
			return fmt.Errorf("set operating mode: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// Get returns the durable runtime overrides. A fresh migration inserts an empty row.
func (repositories *RuntimeSettingsStore) Get(ctx context.Context) (store.RuntimeSettings, error) {
	var nftablesEnabled, queueCapacity, maxRecordBytes, pollIntervalMS, recentEvents sql.NullInt64
	var sourcesJSON sql.NullString
	var updatedAt int64
	var updatedBy string
	if err := repositories.database.QueryRowContext(ctx, `
SELECT nftables_enabled, queue_capacity, max_record_bytes, poll_interval_ms, recent_events, sources_json, updated_at_ms, updated_by
FROM runtime_settings WHERE id = 1`).Scan(&nftablesEnabled, &queueCapacity, &maxRecordBytes, &pollIntervalMS, &recentEvents, &sourcesJSON, &updatedAt, &updatedBy); err != nil {
		return store.RuntimeSettings{}, fmt.Errorf("get runtime settings: %w", err)
	}
	settings := store.RuntimeSettings{UpdatedAt: timeFromMilliseconds(updatedAt), UpdatedBy: updatedBy}
	if nftablesEnabled.Valid {
		value := nftablesEnabled.Int64 != 0
		settings.NFTablesEnabled = &value
	}
	if queueCapacity.Valid {
		value := int(queueCapacity.Int64)
		settings.QueueCapacity = &value
	}
	if maxRecordBytes.Valid {
		value := int(maxRecordBytes.Int64)
		settings.MaxRecordBytes = &value
	}
	if pollIntervalMS.Valid {
		value := time.Duration(pollIntervalMS.Int64) * time.Millisecond
		settings.PollInterval = &value
	}
	if recentEvents.Valid {
		value := int(recentEvents.Int64)
		settings.RecentEvents = &value
	}
	if sourcesJSON.Valid {
		var sources []store.SourceOverride
		if err := json.Unmarshal([]byte(sourcesJSON.String), &sources); err != nil {
			return store.RuntimeSettings{}, fmt.Errorf("decode runtime settings sources: %w", err)
		}
		settings.Sources = sources
	}
	return settings, nil
}

// Set replaces the durable runtime overrides and appends its audit record atomically.
func (repositories *RuntimeSettingsStore) Set(ctx context.Context, settings store.RuntimeSettings, audit store.AuditRecord) error {
	var nftablesEnabled, queueCapacity, maxRecordBytes, pollIntervalMS, recentEvents any
	if settings.NFTablesEnabled != nil {
		if *settings.NFTablesEnabled {
			nftablesEnabled = 1
		} else {
			nftablesEnabled = 0
		}
	}
	if settings.QueueCapacity != nil {
		queueCapacity = *settings.QueueCapacity
	}
	if settings.MaxRecordBytes != nil {
		maxRecordBytes = *settings.MaxRecordBytes
	}
	if settings.PollInterval != nil {
		pollIntervalMS = settings.PollInterval.Milliseconds()
	}
	if settings.RecentEvents != nil {
		recentEvents = *settings.RecentEvents
	}
	var sourcesJSON any
	if settings.Sources != nil {
		encoded, err := json.Marshal(settings.Sources)
		if err != nil {
			return fmt.Errorf("encode runtime settings sources: %w", err)
		}
		sourcesJSON = string(encoded)
	}
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		if _, err := transaction.ExecContext(ctx, `
UPDATE runtime_settings
SET nftables_enabled = ?, queue_capacity = ?, max_record_bytes = ?, poll_interval_ms = ?, recent_events = ?, sources_json = ?, updated_at_ms = ?, updated_by = ?
WHERE id = 1`, nftablesEnabled, queueCapacity, maxRecordBytes, pollIntervalMS, recentEvents, sourcesJSON, milliseconds(settings.UpdatedAt), settings.UpdatedBy); err != nil {
			return fmt.Errorf("set runtime settings: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// Get returns the authoritative stored configuration. ErrNotFound means the
// database has not been initialized from legacy YAML yet.
func (repositories *RuntimeConfigurationStore) Get(ctx context.Context) (store.RuntimeConfiguration, error) {
	var configuration store.RuntimeConfiguration
	var imported int
	var updatedAt int64
	err := repositories.database.QueryRowContext(ctx, `
SELECT schema_version, config_json, updated_at_ms, updated_by, imported_from_yaml
FROM runtime_configuration WHERE id = 1`).Scan(
		&configuration.SchemaVersion,
		&configuration.ConfigJSON,
		&updatedAt,
		&configuration.UpdatedBy,
		&imported,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.RuntimeConfiguration{}, store.ErrNotFound
		}
		return store.RuntimeConfiguration{}, fmt.Errorf("get runtime configuration: %w", err)
	}
	configuration.UpdatedAt = timeFromMilliseconds(updatedAt)
	configuration.ImportedFromYAML = imported != 0
	return configuration, nil
}

// Set stores the complete effective configuration and its audit event atomically.
func (repositories *RuntimeConfigurationStore) Set(ctx context.Context, configuration store.RuntimeConfiguration, audit store.AuditRecord) error {
	imported := 0
	if configuration.ImportedFromYAML {
		imported = 1
	}
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		_, err := transaction.ExecContext(ctx, `
INSERT INTO runtime_configuration(id, schema_version, config_json, updated_at_ms, updated_by, imported_from_yaml)
VALUES (1, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    schema_version = excluded.schema_version,
    config_json = excluded.config_json,
    updated_at_ms = excluded.updated_at_ms,
    updated_by = excluded.updated_by,
    imported_from_yaml = excluded.imported_from_yaml`,
			configuration.SchemaVersion,
			configuration.ConfigJSON,
			milliseconds(configuration.UpdatedAt),
			configuration.UpdatedBy,
			imported,
		)
		if err != nil {
			return fmt.Errorf("set runtime configuration: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// Get returns the last durable reconciliation result.
func (repositories *ReconciliationStore) Get(ctx context.Context) (store.ReconciliationState, error) {
	var state, detail string
	var checkedAt int64
	var desired, observed, missing, unknown int
	if err := repositories.database.QueryRowContext(ctx, "SELECT state, detail, checked_at_ms, desired_elements, observed_elements, missing_elements, unknown_elements FROM reconciliation_state WHERE id = 1").Scan(&state, &detail, &checkedAt, &desired, &observed, &missing, &unknown); err != nil {
		return store.ReconciliationState{}, fmt.Errorf("get reconciliation state: %w", err)
	}
	return store.ReconciliationState{State: state, Detail: detail, CheckedAt: timeFromMilliseconds(checkedAt), DesiredElements: desired, ObservedElements: observed, MissingElements: missing, UnknownElements: unknown}, nil
}

// Set replaces the current reconciliation result without deleting audit history.
func (repositories *ReconciliationStore) Set(ctx context.Context, state store.ReconciliationState) error {
	if strings.TrimSpace(state.State) == "" || len(state.State) > 64 || len(state.Detail) > 1024 {
		return store.ErrConflict
	}
	result, err := repositories.database.ExecContext(ctx, `
UPDATE reconciliation_state
SET state = ?, detail = ?, checked_at_ms = ?, desired_elements = ?, observed_elements = ?, missing_elements = ?, unknown_elements = ?
WHERE id = 1`, state.State, state.Detail, milliseconds(state.CheckedAt), state.DesiredElements, state.ObservedElements, state.MissingElements, state.UnknownElements)
	if err != nil {
		return fmt.Errorf("set reconciliation state: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count reconciliation update: %w", err)
	}
	if changed != 1 {
		return store.ErrNotFound
	}
	return nil
}

// Authorize records explicit approval for one exact typed firewall plan and an audit event atomically.
func (repositories *FirewallAuthorizationStore) Authorize(ctx context.Context, authorization store.FirewallAuthorization, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		_, err := transaction.ExecContext(ctx, `
INSERT INTO firewall_authorizations(plan_fingerprint, table_family, table_name, authorized_by, authorized_at_ms)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(plan_fingerprint) DO UPDATE SET
    authorized_by = excluded.authorized_by,
    authorized_at_ms = excluded.authorized_at_ms`,
			authorization.PlanFingerprint, authorization.TableFamily, authorization.TableName,
			authorization.AuthorizedBy, milliseconds(authorization.AuthorizedAt),
		)
		if err != nil {
			return fmt.Errorf("authorize firewall plan: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// IsAuthorized reports whether the exact plan fingerprint was explicitly approved.
func (repositories *FirewallAuthorizationStore) IsAuthorized(ctx context.Context, fingerprint string) (bool, error) {
	var exists int
	err := repositories.database.QueryRowContext(ctx, "SELECT 1 FROM firewall_authorizations WHERE plan_fingerprint = ?", fingerprint).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check firewall authorization: %w", err)
	}
	return true, nil
}

// Count returns the local account count.
func (repositories *UserStore) Count(ctx context.Context) (int, error) {
	var count int
	if err := repositories.database.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return count, nil
}

// CreateInitialAdmin creates the first account only when no local account exists in the same transaction.
func (repositories *UserStore) CreateInitialAdmin(ctx context.Context, user store.User, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		var count int
		if err := transaction.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&count); err != nil {
			return fmt.Errorf("count users for initial administrator: %w", err)
		}
		if count != 0 {
			return store.ErrConflict
		}
		_, err := transaction.ExecContext(ctx, `
INSERT INTO users(id, username, password_hash, role, enabled, created_at_ms, updated_at_ms)
VALUES (?, ?, ?, ?, ?, ?, ?)`, user.ID, user.Username, user.PasswordHash, user.Role, boolInteger(user.Enabled), milliseconds(user.CreatedAt), milliseconds(user.UpdatedAt))
		if err != nil {
			return classifyWriteError("create initial administrator", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// Create stores a password hash and audit event atomically.
func (repositories *UserStore) Create(ctx context.Context, user store.User, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		_, err := transaction.ExecContext(ctx, `
INSERT INTO users(id, username, password_hash, role, enabled, created_at_ms, updated_at_ms)
VALUES (?, ?, ?, ?, ?, ?, ?)`, user.ID, user.Username, user.PasswordHash, user.Role, boolInteger(user.Enabled), milliseconds(user.CreatedAt), milliseconds(user.UpdatedAt))
		if err != nil {
			return classifyWriteError("create user", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// FindByUsername returns one local account by its case-insensitive username.
func (repositories *UserStore) FindByUsername(ctx context.Context, username string) (store.User, error) {
	user, err := scanUser(repositories.database.QueryRowContext(ctx, userSelect+" WHERE username = ?", username))
	if errors.Is(err, sql.ErrNoRows) {
		return store.User{}, store.ErrNotFound
	}
	if err != nil {
		return store.User{}, fmt.Errorf("find user by username: %w", err)
	}
	return user, nil
}

// Get returns one local account by its durable ID.
func (repositories *UserStore) Get(ctx context.Context, id string) (store.User, error) {
	user, err := scanUser(repositories.database.QueryRowContext(ctx, userSelect+" WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return store.User{}, store.ErrNotFound
	}
	if err != nil {
		return store.User{}, fmt.Errorf("get user: %w", err)
	}
	return user, nil
}

// List returns local accounts without exposing their password hashes.
func (repositories *UserStore) List(ctx context.Context) ([]store.User, error) {
	rows, err := repositories.database.QueryContext(ctx, userSelect+" ORDER BY username")
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	users := make([]store.User, 0)
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		user.PasswordHash = ""
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate users: %w", err)
	}
	return users, nil
}

// DisableAndRevoke disables a user and revokes every browser session in one transaction.
func (repositories *UserStore) DisableAndRevoke(ctx context.Context, id string, at time.Time, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		result, err := transaction.ExecContext(ctx, "UPDATE users SET enabled = 0, updated_at_ms = ? WHERE id = ? AND enabled = 1", milliseconds(at), id)
		if err != nil {
			return fmt.Errorf("disable user: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count disabled users: %w", err)
		}
		if changed != 1 {
			return store.ErrConflict
		}
		if _, err := transaction.ExecContext(ctx, "UPDATE web_sessions SET revoked_at_ms = COALESCE(revoked_at_ms, ?) WHERE user_id = ?", milliseconds(at), id); err != nil {
			return fmt.Errorf("revoke disabled user sessions: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// SetPasswordAndRevoke replaces one password hash and invalidates existing browser sessions.
func (repositories *UserStore) SetPasswordAndRevoke(ctx context.Context, id, passwordHash string, at time.Time, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		result, err := transaction.ExecContext(ctx, "UPDATE users SET password_hash = ?, updated_at_ms = ? WHERE id = ?", passwordHash, milliseconds(at), id)
		if err != nil {
			return fmt.Errorf("update password hash: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count password updates: %w", err)
		}
		if changed != 1 {
			return store.ErrNotFound
		}
		if _, err := transaction.ExecContext(ctx, "UPDATE web_sessions SET revoked_at_ms = COALESCE(revoked_at_ms, ?) WHERE user_id = ?", milliseconds(at), id); err != nil {
			return fmt.Errorf("revoke password-reset sessions: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// Create persists a hashed session and login audit event atomically.
func (repositories *SessionStore) Create(ctx context.Context, session store.Session, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		_, err := transaction.ExecContext(ctx, `
INSERT INTO web_sessions(id, user_id, token_hash, csrf_hash, created_at_ms, last_seen_at_ms, expires_at_ms, user_agent, remote_addr)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, session.ID, session.UserID, session.TokenHash, session.CSRFHash, milliseconds(session.CreatedAt), milliseconds(session.LastSeenAt), milliseconds(session.ExpiresAt), nullableString(session.UserAgent), nullableString(session.RemoteAddr))
		if err != nil {
			return classifyWriteError("create session", err)
		}
		if _, err := transaction.ExecContext(ctx, "UPDATE users SET last_login_at_ms = ? WHERE id = ?", milliseconds(session.CreatedAt), session.UserID); err != nil {
			return fmt.Errorf("record user login: %w", err)
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// FindActiveByTokenHash resolves only an enabled user with an unrevoked, unexpired session.
func (repositories *SessionStore) FindActiveByTokenHash(ctx context.Context, tokenHash string, at time.Time) (store.SessionIdentity, error) {
	return repositories.findActive(ctx, "s.token_hash = ?", tokenHash, at)
}

// FindActiveByID resolves an active session for server-side CSRF validation.
func (repositories *SessionStore) FindActiveByID(ctx context.Context, id string, at time.Time) (store.SessionIdentity, error) {
	return repositories.findActive(ctx, "s.id = ?", id, at)
}

func (repositories *SessionStore) findActive(ctx context.Context, predicate string, value any, at time.Time) (store.SessionIdentity, error) {
	row := repositories.database.QueryRowContext(ctx, `
SELECT
    s.id, s.user_id, s.token_hash, s.csrf_hash, s.created_at_ms, s.last_seen_at_ms, s.expires_at_ms,
    s.revoked_at_ms, s.user_agent, s.remote_addr,
    u.id, u.username, u.password_hash, u.role, u.enabled, u.created_at_ms, u.updated_at_ms, u.last_login_at_ms
FROM web_sessions s
JOIN users u ON u.id = s.user_id
WHERE `+predicate+` AND s.revoked_at_ms IS NULL AND s.expires_at_ms > ? AND u.enabled = 1`, value, milliseconds(at))
	identity, err := scanSessionIdentity(row)
	if errors.Is(err, sql.ErrNoRows) {
		return store.SessionIdentity{}, store.ErrNotFound
	}
	if err != nil {
		return store.SessionIdentity{}, fmt.Errorf("find active session: %w", err)
	}
	return identity, nil
}

// Touch updates bounded session activity after successful authentication.
func (repositories *SessionStore) Touch(ctx context.Context, id string, at time.Time) error {
	_, err := repositories.database.ExecContext(ctx, "UPDATE web_sessions SET last_seen_at_ms = ? WHERE id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?", milliseconds(at), id, milliseconds(at))
	if err != nil {
		return fmt.Errorf("touch session: %w", err)
	}
	return nil
}

// Revoke invalidates one session and records the logout or administrative action.
func (repositories *SessionStore) Revoke(ctx context.Context, id string, at time.Time, audit store.AuditRecord) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		result, err := transaction.ExecContext(ctx, "UPDATE web_sessions SET revoked_at_ms = ? WHERE id = ? AND revoked_at_ms IS NULL", milliseconds(at), id)
		if err != nil {
			return fmt.Errorf("revoke session: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count revoked sessions: %w", err)
		}
		if changed != 1 {
			return store.ErrNotFound
		}
		return insertAudit(ctx, transaction, audit)
	})
}

// UpdateStore persists the single update-state row and append-only update history.
type UpdateStore struct{ database *sql.DB }

// GetState returns the single durable update-state row.
func (repositories *UpdateStore) GetState(ctx context.Context) (store.UpdateState, error) {
	var state store.UpdateState
	var lastCheck sql.NullInt64
	var updatedAt int64
	err := repositories.database.QueryRowContext(ctx, `
SELECT current_version, staged_version, staged_path, staged_sha256, state, last_check_at_ms, last_error, updated_at_ms
FROM update_state WHERE id = 1`).Scan(
		&state.CurrentVersion, &state.StagedVersion, &state.StagedPath, &state.StagedSHA256,
		&state.State, &lastCheck, &state.LastError, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return store.UpdateState{}, store.ErrNotFound
	}
	if err != nil {
		return store.UpdateState{}, fmt.Errorf("read update state: %w", err)
	}
	state.LastCheckAt = nullableTime(lastCheck)
	state.UpdatedAt = timeFromMilliseconds(updatedAt)
	return state, nil
}

// SetState replaces the single durable update-state row.
func (repositories *UpdateStore) SetState(ctx context.Context, state store.UpdateState) error {
	return setUpdateState(ctx, repositories.database, state)
}

// AppendHistory appends one immutable update-history record.
func (repositories *UpdateStore) AppendHistory(ctx context.Context, history store.UpdateHistory) error {
	return appendUpdateHistory(ctx, repositories.database, history)
}

// RecordResult atomically records one completed helper result: a single history
// row, a single audit record, and the updated state. It is idempotent: when a
// history row with the same ID already exists it records nothing and returns
// store.ErrConflict.
func (repositories *UpdateStore) RecordResult(ctx context.Context, history store.UpdateHistory, audit store.AuditRecord, state store.UpdateState) error {
	return withTransaction(ctx, repositories.database, func(transaction *sql.Tx) error {
		var existing int
		if err := transaction.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_history WHERE id = ?`, history.ID).Scan(&existing); err != nil {
			return fmt.Errorf("check update history: %w", err)
		}
		if existing > 0 {
			return store.ErrConflict
		}
		if err := appendUpdateHistory(ctx, transaction, history); err != nil {
			return err
		}
		if err := insertAudit(ctx, transaction, audit); err != nil {
			return err
		}
		return setUpdateState(ctx, transaction, state)
	})
}

// setUpdateState writes the single update-state row through the supplied executor.
func setUpdateState(ctx context.Context, executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, state store.UpdateState) error {
	updatedAt := state.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	_, err := executor.ExecContext(ctx, `
UPDATE update_state
SET current_version = ?, staged_version = ?, staged_path = ?, staged_sha256 = ?, state = ?, last_check_at_ms = ?, last_error = ?, updated_at_ms = ?
WHERE id = 1`,
		state.CurrentVersion, state.StagedVersion, state.StagedPath, state.StagedSHA256,
		state.State, milliseconds(state.LastCheckAt), state.LastError, updatedAt.UTC().UnixMilli(),
	)
	if err != nil {
		return classifyWriteError("set update state", err)
	}
	return nil
}

// appendUpdateHistory inserts one immutable update-history record through the supplied executor.
func appendUpdateHistory(ctx context.Context, executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, history store.UpdateHistory) error {
	_, err := executor.ExecContext(ctx, `
INSERT INTO update_history(id, from_version, to_version, state, actor, occurred_at_ms, detail)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		history.ID, history.FromVersion, history.ToVersion, history.State, history.Actor, milliseconds(history.OccurredAt), history.Detail,
	)
	if err != nil {
		return classifyWriteError("append update history", err)
	}
	return nil
}

// ListHistory returns bounded update history, newest first.
func (repositories *UpdateStore) ListHistory(ctx context.Context, limit int) ([]store.UpdateHistory, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := repositories.database.QueryContext(ctx, `
SELECT id, from_version, to_version, state, actor, occurred_at_ms, detail
FROM update_history ORDER BY occurred_at_ms DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list update history: %w", err)
	}
	defer rows.Close()
	history := make([]store.UpdateHistory, 0)
	for rows.Next() {
		var record store.UpdateHistory
		var occurredAt int64
		if err := rows.Scan(&record.ID, &record.FromVersion, &record.ToVersion, &record.State, &record.Actor, &occurredAt, &record.Detail); err != nil {
			return nil, fmt.Errorf("scan update history: %w", err)
		}
		record.OccurredAt = timeFromMilliseconds(occurredAt)
		history = append(history, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate update history: %w", err)
	}
	return history, nil
}

const banSelect = `
SELECT id, family, cidr, state, origin, reason_code, reason_text, source_id, vhost_scope,
       policy_version_id, created_by, created_at_ms, applied_at_ms, expires_at_ms, revoked_at_ms,
       updated_at_ms, nft_sync_error
FROM ban_entries`

const userSelect = `
SELECT id, username, password_hash, role, enabled, created_at_ms, updated_at_ms, last_login_at_ms
FROM users`

type rowScanner interface {
	Scan(...any) error
}

func scanBan(row rowScanner) (store.Ban, error) {
	var ban store.Ban
	var sourceID, vhostScope, policyVersionID, syncError sql.NullString
	var createdAt, updatedAt int64
	var appliedAt, expiresAt, revokedAt sql.NullInt64
	err := row.Scan(
		&ban.ID, &ban.Family, &ban.CIDR, &ban.State, &ban.Origin, &ban.ReasonCode, &ban.ReasonText,
		&sourceID, &vhostScope, &policyVersionID, &ban.CreatedBy, &createdAt, &appliedAt, &expiresAt, &revokedAt,
		&updatedAt, &syncError,
	)
	if err != nil {
		return store.Ban{}, err
	}
	ban.SourceID = sourceID.String
	ban.VHostScope = vhostScope.String
	ban.PolicyVersionID = policyVersionID.String
	ban.CreatedAt = timeFromMilliseconds(createdAt)
	ban.AppliedAt = nullableTime(appliedAt)
	ban.ExpiresAt = nullableTime(expiresAt)
	ban.RevokedAt = nullableTime(revokedAt)
	ban.UpdatedAt = timeFromMilliseconds(updatedAt)
	ban.NFTSyncError = syncError.String
	return ban, nil
}

func scanBans(rows *sql.Rows) ([]store.Ban, error) {
	bans := make([]store.Ban, 0)
	for rows.Next() {
		ban, err := scanBan(rows)
		if err != nil {
			return nil, fmt.Errorf("scan ban: %w", err)
		}
		bans = append(bans, ban)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate bans: %w", err)
	}
	return bans, nil
}

func scanUser(row rowScanner) (store.User, error) {
	var user store.User
	var enabled int
	var createdAt, updatedAt int64
	var lastLoginAt sql.NullInt64
	err := row.Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &enabled, &createdAt, &updatedAt, &lastLoginAt)
	if err != nil {
		return store.User{}, err
	}
	user.Enabled = enabled == 1
	user.CreatedAt = timeFromMilliseconds(createdAt)
	user.UpdatedAt = timeFromMilliseconds(updatedAt)
	user.LastLoginAt = nullableTime(lastLoginAt)
	return user, nil
}

func scanSessionIdentity(row rowScanner) (store.SessionIdentity, error) {
	var identity store.SessionIdentity
	var createdAt, lastSeenAt, expiresAt int64
	var revokedAt sql.NullInt64
	var userAgent, remoteAddr sql.NullString
	var enabled int
	var userCreatedAt, userUpdatedAt int64
	var userLastLoginAt sql.NullInt64
	err := row.Scan(
		&identity.Session.ID, &identity.Session.UserID, &identity.Session.TokenHash, &identity.Session.CSRFHash, &createdAt, &lastSeenAt, &expiresAt,
		&revokedAt, &userAgent, &remoteAddr,
		&identity.User.ID, &identity.User.Username, &identity.User.PasswordHash, &identity.User.Role, &enabled,
		&userCreatedAt, &userUpdatedAt, &userLastLoginAt,
	)
	if err != nil {
		return store.SessionIdentity{}, err
	}
	identity.Session.CreatedAt = timeFromMilliseconds(createdAt)
	identity.Session.LastSeenAt = timeFromMilliseconds(lastSeenAt)
	identity.Session.ExpiresAt = timeFromMilliseconds(expiresAt)
	identity.Session.RevokedAt = nullableTime(revokedAt)
	identity.Session.UserAgent = userAgent.String
	identity.Session.RemoteAddr = remoteAddr.String
	identity.User.Enabled = enabled == 1
	identity.User.CreatedAt = timeFromMilliseconds(userCreatedAt)
	identity.User.UpdatedAt = timeFromMilliseconds(userUpdatedAt)
	identity.User.LastLoginAt = nullableTime(userLastLoginAt)
	return identity, nil
}

func insertAudit(ctx context.Context, executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, audit store.AuditRecord) error {
	_, err := executor.ExecContext(ctx, `
INSERT INTO audit_log(
    id, occurred_at_ms, actor, actor_uid, actor_user_id, operation, target_type, target_id,
    reason, before_json, after_json, request_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		audit.ID, milliseconds(audit.OccurredAt), audit.Actor, audit.ActorUID, nullableString(audit.ActorUserID),
		audit.Operation, audit.TargetType, nullableString(audit.TargetID), nullableString(audit.Reason),
		nullableString(audit.BeforeJSON), nullableString(audit.AfterJSON), nullableString(audit.RequestID),
	)
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}

func withTransaction(ctx context.Context, database *sql.DB, operation func(*sql.Tx) error) error {
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin control-plane transaction: %w", err)
	}
	defer transaction.Rollback()
	if err := operation(transaction); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit control-plane transaction: %w", err)
	}
	return nil
}

func classifyWriteError(operation string, err error) error {
	if strings.Contains(strings.ToLower(err.Error()), "constraint") || strings.Contains(strings.ToLower(err.Error()), "unique") {
		return fmt.Errorf("%s: %w", operation, store.ErrConflict)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func milliseconds(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC().UnixMilli()
}

func timeFromMilliseconds(value int64) time.Time {
	return time.UnixMilli(value).UTC()
}

func nullableTime(value sql.NullInt64) time.Time {
	if !value.Valid {
		return time.Time{}
	}
	return timeFromMilliseconds(value.Int64)
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func defaultMode(value string) string {
	if value == store.ModeManual || value == store.ModeEnforce {
		return value
	}
	return store.ModeObserve
}

func defaultDecisionResult(value string) string {
	if value == "applied" || value == "failed" || value == "skipped" {
		return value
	}
	return "not_attempted"
}

func defaultEligibilityResult(value string) string {
	switch value {
	case "eligible", "ineligible", "protected", "allowlisted", "duplicate", "cooldown", "capacity", "degraded":
		return value
	default:
		return "not_evaluated"
	}
}

func millisecondsDuration(value time.Duration) any {
	if value <= 0 {
		return nil
	}
	return value.Milliseconds()
}

func boolInteger(value bool) int {
	if value {
		return 1
	}
	return 0
}
