package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

const (
	// restartDelay lets the control response flush before the daemon exits.
	restartDelay = 500 * time.Millisecond
	// maxSettingsAuditBytes bounds the before/after audit payload.
	maxSettingsAuditBytes = 8 << 10
)

// ErrInvalidSettings indicates the requested runtime settings failed configuration validation.
var ErrInvalidSettings = errors.New("runtime settings are invalid")

// ErrRestartConfirmationRequired indicates the restart request lacked explicit confirmation.
var ErrRestartConfirmationRequired = errors.New("explicit restart confirmation is required")

// ErrRestartUnavailable indicates the daemon cannot restart itself in this process.
var ErrRestartUnavailable = errors.New("daemon restart is not available")

// IngestionSettingsView is the transport-safe ingestion configuration view.
type IngestionSettingsView struct {
	QueueCapacity  int   `json:"queue_capacity"`
	MaxRecordBytes int   `json:"max_record_bytes"`
	PollIntervalMS int64 `json:"poll_interval_ms"`
	RecentEvents   int   `json:"recent_events"`
}

// SourceSettingsView is the transport-safe source configuration view.
type SourceSettingsView struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	Enabled      bool   `json:"enabled"`
	Topology     string `json:"topology"`
	DefaultVHost string `json:"default_vhost,omitempty"`
}

// RuntimeSettingsView is the desired operator-managed configuration view.
type RuntimeSettingsView struct {
	NFTablesEnabled bool                  `json:"nftables_enabled"`
	NFTablesSource  string                `json:"nftables_source"`
	Ingestion       IngestionSettingsView `json:"ingestion"`
	Sources         []SourceSettingsView  `json:"sources"`
	UpdatedAt       *time.Time            `json:"updated_at,omitempty"`
	UpdatedBy       string                `json:"updated_by,omitempty"`
	RestartRequired bool                  `json:"restart_required"`
}

// RuntimeSettingsUpdate is the transport-safe request to replace operator-managed settings.
type RuntimeSettingsUpdate struct {
	NFTablesEnabled bool
	Ingestion       IngestionSettingsView
	Sources         []SourceSettingsView
}

// RuntimeSettings returns the desired configuration (the YAML base with the
// persisted overrides applied) and whether a restart is required to apply it.
func (daemon *Daemon) RuntimeSettings(ctx context.Context) (RuntimeSettingsView, error) {
	settings, err := daemon.repositories.Settings.Get(ctx)
	if err != nil {
		return RuntimeSettingsView{}, err
	}
	desired, err := applyRuntimeSettings(daemon.baseConfiguration, settings)
	if err != nil {
		return RuntimeSettingsView{}, err
	}
	view := RuntimeSettingsView{
		NFTablesEnabled: desired.NFTables.Enabled,
		NFTablesSource:  "yaml",
		Ingestion: IngestionSettingsView{
			QueueCapacity:  desired.Ingestion.QueueCapacity,
			MaxRecordBytes: desired.Ingestion.MaxRecordBytes,
			PollIntervalMS: desired.Ingestion.PollInterval.Milliseconds(),
			RecentEvents:   desired.Ingestion.RecentEvents,
		},
		Sources:         make([]SourceSettingsView, 0, len(desired.Sources)),
		RestartRequired: !runtimeSettingsEqual(settings, daemon.appliedSettings),
	}
	if settings.NFTablesEnabled != nil {
		view.NFTablesSource = "webui"
	}
	if !settings.UpdatedAt.IsZero() {
		updatedAt := settings.UpdatedAt
		view.UpdatedAt = &updatedAt
		view.UpdatedBy = settings.UpdatedBy
	}
	for _, source := range desired.Sources {
		view.Sources = append(view.Sources, SourceSettingsView{
			ID:           source.ID,
			Path:         source.Path,
			Enabled:      source.Enabled,
			Topology:     source.Topology,
			DefaultVHost: source.DefaultVHost,
		})
	}
	return view, nil
}

// UpdateRuntimeSettings validates and persists operator-managed overrides and records an audit event.
// The running daemon keeps its startup configuration until it is restarted.
func (daemon *Daemon) UpdateRuntimeSettings(ctx context.Context, update RuntimeSettingsUpdate, actor mitigation.Actor, requestID string) (RuntimeSettingsView, error) {
	if strings.TrimSpace(actor.ID) == "" || len(actor.ID) > 256 {
		return RuntimeSettingsView{}, errors.New("authenticated actor is invalid")
	}
	now := time.Now().UTC()
	settings := store.RuntimeSettings{
		NFTablesEnabled: boolPointer(update.NFTablesEnabled),
		QueueCapacity:   intPointer(update.Ingestion.QueueCapacity),
		MaxRecordBytes:  intPointer(update.Ingestion.MaxRecordBytes),
		PollInterval:    durationPointer(time.Duration(update.Ingestion.PollIntervalMS) * time.Millisecond),
		RecentEvents:    intPointer(update.Ingestion.RecentEvents),
		Sources:         make([]store.SourceOverride, 0, len(update.Sources)),
		UpdatedAt:       now,
		UpdatedBy:       actor.ID,
	}
	for _, source := range update.Sources {
		settings.Sources = append(settings.Sources, store.SourceOverride{
			ID:           source.ID,
			Path:         source.Path,
			Topology:     source.Topology,
			Enabled:      source.Enabled,
			DefaultVHost: source.DefaultVHost,
		})
	}
	if _, err := daemon.baseConfiguration.ApplyOverrides(overridesFromSettings(settings)); err != nil {
		return RuntimeSettingsView{}, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	}
	previous, err := daemon.repositories.Settings.Get(ctx)
	if err != nil {
		return RuntimeSettingsView{}, err
	}
	audit := store.AuditRecord{
		ID:          uuid.NewString(),
		OccurredAt:  now,
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   "settings.update",
		TargetType:  "runtime_settings",
		TargetID:    "effective",
		Reason:      "operator updated runtime settings",
		BeforeJSON:  settingsAuditJSON(previous),
		AfterJSON:   settingsAuditJSON(settings),
		RequestID:   requestID,
	}
	if err := daemon.repositories.Settings.Set(ctx, settings, audit); err != nil {
		return RuntimeSettingsView{}, err
	}
	daemon.logger.Debug("runtime_settings_updated",
		"actor", actor.ID,
		"nftables_enabled", update.NFTablesEnabled,
		"sources", len(update.Sources),
	)
	return daemon.RuntimeSettings(ctx)
}

// RequestRestart records an audited restart request and asks the process to exit
// so the service manager restarts it. It never changes firewall state.
func (daemon *Daemon) RequestRestart(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) error {
	if strings.TrimSpace(actor.ID) == "" || len(actor.ID) > 256 {
		return errors.New("authenticated actor is invalid")
	}
	if !confirm {
		return ErrRestartConfirmationRequired
	}
	daemon.mu.RLock()
	restart := daemon.restartFunc
	daemon.mu.RUnlock()
	if restart == nil {
		return ErrRestartUnavailable
	}
	now := time.Now().UTC()
	audit := store.AuditRecord{
		ID:          uuid.NewString(),
		OccurredAt:  now,
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   "system.restart",
		TargetType:  "service",
		TargetID:    "nginx-guardd",
		Reason:      "operator requested a daemon restart",
		RequestID:   requestID,
	}
	if err := daemon.repositories.Audit.Record(ctx, audit); err != nil {
		return err
	}
	daemon.logger.Debug("daemon_restart_requested", "actor", actor.ID)
	go func() {
		time.Sleep(restartDelay)
		restart()
	}()
	return nil
}

// SetRestartFunc registers the process shutdown hook used by an authorized restart request.
func (daemon *Daemon) SetRestartFunc(restart func()) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	daemon.restartFunc = restart
}

func applyRuntimeSettings(configuration config.Config, settings store.RuntimeSettings) (config.Config, error) {
	return configuration.ApplyOverrides(overridesFromSettings(settings))
}

func overridesFromSettings(settings store.RuntimeSettings) config.Overrides {
	overrides := config.Overrides{
		NFTablesEnabled: settings.NFTablesEnabled,
		QueueCapacity:   settings.QueueCapacity,
		MaxRecordBytes:  settings.MaxRecordBytes,
		PollInterval:    settings.PollInterval,
		RecentEvents:    settings.RecentEvents,
	}
	if settings.Sources != nil {
		overrides.Sources = make([]config.SourceConfig, 0, len(settings.Sources))
		for _, source := range settings.Sources {
			overrides.Sources = append(overrides.Sources, config.SourceConfig{
				ID:           source.ID,
				Type:         "file",
				Path:         source.Path,
				Format:       "nginx_guard_json",
				Topology:     source.Topology,
				Enabled:      source.Enabled,
				DefaultVHost: source.DefaultVHost,
			})
		}
	}
	return overrides
}

func settingsAuditJSON(settings store.RuntimeSettings) string {
	payload := struct {
		NFTablesEnabled *bool                  `json:"nftables_enabled,omitempty"`
		QueueCapacity   *int                   `json:"queue_capacity,omitempty"`
		MaxRecordBytes  *int                   `json:"max_record_bytes,omitempty"`
		PollIntervalMS  *int64                 `json:"poll_interval_ms,omitempty"`
		RecentEvents    *int                   `json:"recent_events,omitempty"`
		Sources         []store.SourceOverride `json:"sources,omitempty"`
	}{
		NFTablesEnabled: settings.NFTablesEnabled,
		QueueCapacity:   settings.QueueCapacity,
		MaxRecordBytes:  settings.MaxRecordBytes,
		RecentEvents:    settings.RecentEvents,
		Sources:         settings.Sources,
	}
	if settings.PollInterval != nil {
		value := settings.PollInterval.Milliseconds()
		payload.PollIntervalMS = &value
	}
	encoded, err := json.Marshal(payload)
	if err != nil || len(encoded) > maxSettingsAuditBytes {
		return "{}"
	}
	return string(encoded)
}

func runtimeSettingsEqual(left, right store.RuntimeSettings) bool {
	if !boolPointerEqual(left.NFTablesEnabled, right.NFTablesEnabled) {
		return false
	}
	if !intPointerEqual(left.QueueCapacity, right.QueueCapacity) {
		return false
	}
	if !intPointerEqual(left.MaxRecordBytes, right.MaxRecordBytes) {
		return false
	}
	if !durationPointerEqual(left.PollInterval, right.PollInterval) {
		return false
	}
	if !intPointerEqual(left.RecentEvents, right.RecentEvents) {
		return false
	}
	if len(left.Sources) != len(right.Sources) {
		return false
	}
	for index := range left.Sources {
		if left.Sources[index] != right.Sources[index] {
			return false
		}
	}
	return true
}

func boolPointerEqual(left, right *bool) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func intPointerEqual(left, right *int) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func durationPointerEqual(left, right *time.Duration) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func boolPointer(value bool) *bool {
	return &value
}

func intPointer(value int) *int {
	return &value
}

func durationPointer(value time.Duration) *time.Duration {
	return &value
}
