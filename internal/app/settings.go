package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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

// AISettingsView is the transport-safe AI configuration view. The API key is
// never returned; APIKeySet reports whether a key is stored.
type AISettingsView struct {
	Enabled        bool   `json:"enabled"`
	BaseURL        string `json:"base_url"`
	Model          string `json:"model"`
	APIKeySet      bool   `json:"api_key_set"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
	MaxTokens      int    `json:"max_tokens"`
	TriggerScore   int    `json:"trigger_score"`
}

// RuntimeSettingsView is the desired operator-managed configuration view.
type RuntimeSettingsView struct {
	NFTablesEnabled bool                  `json:"nftables_enabled"`
	NFTablesSource  string                `json:"nftables_source"`
	Ingestion       IngestionSettingsView `json:"ingestion"`
	Sources         []SourceSettingsView  `json:"sources"`
	AI              AISettingsView        `json:"ai"`
	Policy          PolicySettingsView    `json:"policy"`
	UpdatedAt       *time.Time            `json:"updated_at,omitempty"`
	UpdatedBy       string                `json:"updated_by,omitempty"`
	RestartRequired bool                  `json:"restart_required"`
}

// AISettingsUpdate replaces the operator-managed AI settings. An empty APIKey
// keeps the stored key; ClearAPIKey removes it.
type AISettingsUpdate struct {
	Enabled        bool
	BaseURL        string
	Model          string
	APIKey         string
	ClearAPIKey    bool
	TimeoutSeconds int64
	MaxTokens      int
	TriggerScore   int
}

// RuntimeSettingsUpdate is the transport-safe request to replace operator-managed settings.
type RuntimeSettingsUpdate struct {
	NFTablesEnabled bool
	Ingestion       IngestionSettingsView
	Sources         []SourceSettingsView
	AI              AISettingsUpdate
	// Policy replaces the detection policy and mitigation bounds when non-nil.
	// A nil value preserves the stored policy for backward-compatible clients.
	Policy *PolicySettingsUpdate
}

// RuntimeSettings returns the authoritative SQLite configuration and whether a
// restart is required to apply it in the running daemon.
func (daemon *Daemon) RuntimeSettings(ctx context.Context) (RuntimeSettingsView, error) {
	record, desired, err := daemon.storedConfiguration(ctx)
	if err != nil {
		return RuntimeSettingsView{}, err
	}
	policyDocument, policySource := daemon.policyDocumentForSettings(desired)
	view := RuntimeSettingsView{
		NFTablesEnabled: desired.NFTables.Enabled,
		NFTablesSource:  "sqlite",
		Ingestion: IngestionSettingsView{
			QueueCapacity:  desired.Ingestion.QueueCapacity,
			MaxRecordBytes: desired.Ingestion.MaxRecordBytes,
			PollIntervalMS: desired.Ingestion.PollInterval.Milliseconds(),
			RecentEvents:   desired.Ingestion.RecentEvents,
		},
		Sources:         make([]SourceSettingsView, 0, len(desired.Sources)),
		AI: AISettingsView{
			Enabled:        desired.AI.Enabled,
			BaseURL:        desired.AI.BaseURL,
			Model:          desired.AI.Model,
			APIKeySet:      desired.AI.APIKey != "",
			TimeoutSeconds: int64(desired.AI.Timeout.Seconds()),
			MaxTokens:      desired.AI.MaxTokens,
			TriggerScore:   desired.AI.TriggerScore,
		},
		Policy:          policySettingsView(policyDocument, desired.Policy, policySource),
		RestartRequired: !configurationEquivalentForApply(desired, daemon.appliedConfiguration),
	}
	if !record.UpdatedAt.IsZero() {
		updatedAt := record.UpdatedAt
		view.UpdatedAt = &updatedAt
		view.UpdatedBy = record.UpdatedBy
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

// UpdateRuntimeSettings validates and persists the complete effective
// configuration in SQLite and records an audit event. The running daemon keeps
// its startup configuration until it is restarted.
func (daemon *Daemon) UpdateRuntimeSettings(ctx context.Context, update RuntimeSettingsUpdate, actor mitigation.Actor, requestID string) (RuntimeSettingsView, error) {
	if strings.TrimSpace(actor.ID) == "" || len(actor.ID) > 256 {
		return RuntimeSettingsView{}, errors.New("authenticated actor is invalid")
	}
	now := time.Now().UTC()
	previousRecord, previousConfiguration, err := daemon.storedConfiguration(ctx)
	if err != nil {
		return RuntimeSettingsView{}, err
	}
	desired := previousConfiguration
	desired.NFTables.Enabled = update.NFTablesEnabled
	desired.Ingestion = config.IngestionConfig{
		QueueCapacity:  update.Ingestion.QueueCapacity,
		MaxRecordBytes: update.Ingestion.MaxRecordBytes,
		PollInterval:   time.Duration(update.Ingestion.PollIntervalMS) * time.Millisecond,
		RecentEvents:   update.Ingestion.RecentEvents,
	}
	desired.Sources = make([]config.SourceConfig, 0, len(update.Sources))
	for _, source := range update.Sources {
		desired.Sources = append(desired.Sources, config.SourceConfig{
			ID:           source.ID,
			Type:         "file",
			Path:         source.Path,
			Format:       "nginx_guard_json",
			Topology:     source.Topology,
			Enabled:      source.Enabled,
			DefaultVHost: source.DefaultVHost,
		})
	}
	desired.AI = config.AIConfig{
		Enabled:      update.AI.Enabled,
		BaseURL:      strings.TrimSpace(update.AI.BaseURL),
		APIKey:       previousConfiguration.AI.APIKey,
		Model:        strings.TrimSpace(update.AI.Model),
		Timeout:      time.Duration(update.AI.TimeoutSeconds) * time.Second,
		MaxTokens:    update.AI.MaxTokens,
		TriggerScore: update.AI.TriggerScore,
	}
	if update.AI.TimeoutSeconds == 0 {
		desired.AI.Timeout = config.DefaultAITimeout
	}
	if update.AI.MaxTokens == 0 {
		desired.AI.MaxTokens = config.DefaultAIMaxTokens
	}
	if update.AI.TriggerScore == 0 {
		desired.AI.TriggerScore = config.DefaultAITriggerScore
	}
	if update.AI.ClearAPIKey {
		desired.AI.APIKey = ""
	} else if key := strings.TrimSpace(update.AI.APIKey); key != "" {
		desired.AI.APIKey = key
	}
	if update.Policy != nil {
		policyDocument, _ := daemon.policyDocumentForSettings(previousConfiguration)
		applyPolicySettingsUpdate(&desired, policyDocument, *update.Policy)
	}
	if err := desired.Validate(); err != nil {
		return RuntimeSettingsView{}, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	}
	encoded, err := config.MarshalStorage(desired)
	if err != nil {
		return RuntimeSettingsView{}, err
	}
	if len(encoded) > config.MaxStoredConfigurationBytes {
		return RuntimeSettingsView{}, fmt.Errorf("%w: configuration exceeds %d bytes", ErrInvalidSettings, config.MaxStoredConfigurationBytes)
	}
	record := store.RuntimeConfiguration{
		SchemaVersion:    config.CurrentVersion,
		ConfigJSON:       string(encoded),
		UpdatedAt:        now,
		UpdatedBy:        actor.ID,
		ImportedFromYAML: previousRecord.ImportedFromYAML,
	}
	audit := store.AuditRecord{
		ID:          uuid.NewString(),
		OccurredAt:  now,
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   "settings.update",
		TargetType:  "runtime_configuration",
		TargetID:    "effective",
		Reason:      "operator updated stored configuration",
		BeforeJSON:  daemon.settingsAuditJSON(previousConfiguration),
		AfterJSON:   daemon.settingsAuditJSON(desired),
		RequestID:   requestID,
	}
	if err := daemon.repositories.Configuration.Set(ctx, record, audit); err != nil {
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

func (daemon *Daemon) storedConfiguration(ctx context.Context) (store.RuntimeConfiguration, config.Config, error) {
	record, err := daemon.repositories.Configuration.Get(ctx)
	if errors.Is(err, store.ErrNotFound) {
		daemon.mu.RLock()
		applied := daemon.configuration
		daemon.mu.RUnlock()
		return store.RuntimeConfiguration{}, applied, nil
	}
	if err != nil {
		return store.RuntimeConfiguration{}, config.Config{}, err
	}
	stored, err := config.UnmarshalStorage([]byte(record.ConfigJSON))
	if err != nil {
		return store.RuntimeConfiguration{}, config.Config{}, err
	}
	return record, stored, nil
}

func configurationEquivalentForApply(left, right config.Config) bool {
	left.Runtime.Mode, right.Runtime.Mode = "", ""
	return reflect.DeepEqual(left, right)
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

func (daemon *Daemon) settingsAuditJSON(configuration config.Config) string {
	policyDocument, policySource := daemon.policyDocumentForSettings(configuration)
	payload := struct {
		NFTablesEnabled bool                  `json:"nftables_enabled"`
		Ingestion       IngestionSettingsView `json:"ingestion"`
		Sources         []SourceSettingsView  `json:"sources"`
		AI              AISettingsView        `json:"ai"`
		Policy          PolicySettingsView    `json:"policy"`
	}{
		NFTablesEnabled: configuration.NFTables.Enabled,
		Ingestion: IngestionSettingsView{
			QueueCapacity:  configuration.Ingestion.QueueCapacity,
			MaxRecordBytes: configuration.Ingestion.MaxRecordBytes,
			PollIntervalMS: configuration.Ingestion.PollInterval.Milliseconds(),
			RecentEvents:   configuration.Ingestion.RecentEvents,
		},
		Sources: make([]SourceSettingsView, 0, len(configuration.Sources)),
		AI: AISettingsView{
			Enabled:        configuration.AI.Enabled,
			BaseURL:        configuration.AI.BaseURL,
			Model:          configuration.AI.Model,
			APIKeySet:      configuration.AI.APIKey != "",
			TimeoutSeconds: int64(configuration.AI.Timeout.Seconds()),
			MaxTokens:      configuration.AI.MaxTokens,
			TriggerScore:   configuration.AI.TriggerScore,
		},
		Policy: policySettingsView(policyDocument, configuration.Policy, policySource),
	}
	for _, source := range configuration.Sources {
		payload.Sources = append(payload.Sources, SourceSettingsView{
			ID:           source.ID,
			Path:         source.Path,
			Enabled:      source.Enabled,
			Topology:     source.Topology,
			DefaultVHost: source.DefaultVHost,
		})
	}
	encoded, err := json.Marshal(payload)
	if err != nil || len(encoded) > maxSettingsAuditBytes {
		fallback, _ := json.Marshal(struct {
			NFTablesEnabled bool `json:"nftables_enabled"`
			QueueCapacity   int  `json:"queue_capacity"`
			Sources         int  `json:"sources"`
			Truncated       bool `json:"truncated"`
		}{
			NFTablesEnabled: configuration.NFTables.Enabled,
			QueueCapacity:   configuration.Ingestion.QueueCapacity,
			Sources:         len(configuration.Sources),
			Truncated:       true,
		})
		return string(fallback)
	}
	return string(encoded)
}
