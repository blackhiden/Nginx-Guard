// Package app composes daemon lifecycle and read-only application services.
package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/auth"
	"github.com/nginx-guard/nginx-guard/internal/build"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/detect"
	"github.com/nginx-guard/nginx-guard/internal/event"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	firenftables "github.com/nginx-guard/nginx-guard/internal/firewall/nftables"
	"github.com/nginx-guard/nginx-guard/internal/logging"
	"github.com/nginx-guard/nginx-guard/internal/metrics"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/pipeline"
	"github.com/nginx-guard/nginx-guard/internal/policy"
	"github.com/nginx-guard/nginx-guard/internal/source"
	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
	store "github.com/nginx-guard/nginx-guard/internal/store"
	sqlitestore "github.com/nginx-guard/nginx-guard/internal/store/sqlite"
	"github.com/nginx-guard/nginx-guard/internal/threatintel"
)

// Daemon owns daemon-local dependencies and read-only foundation services.
type Daemon struct {
	configuration        config.Config
	appliedConfiguration config.Config
	logger               *slog.Logger
	database             *sql.DB
	repositories         *sqlitestore.Repositories
	authentication       *auth.Service
	mitigation           *mitigation.Service
	policySnapshotID     string
	policySource         string
	recoveryError        string
	startedAt            time.Time
	queue                *pipeline.Queue
	events               *event.Buffer
	evaluator            *policy.Evaluator
	threatIntel          *threatintel.Store
	decisions            *policy.Buffer
	decisionWrites       chan policy.Decision
	aiAdviceQueue        chan policy.Decision
	aiAdviceLast         map[string]time.Time
	automaticQueue       chan automaticWork
	automaticBatch       int
	firewallPlan         firewall.Plan
	firewall             firewall.Inspector
	provisioner          firewall.FoundationCreator
	disabler             firewall.FoundationDisabler
	firewallOn           bool
	reconciliation       ReconciliationStatus
	updateService        *UpdateService
	restartFunc          func()

	mu             sync.RWMutex
	modeMu         sync.RWMutex
	sources        map[string]source.Health
	sourceCounters map[string]sourceCounters
	metricCounters metricCounters
	started        bool
	cancel         context.CancelFunc
	workers        sync.WaitGroup
}

type automaticWork struct {
	Decision policy.Decision
}

type sourceCounters struct {
	eventsTotal          uint64
	decisionsTotal       uint64
	recommendationsTotal uint64
	invalidByCode        map[string]uint64
	lastEventAt          time.Time
}

type metricCounters struct {
	invalidEvents           map[metrics.InvalidEventLabel]uint64
	detectionSignals        map[string]uint64
	decisions               map[metrics.DecisionLabel]uint64
	automaticOutcomes       map[string]uint64
	firewallOperations      map[metrics.FirewallOperationLabel]uint64
	firewallReconcileErrors uint64
}

const maxEventSnapshot = 500

// New opens daemon-owned dependencies and runs migrations before serving requests.
// It builds a structured logger from the effective SQLite runtime log level.
func New(ctx context.Context, configuration config.Config) (*Daemon, error) {
	return openDaemon(ctx, configuration, nil)
}

// NewWithLogger is New with an explicit structured logger for daemon diagnostics.
func NewWithLogger(ctx context.Context, configuration config.Config, logger *slog.Logger) (*Daemon, error) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return openDaemon(ctx, configuration, logger)
}

func openDaemon(ctx context.Context, bootstrap config.Config, logger *slog.Logger) (*Daemon, error) {
	database, err := sqlitestore.Open(ctx, bootstrap.Runtime.Database)
	if err != nil {
		return nil, err
	}
	repositories := sqlitestore.NewRepositories(database)
	configuration, record, imported, err := loadRuntimeConfiguration(ctx, repositories, bootstrap)
	if err != nil {
		database.Close()
		return nil, err
	}
	if logger == nil {
		level := strings.TrimSpace(configuration.Runtime.LogLevel)
		if level == "" {
			level = "info"
		}
		logger, err = logging.New(level, os.Stderr)
		if err != nil {
			database.Close()
			return nil, err
		}
	}
	if imported {
		logger.Info("configuration_imported_from_yaml",
			slog.Uint64("schema_version", uint64(record.SchemaVersion)),
			slog.String("updated_by", record.UpdatedBy),
		)
	}
	appliedConfiguration := configuration
	firewallPlan, err := buildFirewallPlan(configuration)
	if err != nil {
		database.Close()
		return nil, fmt.Errorf("build firewall plan: %w", err)
	}
	logger.Debug("firewall_plan_built", firewallPlanLogArgs(firewallPlan)...)

	document, policySource, err := loadPolicy(configuration.Policy)
	if err != nil {
		database.Close()
		return nil, err
	}
	threatIntel, err := threatintel.New(threatintel.Config{
		Enabled:        configuration.ThreatIntel.Enabled,
		Path:           configuration.ThreatIntel.Path,
		MaxIndicators:  configuration.ThreatIntel.MaxIndicators,
		MaxRecordBytes: configuration.ThreatIntel.MaxRecordBytes,
	}, time.Now)
	if err != nil {
		database.Close()
		return nil, fmt.Errorf("create threat-intelligence store: %w", err)
	}
	evaluator, err := policy.NewEvaluator(document)
	if err != nil {
		database.Close()
		return nil, fmt.Errorf("create policy evaluator: %w", err)
	}

	updateService, err := buildUpdateService(configuration.Update, repositories.Update, repositories.Audit)
	if err != nil {
		database.Close()
		return nil, err
	}
	operatingMode, err := repositories.Mode.Get(ctx)
	if err != nil {
		database.Close()
		return nil, err
	}
	configuration.Runtime.Mode = operatingMode.Mode
	policySnapshot, err := persistPolicySnapshot(ctx, repositories.Policies, document)
	if err != nil {
		database.Close()
		return nil, err
	}
	authentication, err := auth.NewService(repositories.Users, repositories.Sessions, repositories.Audit)
	if err != nil {
		database.Close()
		return nil, err
	}
	protectedPrefixes, err := parsePrefixes(configuration.Network.ProtectedCIDRs)
	if err != nil {
		database.Close()
		return nil, err
	}
	trustedPrefixes, err := parsePrefixes(configuration.Network.TrustedProxies)
	if err != nil {
		database.Close()
		return nil, err
	}
	adapter := firenftables.NewAdapter()
	mitigationService, err := mitigation.NewService(mitigation.Config{
		MinimumDuration:      manualMinimumDuration(configuration.Policy),
		MaximumDuration:      manualMaximumDuration(configuration.Policy),
		MaximumActiveBans:    manualMaximumActiveBans(configuration.Policy),
		ProtectedPrefixes:    protectedPrefixes,
		TrustedProxyPrefixes: trustedPrefixes,
		EnabledDirectSources: eligibleDirectSources(configuration.Sources),
		Cooldown:             configuration.Policy.Cooldown,
	}, repositories.Bans, repositories.Allows, repositories.Firewalls, adapter, firewallPlan)
	if err != nil {
		database.Close()
		return nil, err
	}

	decisionCapacity := configuration.Policy.RecentDecisions
	if decisionCapacity <= 0 {
		decisionCapacity = 512
	}
	automaticQueueCapacity := configuration.Policy.AutomaticQueueCapacity
	if automaticQueueCapacity <= 0 {
		automaticQueueCapacity = 256
	}
	automaticBatch := configuration.Policy.AutomaticBatchSize
	if automaticBatch <= 0 {
		automaticBatch = 32
	}
	daemon := &Daemon{
		configuration:        configuration,
		appliedConfiguration: appliedConfiguration,
		logger:               logger,
		database:             database,
		repositories:         repositories,
		authentication:       authentication,
		mitigation:           mitigationService,
		policySnapshotID:     policySnapshot.ID,
		policySource:         policySource,
		startedAt:            time.Now().UTC(),
		queue:                pipeline.NewQueue(configuration.Ingestion.QueueCapacity),
		events:               event.NewBuffer(configuration.Ingestion.RecentEvents),
		evaluator:            evaluator,
		threatIntel:          threatIntel,
		decisions:            policy.NewBuffer(decisionCapacity),
		decisionWrites:       make(chan policy.Decision, decisionCapacity),
		aiAdviceQueue:        make(chan policy.Decision, aiAdviceQueueCapacity),
		aiAdviceLast:         make(map[string]time.Time),
		automaticQueue:       make(chan automaticWork, automaticQueueCapacity),
		automaticBatch:       automaticBatch,
		firewallPlan:         firewallPlan,
		firewallOn:           configuration.NFTables.Enabled,
		updateService:        updateService,
		sources:              initialSourceHealth(configuration.Sources),
		sourceCounters:       initialSourceCounters(configuration.Sources),
		metricCounters:       initialMetricCounters(),
	}
	if err := daemon.updateService.Recover(ctx); err != nil {
		logger.Debug("update_recovery_failed", slog.String("error", err.Error()))
	}
	if configuration.ThreatIntel.Enabled {
		_ = daemon.threatIntel.Reload()
	}
	if configuration.NFTables.Enabled {
		daemon.firewall = adapter
		daemon.provisioner = adapter
		daemon.disabler = adapter
		if err := daemon.mitigation.Recover(ctx, mitigation.Actor{ID: "daemon"}); err != nil {
			daemon.setRecoveryError(err)
			logger.Debug("firewall_recovery_failed", slog.String("error", err.Error()))
		}
	}
	if _, err := daemon.Reconcile(ctx); err != nil {
		daemon.setRecoveryError(err)
		logger.Debug("firewall_reconcile_initial_failed", slog.String("error", err.Error()))
	}
	logger.Debug("daemon_initialized",
		slog.String("mode", configuration.Runtime.Mode),
		slog.String("database", configuration.Runtime.Database),
		slog.String("socket", configuration.Runtime.Socket),
		slog.Bool("nftables_enabled", configuration.NFTables.Enabled),
		slog.Int("configured_sources", len(configuration.Sources)),
		slog.String("policy_id", document.ID),
		slog.Int("policy_version", document.Version),
	)
	return daemon, nil
}

// ModePreview evaluates server-side safety gates for a requested operating mode.
func (daemon *Daemon) ModePreview(ctx context.Context, requested string) (ModePreview, error) {
	if requested != config.ModeObserve && requested != config.ModeManual && requested != config.ModeEnforce {
		return ModePreview{}, errors.New("unsupported operating mode")
	}
	preview := ModePreview{CurrentMode: daemon.currentMode(), RequestedMode: requested, EligibleDirectSources: eligibleDirectSources(daemon.configuration.Sources)}
	if requested != config.ModeEnforce {
		preview.Safe = true
		preview.Reason = "observe and manual modes do not enable automatic firewall mutation"
		return preview, nil
	}
	status := daemon.FirewallStatus(ctx)
	preview.FirewallReady = daemon.firewallOn && status.Table.Ownership == firewall.OwnershipCandidate && status.State != "conflict" && status.State != "unavailable"
	if daemon.firewallOn {
		if fingerprint, fingerprintErr := daemon.firewallPlan.Fingerprint(); fingerprintErr == nil {
			preview.PlanAuthorized, _ = daemon.repositories.Firewalls.IsAuthorized(ctx, fingerprint)
		}
	}
	switch {
	case preview.EligibleDirectSources == 0:
		preview.Reason = "enforce requires at least one enabled direct source"
	case !preview.FirewallReady:
		preview.Reason = "enforce requires a verified owned firewall foundation"
	case !preview.PlanAuthorized:
		preview.Reason = "enforce requires explicit authorization of the current firewall plan"
	default:
		preview.Safe = true
		preview.Reason = "automatic mitigation safety gates are satisfied"
	}
	return preview, nil
}

// SetMode changes the durable effective mode after server-side safety checks and audit.
func (daemon *Daemon) SetMode(ctx context.Context, requested string, actor mitigation.Actor, requestID string) (ModePreview, error) {
	if strings.TrimSpace(actor.ID) == "" || len(actor.ID) > 256 {
		return ModePreview{}, errors.New("authenticated actor is invalid")
	}
	preview, err := daemon.ModePreview(ctx, requested)
	if err != nil || !preview.Safe {
		if err == nil {
			err = errors.New(preview.Reason)
		}
		return preview, err
	}
	previous := daemon.currentMode()
	now := time.Now().UTC()
	audit := store.AuditRecord{
		ID: uuid.NewString(), OccurredAt: now, Actor: actor.ID, ActorUID: actor.UID, ActorUserID: actor.UserID,
		Operation: "policy.mode.change", TargetType: "operating_mode", TargetID: requested,
		Reason:     fmt.Sprintf("operating mode changed from %s to %s", previous, requested),
		BeforeJSON: fmt.Sprintf(`{"mode":%q}`, previous), AfterJSON: fmt.Sprintf(`{"mode":%q}`, requested), RequestID: requestID,
	}
	if err := daemon.repositories.Mode.Set(ctx, store.OperatingMode{Mode: requested, ChangedAt: now, ChangedBy: actor.ID}, audit); err != nil {
		return preview, err
	}
	daemon.modeMu.Lock()
	daemon.configuration.Runtime.Mode = requested
	daemon.modeMu.Unlock()
	daemon.logger.Debug("operating_mode_changed",
		slog.String("previous_mode", previous),
		slog.String("requested_mode", requested),
		slog.String("actor", actor.ID),
	)
	return preview, nil
}

func (daemon *Daemon) currentMode() string {
	daemon.modeMu.RLock()
	defer daemon.modeMu.RUnlock()
	return daemon.configuration.Runtime.Mode
}

// Configuration returns a defensive copy of the effective daemon configuration.
func (daemon *Daemon) Configuration() config.Config {
	daemon.modeMu.RLock()
	daemon.mu.RLock()
	configuration := cloneConfiguration(daemon.configuration)
	daemon.mu.RUnlock()
	daemon.modeMu.RUnlock()
	return configuration
}

// Logger returns the daemon-owned structured logger.
func (daemon *Daemon) Logger() *slog.Logger {
	return daemon.logger
}

func cloneConfiguration(configuration config.Config) config.Config {
	cloned := configuration
	cloned.Runtime.ControlUIDs = append([]int(nil), configuration.Runtime.ControlUIDs...)
	cloned.Runtime.WebUIDs = append([]int(nil), configuration.Runtime.WebUIDs...)
	cloned.Sources = append([]config.SourceConfig(nil), configuration.Sources...)
	cloned.Network.ProtectedCIDRs = append([]string(nil), configuration.Network.ProtectedCIDRs...)
	cloned.Network.TrustedProxies = append([]string(nil), configuration.Network.TrustedProxies...)
	return cloned
}

// Audit returns bounded immutable audit history.
func (daemon *Daemon) Audit(ctx context.Context, filter AuditFilter) ([]AuditRecord, error) {
	records, err := daemon.repositories.Audit.List(ctx, store.AuditFilter{Operation: filter.Operation, TargetType: filter.TargetType, Limit: filter.Limit})
	if err != nil {
		return nil, err
	}
	result := make([]AuditRecord, 0, len(records))
	for _, record := range records {
		result = append(result, AuditRecord{ID: record.ID, OccurredAt: record.OccurredAt, Actor: record.Actor, ActorUID: record.ActorUID, ActorUserID: record.ActorUserID, Operation: record.Operation, TargetType: record.TargetType, TargetID: record.TargetID, Reason: record.Reason, RequestID: record.RequestID})
	}
	return result, nil
}

// UpdateStatus returns the durable update lifecycle state without filesystem paths.
func (daemon *Daemon) UpdateStatus(ctx context.Context) (UpdateStatus, error) {
	return daemon.updateService.UpdateStatus(ctx)
}

// CheckUpdate runs the bounded manifest check and records its audit entry.
func (daemon *Daemon) CheckUpdate(ctx context.Context, actor mitigation.Actor, requestID string) (UpdateAvailability, error) {
	return daemon.updateService.CheckUpdate(ctx, actor, requestID)
}

// DownloadUpdate verifies and stages a bundle and records its audit entry.
func (daemon *Daemon) DownloadUpdate(ctx context.Context, actor mitigation.Actor, requestID string, bundle io.Reader) (UpdateDownloadResult, error) {
	return daemon.updateService.DownloadUpdate(ctx, actor, requestID, bundle)
}

// ApplyUpdate re-verifies the staged bundle and writes the authorization marker.
func (daemon *Daemon) ApplyUpdate(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateApplyResult, error) {
	return daemon.updateService.ApplyUpdate(ctx, actor, requestID, confirm)
}

// RollbackUpdate re-verifies the applied bundle and writes the rollback authorization marker.
func (daemon *Daemon) RollbackUpdate(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateRollbackResult, error) {
	return daemon.updateService.RollbackUpdate(ctx, actor, requestID, confirm)
}

// AutoUpdate checks, downloads, stages, and authorizes an automatic update.
func (daemon *Daemon) AutoUpdate(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateAutoResult, error) {
	return daemon.updateService.AutoUpdate(ctx, actor, requestID, confirm)
}

// SourceBuild fetches, builds, stages, and authorizes a source-built update.
func (daemon *Daemon) SourceBuild(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateAutoResult, error) {
	return daemon.updateService.SourceBuild(ctx, actor, requestID, confirm)
}

// EmergencyDisableFirewall removes only the verified owned foundation after explicit authorization.
func (daemon *Daemon) EmergencyDisableFirewall(ctx context.Context, actor mitigation.Actor, requestID string) error {
	if !daemon.firewallOn || daemon.disabler == nil {
		return errors.New("nftables mutation is disabled")
	}
	fingerprint, err := daemon.firewallPlan.Fingerprint()
	if err != nil {
		return err
	}
	authorized, err := daemon.repositories.Firewalls.IsAuthorized(ctx, fingerprint)
	if err != nil {
		return fmt.Errorf("check firewall plan authorization: %w", err)
	}
	if !authorized {
		return mitigation.ErrPlanNotAuthorized
	}
	status := daemon.FirewallStatus(ctx)
	if status.Table.Ownership != firewall.OwnershipCandidate || status.State == "conflict" || status.State == "unavailable" {
		return errors.New("the dedicated firewall foundation is not verified for emergency disable")
	}
	now := time.Now().UTC()
	if err := daemon.recordFirewallAudit(ctx, actor, now, "firewall.emergency_disable.pending", fingerprint, "approved removal of the verified owned foundation", requestID); err != nil {
		return err
	}
	if err := daemon.disabler.DisableOwnedFoundation(ctx, daemon.firewallPlan); err != nil {
		daemon.recordFirewallOperation("emergency_disable", "error")
		failure := err.Error()
		if len(failure) > 512 {
			failure = failure[:512]
		}
		auditErr := daemon.recordFirewallAudit(ctx, actor, time.Now().UTC(), "firewall.emergency_disable.failed", fingerprint, failure, requestID)
		if auditErr != nil {
			return fmt.Errorf("emergency disable firewall: %v; record failure: %w", err, auditErr)
		}
		return fmt.Errorf("emergency disable firewall: %w", err)
	}
	daemon.recordFirewallOperation("emergency_disable", "success")
	return daemon.recordFirewallAudit(ctx, actor, time.Now().UTC(), "firewall.emergency_disable.active", fingerprint, "confirmed dedicated table removal", requestID)
}

// Firewall provisioning errors are stable sentinels so the control API can
// return a specific, non-sensitive code instead of a generic failure.
var (
	// ErrFirewallDisabled indicates nftables mutation is disabled.
	ErrFirewallDisabled = errors.New("nftables mutation is disabled")
	// ErrFirewallPlanMismatch indicates the reviewed fingerprint does not match the current plan.
	ErrFirewallPlanMismatch = errors.New("the reviewed firewall plan fingerprint does not match the current plan")
	// ErrFirewallNotProvisionable indicates the foundation is not absent and safe to create.
	ErrFirewallNotProvisionable = errors.New("the firewall foundation is not absent and safe for provisioning")
	// ErrFirewallProvisionFailed indicates the adapter could not create the foundation.
	ErrFirewallProvisionFailed = errors.New("the firewall foundation could not be created")
	// ErrFirewallSignatureUnconfirmed indicates the created foundation did not confirm the owned signature.
	ErrFirewallSignatureUnconfirmed = errors.New("the firewall foundation did not confirm the required owned structural signature")
)

// ProvisionFirewallFoundation creates the absent dedicated foundation after an administrator reviewed its exact typed plan.
func (daemon *Daemon) ProvisionFirewallFoundation(ctx context.Context, actor mitigation.Actor, fingerprint, requestID string) error {
	if !daemon.firewallOn || daemon.provisioner == nil {
		return ErrFirewallDisabled
	}
	currentFingerprint, err := daemon.firewallPlan.Fingerprint()
	if err != nil {
		return err
	}
	if fingerprint == "" || fingerprint != currentFingerprint {
		return ErrFirewallPlanMismatch
	}
	status := daemon.FirewallStatus(ctx)
	if status.Table.Ownership != firewall.OwnershipAbsent || (status.State != "ready" && status.State != "review_required") {
		return ErrFirewallNotProvisionable
	}
	now := time.Now().UTC()
	if err := daemon.recordFirewallAudit(ctx, actor, now, "firewall.provision.pending", currentFingerprint, "approved creation of an absent typed foundation", requestID); err != nil {
		return err
	}
	if err := daemon.provisioner.ProvisionOwnedFoundation(ctx, daemon.firewallPlan); err != nil {
		daemon.recordFirewallOperation("provision", "error")
		failure := err.Error()
		if len(failure) > 512 {
			failure = failure[:512]
		}
		auditErr := daemon.recordFirewallAudit(ctx, actor, time.Now().UTC(), "firewall.provision.failed", currentFingerprint, failure, requestID)
		if auditErr != nil {
			return fmt.Errorf("%w: %v; record failure: %w", ErrFirewallProvisionFailed, err, auditErr)
		}
		return fmt.Errorf("%w: %v", ErrFirewallProvisionFailed, err)
	}
	daemon.recordFirewallOperation("provision", "success")
	status = daemon.FirewallStatus(ctx)
	if status.Table.Ownership != firewall.OwnershipCandidate || status.State == "conflict" || status.State == "unavailable" {
		return ErrFirewallSignatureUnconfirmed
	}
	return daemon.recordFirewallAudit(ctx, actor, time.Now().UTC(), "firewall.provision.active", currentFingerprint, "confirmed typed foundation", requestID)
}

// Start begins bounded source ingestion and returns after workers are running.
func (daemon *Daemon) Start(parent context.Context) error {
	daemon.mu.Lock()
	if daemon.started {
		daemon.mu.Unlock()
		return nil
	}
	context, cancel := context.WithCancel(parent)
	daemon.started = true
	daemon.cancel = cancel
	daemon.mu.Unlock()
	daemon.logger.Debug("daemon_starting", slog.Int("configured_sources", len(daemon.configuration.Sources)))

	parsers := make(map[string]*nginxsource.Parser, len(daemon.configuration.Sources))
	for _, configuredSource := range daemon.configuration.Sources {
		if !configuredSource.Enabled {
			continue
		}
		parser, err := nginxsource.NewParser(configuredSource.ID, configuredSource.DefaultVHost)
		if err != nil {
			cancel()
			daemon.workers.Wait()
			return fmt.Errorf("create parser for source %q: %w", configuredSource.ID, err)
		}
		parsers[configuredSource.ID] = parser
	}

	daemon.workers.Add(1)
	go daemon.consume(context, parsers)
	daemon.workers.Add(1)
	go daemon.persistDecisions(context)
	daemon.workers.Add(1)
	go daemon.processAutomatic(context)
	if daemon.configuration.AI.Enabled {
		daemon.workers.Add(1)
		go daemon.processAIAdvice(context)
	}
	daemon.workers.Add(1)
	go daemon.expirePolicyState(context)
	if daemon.configuration.ThreatIntel.Enabled {
		daemon.workers.Add(1)
		go daemon.reloadThreatIntelligence(context)
	}
	for _, configuredSource := range daemon.configuration.Sources {
		if !configuredSource.Enabled {
			continue
		}
		tailer, err := nginxsource.NewTailer(nginxsource.TailerConfig{
			SourceID:       configuredSource.ID,
			Path:           configuredSource.Path,
			PollInterval:   daemon.configuration.Ingestion.PollInterval,
			MaxRecordBytes: daemon.configuration.Ingestion.MaxRecordBytes,
			StartAtEnd:     true,
		})
		if err != nil {
			cancel()
			daemon.workers.Wait()
			return fmt.Errorf("create tailer for source %q: %w", configuredSource.ID, err)
		}
		daemon.workers.Add(1)
		daemon.logger.Debug("source_tailer_started",
			slog.String("source_id", configuredSource.ID),
			slog.String("path", configuredSource.Path),
			slog.String("topology", configuredSource.Topology),
		)
		go func(tailer *nginxsource.Tailer) {
			defer daemon.workers.Done()
			_ = tailer.Run(context, daemon.queue.Offer, daemon.updateSourceHealth)
		}(tailer)
	}
	return nil
}

// Close stops ingestion workers and releases daemon-owned resources. It never changes firewall state.
func (daemon *Daemon) Close() error {
	daemon.mu.Lock()
	cancel := daemon.cancel
	daemon.cancel = nil
	daemon.started = false
	daemon.mu.Unlock()
	daemon.logger.Debug("daemon_closing")
	if cancel != nil {
		cancel()
		daemon.workers.Wait()
	}
	if daemon.database == nil {
		return nil
	}
	return daemon.database.Close()
}

// Status returns the current daemon state.
func (daemon *Daemon) Status(ctx context.Context) (Status, error) {
	if err := daemon.database.PingContext(ctx); err != nil {
		return Status{}, fmt.Errorf("check database health: %w", err)
	}

	serviceState := "ready"
	if daemon.ingestionState() == "degraded" {
		serviceState = "degraded"
	}
	if feedStatus := daemon.threatIntelligenceStatus(); feedStatus.Enabled && feedStatus.State != "ready" {
		serviceState = "degraded"
	}
	firewallStatus := daemon.FirewallStatus(ctx)
	return Status{
		Version:   build.Version,
		StartedAt: daemon.startedAt,
		Mode:      daemon.currentMode(),
		Health: Health{
			State:     serviceState,
			Database:  "ready",
			Ingestion: daemon.ingestionState(),
			Firewall:  firewallStatus.State,
		},
		Queue: QueueStatus{
			Depth:    daemon.queue.Depth(),
			Capacity: daemon.queue.Capacity(),
			Dropped:  daemon.queue.Dropped(),
		},
		Enforcement:    daemon.enforcementStatus(),
		Reconciliation: daemon.reconciliationStatus(),
		ThreatIntel:    daemon.threatIntelligenceStatus(),
	}, nil
}

// Readiness reports whether the daemon can safely serve its configured mode.
func (daemon *Daemon) Readiness(ctx context.Context) metrics.Readiness {
	readiness := metrics.Readiness{
		Mode:      daemon.currentMode(),
		Database:  "ready",
		Ingestion: daemon.ingestionState(),
		Topology:  "eligible",
	}
	if err := daemon.database.PingContext(ctx); err != nil {
		readiness.Ready = false
		readiness.Code = "database_unavailable"
		readiness.Detail = "SQLite health check failed; new automatic mutation is disabled"
		readiness.Database = "unavailable"
		return readiness
	}
	if readiness.Ingestion != "running" {
		readiness.Ready = false
		readiness.Code = "ingestion_not_ready"
		readiness.Detail = "one or more configured source workers are not running"
		return readiness
	}
	if daemon.currentMode() == config.ModeEnforce && eligibleDirectSources(daemon.configuration.Sources) == 0 {
		readiness.Ready = false
		readiness.Code = "topology_ineligible"
		readiness.Detail = "enforce mode has no enabled direct source eligible for host enforcement"
		readiness.Topology = "ineligible"
		return readiness
	}
	if !daemon.firewallOn {
		readiness.Firewall = "disabled"
		if daemon.currentMode() == config.ModeObserve {
			readiness.Ready = true
			readiness.Code = "ready_observe_only"
			readiness.Detail = "daemon health is ready; nftables enforcement is disabled in observe mode"
			return readiness
		}
		readiness.Ready = false
		readiness.Code = "firewall_disabled"
		readiness.Detail = "nftables is disabled; the configured mode cannot mutate enforcement state"
		return readiness
	}
	status := daemon.FirewallStatus(ctx)
	readiness.Firewall = status.State
	switch {
	case status.State == "unavailable":
		readiness.Ready = false
		readiness.Code = "firewall_unavailable"
		readiness.Detail = "owned nftables inspection is unavailable; mutation is refused"
		return readiness
	case status.State == "conflict" || status.Table.Ownership == firewall.OwnershipConflict:
		readiness.Ready = false
		readiness.Code = "firewall_ownership_ambiguous"
		readiness.Detail = "the configured nftables resources do not match the owned structural signature"
		return readiness
	case status.Table.Ownership != firewall.OwnershipCandidate:
		readiness.Ready = false
		readiness.Code = "firewall_not_authorized"
		readiness.Detail = "the owned nftables foundation is not ready for mutation"
		return readiness
	}
	fingerprint, err := daemon.firewallPlan.Fingerprint()
	if err != nil {
		readiness.Ready = false
		readiness.Code = "firewall_plan_invalid"
		readiness.Detail = "the current firewall plan cannot be fingerprinted"
		return readiness
	}
	authorized, err := daemon.repositories.Firewalls.IsAuthorized(ctx, fingerprint)
	if err != nil || !authorized {
		readiness.Ready = false
		readiness.Code = "firewall_not_authorized"
		readiness.Detail = "the current firewall plan has not been explicitly authorized"
		return readiness
	}
	if reconciliation := daemon.reconciliationStatus(); reconciliation.State == "drift" || reconciliation.State == "conflict" || reconciliation.State == "unavailable" || reconciliation.State == "unknown" {
		readiness.Ready = false
		readiness.Code = "firewall_reconciliation_degraded"
		readiness.Detail = "firewall reconciliation is not safe for mutation"
		return readiness
	}
	readiness.Ready = true
	readiness.Code = "ready"
	readiness.Detail = "daemon health and configured safety gates are ready"
	return readiness
}

// MetricsSnapshot returns bounded daemon metrics without request-level labels or values.
func (daemon *Daemon) MetricsSnapshot(ctx context.Context) metrics.Snapshot {
	readiness := daemon.Readiness(ctx)
	daemon.mu.RLock()
	snapshot := metrics.Snapshot{
		UptimeSeconds:            time.Since(daemon.startedAt).Seconds(),
		QueueDepth:               daemon.queue.Depth(),
		QueueCapacity:            daemon.queue.Capacity(),
		QueueDroppedTotal:        daemon.queue.Dropped(),
		DatabaseState:            readiness.Database,
		Readiness:                readiness,
		EventsTotal:              make(map[string]uint64, len(daemon.sourceCounters)),
		InvalidEventsTotal:       maps.Clone(daemon.metricCounters.invalidEvents),
		SourceHealth:             make(map[metrics.SourceHealth]float64, len(daemon.sources)),
		SourceLagSeconds:         make(map[string]float64, len(daemon.sources)),
		SourceLastEventTimestamp: make(map[string]float64, len(daemon.sources)),
		DetectionSignalsTotal:    maps.Clone(daemon.metricCounters.detectionSignals),
		DecisionsTotal:           maps.Clone(daemon.metricCounters.decisions),
		AutomaticOutcomesTotal:   maps.Clone(daemon.metricCounters.automaticOutcomes),
		FirewallOperationsTotal:  maps.Clone(daemon.metricCounters.firewallOperations),
		FirewallReconcileErrors:  daemon.metricCounters.firewallReconcileErrors,
		ActiveBlocks:             map[string]int{"ipv4": 0, "ipv6": 0},
	}
	now := time.Now().UTC()
	for sourceID, counters := range daemon.sourceCounters {
		snapshot.EventsTotal[sourceID] = counters.eventsTotal
		if !counters.lastEventAt.IsZero() {
			snapshot.SourceLagSeconds[sourceID] = maxFloat(0, now.Sub(counters.lastEventAt).Seconds())
			snapshot.SourceLastEventTimestamp[sourceID] = float64(counters.lastEventAt.Unix())
		}
	}
	for _, health := range daemon.sources {
		if health.State != "" {
			snapshot.SourceHealth[metrics.SourceHealth{Source: health.SourceID, State: health.State}] = 1
		}
	}
	daemon.mu.RUnlock()
	if counts, err := daemon.repositories.Bans.CountActiveByFamily(ctx, now); err == nil {
		snapshot.ActiveBlocks["ipv4"] = counts[4]
		snapshot.ActiveBlocks["ipv6"] = counts[6]
	}
	return snapshot
}

// AutomaticPlan returns a server-side dry-run of recent recommendations.
func (daemon *Daemon) AutomaticPlan(ctx context.Context, limit int) (AutomaticPlan, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	plan := AutomaticPlan{Mode: daemon.currentMode(), Candidates: make([]AutomaticCandidate, 0, limit), Reconciliation: daemon.reconciliationStatus()}
	status := daemon.FirewallStatus(ctx)
	plan.FirewallReady = daemon.firewallOn && status.Table.Ownership == firewall.OwnershipCandidate && status.State != "conflict" && status.State != "unavailable"
	if daemon.firewallOn {
		fingerprint, fingerprintErr := daemon.firewallPlan.Fingerprint()
		if fingerprintErr == nil {
			plan.PlanAuthorized, _ = daemon.repositories.Firewalls.IsAuthorized(ctx, fingerprint)
		}
	}
	decisions := daemon.decisions.Snapshot(policy.Filter{Action: policy.ActionRecommendBlock, Limit: limit})
	requests := make([]mitigation.AutomaticRequest, 0, len(decisions))
	for _, decision := range decisions {
		requests = append(requests, mitigation.AutomaticRequest{
			DecisionID: decision.ID, Target: decision.ClientIP, Duration: daemon.configuration.Policy.DefaultBanDuration,
			ReasonCode: decision.ReasonCode, Reason: decision.ReasonCode + ": " + decision.Explanation, SourceID: decision.SourceID, VHostScope: decision.VHost,
			PolicyVersionID: daemon.policySnapshotID, Actor: mitigation.Actor{ID: "simulation"},
			SourceEligible: daemon.sourceIsDirect(decision.SourceID), PeerMatchesClient: daemon.peerMatchesClient(decision), MultipleSignals: len(decision.Signals) >= 2,
		})
	}
	results := daemon.mitigation.SimulateAutomaticBatch(ctx, requests)
	for index, result := range results {
		request := requests[index]
		candidate := AutomaticCandidate{DecisionID: request.DecisionID, Target: request.Target, SourceID: request.SourceID, VHost: request.VHostScope, ReasonCode: request.ReasonCode, Reason: request.Reason}
		candidate.Eligibility = result.Eligibility
		candidate.DurationMS = request.Duration.Milliseconds()
		if result.Err != nil {
			candidate.Detail = result.Err.Error()
		}
		plan.Candidates = append(plan.Candidates, candidate)
	}
	return plan, nil
}

// Reconciliation returns the last persisted owned-resource inspection.
func (daemon *Daemon) Reconciliation(_ context.Context) ReconciliationStatus {
	return daemon.reconciliationStatus()
}

// ReconcileNow performs a fresh bounded inspection for control-plane callers.
func (daemon *Daemon) ReconcileNow(ctx context.Context) (ReconciliationStatus, error) {
	return daemon.Reconcile(ctx)
}

// Reconcile inspects only configured owned resources and persists the bounded result.
func (daemon *Daemon) Reconcile(ctx context.Context) (ReconciliationStatus, error) {
	if !daemon.firewallOn || daemon.firewall == nil {
		daemon.recordFirewallOperation("reconcile", "disabled")
		return daemon.saveReconciliation(ctx, ReconciliationStatus{State: "disabled", Detail: "nftables inspection is disabled"})
	}
	status, err := daemon.firewall.Inspect(ctx, daemon.firewallPlan)
	if err != nil {
		daemon.recordFirewallOperation("reconcile", "error")
		daemon.mu.Lock()
		daemon.metricCounters.firewallReconcileErrors++
		daemon.mu.Unlock()
		daemon.logger.Debug("firewall_reconcile_inspect_failed", slog.String("error", err.Error()))
		return daemon.saveReconciliation(ctx, ReconciliationStatus{State: "unavailable", Detail: "owned firewall inspection could not complete"})
	}
	daemon.logFirewallStatus("firewall_reconcile_inspect", status)
	daemon.recordFirewallOperation("reconcile", status.State)
	desired, desiredErr := daemon.repositories.Bans.ListDesiredActive(ctx, time.Now().UTC())
	if desiredErr != nil {
		return daemon.saveReconciliation(ctx, ReconciliationStatus{State: "unavailable", Detail: "durable desired block state could not be read"})
	}
	observed := 0
	for _, set := range status.Table.Sets {
		observed += set.ElementCount
	}
	desiredCount := len(desired)
	result := ReconciliationStatus{State: status.State, Detail: status.Table.Detail, DesiredElements: desiredCount, ObservedElements: observed, CheckedAt: timePointer(time.Now().UTC())}
	if desiredCount > observed {
		result.MissingElements = desiredCount - observed
	} else if observed > desiredCount {
		result.UnknownElements = observed - desiredCount
	}
	if status.Table.Ownership == firewall.OwnershipConflict || status.State == "conflict" {
		result.State = "conflict"
	} else if observed != len(desired) && status.Table.Ownership == firewall.OwnershipCandidate {
		result.State = "drift"
		result.Detail = "owned firewall element count differs from durable desired state"
	}
	daemon.logger.Debug("firewall_reconcile_result",
		slog.String("state", result.State),
		slog.String("detail", result.Detail),
		slog.Int("desired_elements", result.DesiredElements),
		slog.Int("observed_elements", result.ObservedElements),
		slog.Int("missing_elements", result.MissingElements),
		slog.Int("unknown_elements", result.UnknownElements),
	)
	return daemon.saveReconciliation(ctx, result)
}

// RollbackAutomatic revokes active automatic blocks through the typed mutator.
func (daemon *Daemon) RollbackAutomatic(ctx context.Context, actor mitigation.Actor, requestID string) ([]Block, error) {
	if !daemon.firewallOn {
		return nil, errors.New("nftables mutation is disabled")
	}
	bans, err := daemon.mitigation.RollbackAutomatic(ctx, actor, requestID)
	if err != nil {
		return nil, err
	}
	result := make([]Block, 0, len(bans))
	for _, ban := range bans {
		result = append(result, blockSummary(ban))
	}
	return result, nil
}

func (daemon *Daemon) saveReconciliation(ctx context.Context, value ReconciliationStatus) (ReconciliationStatus, error) {
	state := store.ReconciliationState{State: value.State, Detail: value.Detail, DesiredElements: value.DesiredElements, ObservedElements: value.ObservedElements, MissingElements: value.MissingElements, UnknownElements: value.UnknownElements}
	if value.CheckedAt != nil {
		state.CheckedAt = *value.CheckedAt
	} else {
		state.CheckedAt = time.Now().UTC()
		value.CheckedAt = &state.CheckedAt
	}
	if err := daemon.repositories.Reconcile.Set(ctx, state); err != nil {
		return value, err
	}
	daemon.mu.Lock()
	daemon.reconciliation = value
	daemon.mu.Unlock()
	return value, nil
}

func (daemon *Daemon) reconciliationStatus() ReconciliationStatus {
	daemon.mu.RLock()
	value := daemon.reconciliation
	daemon.mu.RUnlock()
	if value.State != "" {
		return value
	}
	state, err := daemon.repositories.Reconcile.Get(context.Background())
	if err != nil {
		return ReconciliationStatus{State: "unknown", Detail: "reconciliation state is unavailable"}
	}
	value = ReconciliationStatus{State: state.State, Detail: state.Detail, DesiredElements: state.DesiredElements, ObservedElements: state.ObservedElements, MissingElements: state.MissingElements, UnknownElements: state.UnknownElements}
	if !state.CheckedAt.IsZero() {
		value.CheckedAt = &state.CheckedAt
	}
	return value
}

// FirewallStatus inspects the configured dedicated table without modifying nftables.
func (daemon *Daemon) FirewallStatus(ctx context.Context) firewall.Status {
	if !daemon.firewallOn || daemon.firewall == nil {
		return firewall.DisabledStatus()
	}
	status, err := daemon.firewall.Inspect(ctx, daemon.firewallPlan)
	if err != nil {
		daemon.logger.Debug("firewall_inspect_failed", slog.String("error", err.Error()))
		return firewall.UnavailableStatus()
	}
	if status.Table.Ownership == firewall.OwnershipCandidate {
		if fingerprint, fingerprintErr := daemon.firewallPlan.Fingerprint(); fingerprintErr == nil {
			if authorized, authErr := daemon.repositories.Firewalls.IsAuthorized(ctx, fingerprint); authErr == nil && authorized {
				status.Table.Detail = "the table matches the M3 structural signature and the current plan is authorized for typed mutations"
			}
		}
	}
	return status
}

// FirewallPlan returns the typed M3 dry-run plan and its read-only preflight result.
func (daemon *Daemon) FirewallPlan(ctx context.Context) firewall.PlanResult {
	return firewall.PlanResult{Plan: daemon.firewallPlan, Preflight: daemon.FirewallStatus(ctx)}
}

// Sources returns configured source state without reading log files.
func (daemon *Daemon) Sources(_ context.Context) ([]SourceStatus, error) {
	daemon.mu.RLock()
	defer daemon.mu.RUnlock()

	sources := make([]SourceStatus, 0, len(daemon.configuration.Sources))
	for _, configuredSource := range daemon.configuration.Sources {
		state := "disabled"
		if configuredSource.Enabled {
			state = "starting"
		}
		health := daemon.sources[configuredSource.ID]
		if health.State != "" {
			state = health.State
		}
		counters := daemon.sourceCounters[configuredSource.ID]
		invalidByCode := maps.Clone(counters.invalidByCode)
		lastEventAt := optionalTime(counters.lastEventAt)
		lastErrorAt := optionalTime(health.LastErrorAt)
		sources = append(sources, SourceStatus{
			ID:               configuredSource.ID,
			Topology:         configuredSource.Topology,
			Enabled:          configuredSource.Enabled,
			DefaultVHost:     configuredSource.DefaultVHost,
			State:            state,
			Offset:           health.Offset,
			FileIdentity:     health.FileIdentity,
			EventsTotal:      counters.eventsTotal,
			DecisionsTotal:   counters.decisionsTotal,
			Recommendations:  counters.recommendationsTotal,
			InvalidTotal:     sumCounters(counters.invalidByCode),
			InvalidByCode:    invalidByCode,
			DroppedTotal:     health.DroppedTotal,
			ReadErrorsTotal:  health.ReadErrorsTotal,
			OversizedTotal:   health.OversizedTotal,
			RotationsTotal:   health.RotationsTotal,
			TruncationsTotal: health.TruncationsTotal,
			LastEventAt:      lastEventAt,
			LastErrorCode:    health.LastErrorCode,
			LastErrorDetail:  health.LastErrorDetail,
			LastErrorAt:      lastErrorAt,
		})
	}
	return sources, nil
}

// Events returns a bounded snapshot of canonical recent events. Raw log lines are never retained.
func (daemon *Daemon) Events(_ context.Context, filter EventFilter) ([]EventSummary, error) {
	if filter.Limit <= 0 {
		filter.Limit = 100
	}
	if filter.Limit > maxEventSnapshot {
		filter.Limit = maxEventSnapshot
	}
	values := daemon.events.Snapshot(filter.SourceID, filter.Limit)
	summaries := make([]EventSummary, 0, len(values))
	for _, value := range values {
		peerIP := ""
		if value.PeerIP.IsValid() {
			peerIP = value.PeerIP.String()
		}
		summaries = append(summaries, EventSummary{
			OccurredAt:     value.OccurredAt,
			ReceivedAt:     value.ReceivedAt,
			SourceID:       value.SourceID,
			ClientIP:       value.ClientIP.String(),
			PeerIP:         peerIP,
			VHost:          value.VHost,
			Method:         value.Method,
			URIPath:        value.URIPath,
			Status:         value.Status,
			IngestionLagMS: value.IngestionLag.Milliseconds(),
		})
	}
	return summaries, nil
}

// PolicyStatus returns the active in-memory policy state.
func (daemon *Daemon) PolicyStatus(_ context.Context) (PolicyStatus, error) {
	document := daemon.evaluator.Document()
	stats := daemon.evaluator.Stats()
	return PolicyStatus{
		ID:               document.ID,
		Version:          document.Version,
		Mode:             daemon.currentMode(),
		DefaultScope:     document.Rules.Scope,
		WindowMS:         document.Rules.Window.Milliseconds(),
		VHostOverrides:   len(document.VHosts),
		TrackedKeys:      stats.TrackedKeys,
		EvictedKeysTotal: stats.EvictedKeysTotal,
		DroppedEvents:    stats.DroppedEventsTotal,
		DecisionCapacity: daemon.decisionCapacity(),
	}, nil
}

// Decisions returns a bounded snapshot of privacy-preserving recent policy outcomes.
func (daemon *Daemon) Decisions(_ context.Context, filter DecisionFilter) ([]DecisionSummary, error) {
	if filter.Limit <= 0 {
		filter.Limit = 100
	}
	if filter.Limit > maxEventSnapshot {
		filter.Limit = maxEventSnapshot
	}
	values := daemon.decisions.Snapshot(policy.Filter{
		SourceID: filter.SourceID,
		ClientIP: filter.ClientIP,
		VHost:    filter.VHost,
		Action:   filter.Action,
		Limit:    filter.Limit,
	})
	summaries := make([]DecisionSummary, 0, len(values))
	for _, value := range values {
		signals := make([]SignalSummary, 0, len(value.Signals))
		for _, signal := range value.Signals {
			signals = append(signals, SignalSummary{
				Code:        signal.Code,
				Description: signal.Description,
				Observed:    signal.Observed,
				Threshold:   signal.Threshold,
				WindowMS:    signal.WindowMS,
				Weight:      signal.Weight,
			})
		}
		summaries = append(summaries, DecisionSummary{
			ID:                value.ID,
			OccurredAt:        value.OccurredAt,
			PolicyID:          value.PolicyID,
			PolicyVersion:     value.PolicyVersion,
			SourceID:          value.SourceID,
			VHost:             value.VHost,
			Scope:             value.Scope,
			ClientIP:          value.ClientIP,
			PeerIP:            value.PeerIP,
			Action:            value.Action,
			Score:             value.Score,
			ReasonCode:        value.ReasonCode,
			Explanation:       value.Explanation,
			Signals:           signals,
			ThreatMatches:     threatMatchSummaries(value.ThreatMatches),
			AIAdviceStatus:    value.AIAdviceStatus,
			AIAdvice:          value.AIAdvice,
			AIAdviceErrorCode: value.AIAdviceErrorCode,
		})
	}
	return summaries, nil
}

func threatMatchSummaries(matches []policy.ThreatMatch) []ThreatMatch {
	if len(matches) == 0 {
		return nil
	}
	result := make([]ThreatMatch, 0, len(matches))
	for _, match := range matches {
		result = append(result, ThreatMatch{Source: match.Source, Indicator: match.Indicator, ExpiresAt: match.ExpiresAt})
	}
	return result
}

// Diagnostics reports current foundation checks without changing firewall state.
func (daemon *Daemon) Diagnostics(ctx context.Context) (Diagnostics, error) {
	firewallStatus := daemon.FirewallStatus(ctx)
	daemon.logFirewallStatus("firewall_diagnostics", firewallStatus)
	checks := []Check{
		{Name: "configuration", State: "pass", Detail: "configuration was strictly validated before startup"},
		{Name: "operating_mode", State: "pass", Detail: "daemon is running in " + daemon.currentMode() + " mode"},
		{Name: "database", State: "pass", Detail: "SQLite migrations and foreign-key enforcement are ready"},
		{Name: "ingestion", State: daemon.ingestionDiagnosticState(), Detail: daemon.ingestionDiagnosticDetail()},
		{Name: "firewall", State: firewallDiagnosticState(firewallStatus.State), Detail: firewallStatus.Table.Detail},
	}
	if daemon.hasRecoveryError() {
		checks = append(checks, Check{Name: "manual_block_recovery", State: "warn", Detail: "durable manual block recovery did not complete"})
	}
	if feedStatus := daemon.threatIntelligenceStatus(); feedStatus.Enabled && feedStatus.State != "ready" {
		checks = append(checks, Check{Name: "threat_intelligence", State: "warn", Detail: feedStatus.Detail})
	}
	if err := daemon.database.PingContext(ctx); err != nil {
		checks[2] = Check{Name: "database", State: "fail", Detail: "database health check failed"}
		return Diagnostics{Overall: "degraded", Checks: checks}, fmt.Errorf("check database health: %w", err)
	}
	overall := "ready"
	if daemon.ingestionState() == "degraded" {
		overall = "degraded"
	}
	if feedStatus := daemon.threatIntelligenceStatus(); feedStatus.Enabled && feedStatus.State != "ready" {
		overall = "degraded"
	}
	return Diagnostics{Overall: overall, Checks: checks}, nil
}

func (daemon *Daemon) consume(runContext context.Context, parsers map[string]*nginxsource.Parser) {
	defer daemon.workers.Done()
	for {
		select {
		case <-runContext.Done():
			return
		case record := <-daemon.queue.Records():
			parser, exists := parsers[record.SourceID]
			if !exists {
				continue
			}
			parsed, err := parser.Parse(record)
			if err != nil {
				daemon.recordInvalid(record.SourceID, nginxsource.ErrorCode(err))
				daemon.logger.Debug("record_parse_failed",
					slog.String("source_id", record.SourceID),
					slog.String("error_code", nginxsource.ErrorCode(err)),
				)
				continue
			}
			daemon.events.Add(parsed)
			daemon.recordEvent(parsed.SourceID, parsed.ReceivedAt)
			decision, decisionErr := daemon.evaluator.Evaluate(parsed)
			if decisionErr != nil {
				daemon.logger.Debug("policy_evaluation_failed",
					slog.String("source_id", parsed.SourceID),
					slog.String("error", decisionErr.Error()),
				)
				continue
			}
			for _, match := range daemon.threatIntel.Match(parsed.ClientIP, time.Now().UTC()) {
				decision.ThreatMatches = append(decision.ThreatMatches, policy.ThreatMatch{Source: match.Source, Indicator: match.Indicator, ExpiresAt: match.ExpiresAt})
			}
			decision.ID = uuid.NewString()
			decision.Mode = daemon.currentMode()
			if daemon.aiAdviceEligible(decision) {
				decision.AIAdviceStatus = AIAdviceStatusPending
			}
			daemon.decisions.Add(decision)
			daemon.recordDecision(parsed.SourceID, decision.Action)
			daemon.enqueueAIAdvice(parsed.SourceID, decision)
			daemon.recordDecisionMetrics(decision)
			daemon.logger.Debug("decision_evaluated",
				slog.String("source_id", parsed.SourceID),
				slog.String("client_ip", parsed.ClientIP.String()),
				slog.String("vhost", parsed.VHost),
				slog.String("action", decision.Action),
				slog.Int("score", decision.Score),
				slog.String("reason_code", decision.ReasonCode),
				slog.Int("signals", len(decision.Signals)),
			)
			if daemon.currentMode() == config.ModeEnforce && decision.Action == policy.ActionRecommendBlock {
				select {
				case daemon.automaticQueue <- automaticWork{Decision: decision}:
					daemon.logger.Debug("automatic_enqueued",
						slog.String("decision_id", decision.ID),
						slog.String("client_ip", decision.ClientIP),
					)
				default:
					daemon.persistDecision(decision)
					daemon.recordAutomaticOutcome("queue_full")
					daemon.logger.Debug("automatic_queue_full",
						slog.String("decision_id", decision.ID),
						slog.String("client_ip", decision.ClientIP),
					)
					_ = daemon.repositories.Decisions.UpdateEnforcement(context.Background(), decision.ID, "skipped", "degraded", "automatic enforcement queue is full", "", 0)
				}
			} else {
				select {
				case daemon.decisionWrites <- decision:
				default:
					daemon.recordDecisionPersistenceDrop(parsed.SourceID)
					daemon.logger.Debug("decision_persistence_dropped",
						slog.String("source_id", parsed.SourceID),
						slog.String("decision_id", decision.ID),
					)
				}
			}
		}
	}
}

func (daemon *Daemon) persistDecisions(context context.Context) {
	defer daemon.workers.Done()
	for {
		select {
		case <-context.Done():
			return
		case decision := <-daemon.decisionWrites:
			daemon.persistDecision(decision)
		}
	}
}

// BootstrapAdmin creates the one initial local administrator through an authorized control peer.
func (daemon *Daemon) BootstrapAdmin(ctx context.Context, username, password, actor, requestID string) (User, error) {
	user, err := daemon.authentication.Bootstrap(ctx, username, password, actor, requestID)
	if err != nil {
		return User{}, err
	}
	return userSummary(user), nil
}

// CreateUser creates a local account after transport authorization has confirmed an administrator role.
func (daemon *Daemon) CreateUser(ctx context.Context, username, password, role, actor, requestID string) (User, error) {
	user, err := daemon.authentication.CreateUser(ctx, username, password, role, actor, requestID)
	if err != nil {
		return User{}, err
	}
	return userSummary(user), nil
}

// Users returns local account summaries without credential hashes.
func (daemon *Daemon) Users(ctx context.Context) ([]User, error) {
	users, err := daemon.authentication.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]User, 0, len(users))
	for _, user := range users {
		result = append(result, userSummary(user))
	}
	return result, nil
}

// DisableUser disables a local account and revokes every browser session.
func (daemon *Daemon) DisableUser(ctx context.Context, id, actor, requestID string) error {
	return daemon.authentication.DisableUser(ctx, id, actor, requestID)
}

// ResetUserPassword updates one account password and invalidates its browser sessions.
func (daemon *Daemon) ResetUserPassword(ctx context.Context, id, password, actor, requestID string) error {
	return daemon.authentication.ResetPassword(ctx, id, password, actor, requestID)
}

// Login authenticates a local WebUI account and returns opaque values only to the HTTP adapter.
func (daemon *Daemon) Login(ctx context.Context, username, password, remoteAddr, userAgent, requestID string) (auth.SessionCredentials, error) {
	return daemon.authentication.Login(ctx, username, password, remoteAddr, userAgent, requestID)
}

// BrowserPrincipal resolves an active browser session without trusting a client-supplied role.
func (daemon *Daemon) BrowserPrincipal(ctx context.Context, token string) (auth.Principal, error) {
	return daemon.authentication.AuthenticateSession(ctx, token)
}

// ValidateBrowserCSRF verifies the opaque CSRF value against the persisted session hash.
func (daemon *Daemon) ValidateBrowserCSRF(ctx context.Context, sessionID, token string) error {
	return daemon.authentication.ValidateCSRF(ctx, sessionID, token)
}

// Logout revokes one authenticated browser session.
func (daemon *Daemon) Logout(ctx context.Context, principal auth.Principal, requestID string) error {
	return daemon.authentication.Logout(ctx, principal, requestID)
}

// AuthorizeFirewallPlan records explicit administrator approval for the exact typed plan.
func (daemon *Daemon) AuthorizeFirewallPlan(ctx context.Context, actor mitigation.Actor, requestID string) (string, error) {
	if !daemon.firewallOn {
		return "", errors.New("nftables mutation is disabled")
	}
	status := daemon.FirewallStatus(ctx)
	if status.Table.Ownership != firewall.OwnershipCandidate || status.State == "conflict" || status.State == "unavailable" {
		return "", errors.New("the dedicated firewall foundation is not verified for manual mutation")
	}
	fingerprint, err := daemon.mitigation.AuthorizePlan(ctx, actor, requestID)
	if err != nil {
		daemon.recordFirewallOperation("authorize", "error")
		return "", err
	}
	daemon.recordFirewallOperation("authorize", "success")
	return fingerprint, nil
}

// AddBlock applies one validated temporary manual host block.
func (daemon *Daemon) AddBlock(ctx context.Context, request mitigation.AddRequest) (Block, error) {
	if !daemon.firewallOn {
		return Block{}, errors.New("nftables mutation is disabled")
	}
	ban, err := daemon.mitigation.Add(ctx, request)
	if err != nil {
		daemon.recordFirewallOperation("add_element", "error")
		return blockSummary(ban), err
	}
	daemon.recordFirewallOperation("add_element", "success")
	return blockSummary(ban), nil
}

// RemoveBlock revokes one confirmed active host block.
func (daemon *Daemon) RemoveBlock(ctx context.Context, request mitigation.RemoveRequest) (Block, error) {
	if !daemon.firewallOn {
		return Block{}, errors.New("nftables mutation is disabled")
	}
	ban, err := daemon.mitigation.Remove(ctx, request)
	if err != nil {
		daemon.recordFirewallOperation("remove_element", "error")
		return blockSummary(ban), err
	}
	daemon.recordFirewallOperation("remove_element", "success")
	return blockSummary(ban), nil
}

// Blocks returns bounded durable block history.
func (daemon *Daemon) Blocks(ctx context.Context, filter BlockFilter) ([]Block, error) {
	bans, err := daemon.mitigation.List(ctx, store.BanFilter{States: filter.States, Origin: filter.Origin, Limit: filter.Limit})
	if err != nil {
		return nil, err
	}
	result := make([]Block, 0, len(bans))
	for _, ban := range bans {
		result = append(result, blockSummary(ban))
	}
	return result, nil
}

// AddAllow creates a persistent address or CIDR exemption without changing nftables.
func (daemon *Daemon) AddAllow(ctx context.Context, request mitigation.AllowRequest) (AllowEntry, error) {
	entry, err := daemon.mitigation.AddAllow(ctx, request)
	if err != nil {
		return AllowEntry{}, err
	}
	return allowSummary(entry), nil
}

// RemoveAllow removes an exemption without creating a block.
func (daemon *Daemon) RemoveAllow(ctx context.Context, request mitigation.AllowRequest) error {
	return daemon.mitigation.RemoveAllow(ctx, request)
}

// Allows returns current durable exemptions.
func (daemon *Daemon) Allows(ctx context.Context) ([]AllowEntry, error) {
	entries, err := daemon.mitigation.ListAllows(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]AllowEntry, 0, len(entries))
	for _, entry := range entries {
		result = append(result, allowSummary(entry))
	}
	return result, nil
}

func (daemon *Daemon) expirePolicyState(context context.Context) {
	defer daemon.workers.Done()
	interval := daemon.configuration.Aggregation.CleanupInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-context.Done():
			return
		case now := <-ticker.C:
			daemon.evaluator.Expire(now.UTC())
			if _, err := daemon.mitigation.List(context, store.BanFilter{Limit: 1}); err != nil {
				daemon.setRecoveryError(err)
			}
			if daemon.firewallOn {
				if _, err := daemon.Reconcile(context); err != nil {
					daemon.setRecoveryError(err)
				}
				if err := daemon.mitigation.Recover(context, mitigation.Actor{ID: "daemon"}); err != nil {
					daemon.setRecoveryError(err)
				}
			}
		}
	}
}

func (daemon *Daemon) reloadThreatIntelligence(runContext context.Context) {
	defer daemon.workers.Done()
	interval := daemon.configuration.ThreatIntel.ReloadInterval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-runContext.Done():
			return
		case <-ticker.C:
			_ = daemon.threatIntel.Reload()
		}
	}
}

func timePointer(value time.Time) *time.Time {
	return &value
}

func (daemon *Daemon) setRecoveryError(err error) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	if err == nil {
		daemon.recoveryError = ""
		return
	}
	daemon.recoveryError = err.Error()
}

func (daemon *Daemon) hasRecoveryError() bool {
	daemon.mu.RLock()
	defer daemon.mu.RUnlock()
	return daemon.recoveryError != ""
}

func loadPolicy(policyConfiguration config.PolicyConfig) (policy.Document, string, error) {
	if policyConfiguration.Rules != nil {
		document := *policyConfiguration.Rules
		if err := document.Validate(); err != nil {
			return policy.Document{}, "", fmt.Errorf("validate stored policy: %w", err)
		}
		return document, "sqlite", nil
	}
	if _, err := os.Stat(policyConfiguration.RulesFile); err == nil {
		document, loadErr := policy.LoadFile(policyConfiguration.RulesFile)
		if loadErr != nil {
			return policy.Document{}, "", fmt.Errorf("load policy: %w", loadErr)
		}
		return document, "rules_file", nil
	} else if !os.IsNotExist(err) {
		return policy.Document{}, "", fmt.Errorf("inspect policy path: %w", err)
	}
	return policy.DefaultDocument(), "builtin", nil
}

func (daemon *Daemon) updateSourceHealth(health source.Health) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	daemon.sources[health.SourceID] = health
}

func (daemon *Daemon) recordInvalid(sourceID, code string) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	counters := daemon.sourceCounters[sourceID]
	if code == "" {
		code = "invalid_record"
	}
	counters.invalidByCode[code]++
	daemon.sourceCounters[sourceID] = counters
	daemon.metricCounters.invalidEvents[metrics.InvalidEventLabel{Source: sourceID, Reason: code}]++
}

func (daemon *Daemon) recordEvent(sourceID string, receivedAt time.Time) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	counters := daemon.sourceCounters[sourceID]
	counters.eventsTotal++
	counters.lastEventAt = receivedAt
	daemon.sourceCounters[sourceID] = counters
}

func (daemon *Daemon) recordDecision(sourceID, action string) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	counters := daemon.sourceCounters[sourceID]
	counters.decisionsTotal++
	if action == policy.ActionRecommendBlock {
		counters.recommendationsTotal++
	}
	daemon.sourceCounters[sourceID] = counters
}

func (daemon *Daemon) recordDecisionMetrics(decision policy.Decision) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	daemon.metricCounters.decisions[metrics.DecisionLabel{Action: decision.Action, Reason: decision.ReasonCode}]++
	for _, signal := range decision.Signals {
		daemon.metricCounters.detectionSignals[metricSignalLabel(signal.Code)]++
	}
}

func metricSignalLabel(code string) string {
	if strings.HasPrefix(code, "method_burst_exceeded:") {
		return "method_burst_exceeded"
	}
	return code
}

func (daemon *Daemon) recordDecisionPersistenceDrop(sourceID string) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	counters := daemon.sourceCounters[sourceID]
	counters.invalidByCode["decision_persistence_dropped"]++
	daemon.sourceCounters[sourceID] = counters
}

func (daemon *Daemon) recordAutomaticOutcome(result string) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	daemon.metricCounters.automaticOutcomes[result]++
}

func (daemon *Daemon) recordFirewallOperation(operation, result string) {
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	daemon.metricCounters.firewallOperations[metrics.FirewallOperationLabel{Operation: operation, Result: result}]++
}

func (daemon *Daemon) decisionCapacity() int {
	capacity := daemon.configuration.Policy.RecentDecisions
	if capacity <= 0 {
		return 512
	}
	return capacity
}

func (daemon *Daemon) ingestionState() string {
	daemon.mu.RLock()
	defer daemon.mu.RUnlock()
	if !daemon.started {
		return "not_started"
	}
	starting := false
	for _, health := range daemon.sources {
		if health.State == "degraded" {
			return "degraded"
		}
		if health.State == "starting" || health.State == "not_started" {
			starting = true
		}
	}
	if starting {
		return "starting"
	}
	return "running"
}

func (daemon *Daemon) ingestionDiagnosticState() string {
	if daemon.ingestionState() == "degraded" {
		return "warn"
	}
	if daemon.ingestionState() == "running" {
		return "pass"
	}
	if daemon.ingestionState() == "starting" {
		return "pending"
	}
	return "pending"
}

func (daemon *Daemon) ingestionDiagnosticDetail() string {
	switch daemon.ingestionState() {
	case "running":
		return "bounded source tailers and parser worker are running"
	case "degraded":
		return daemon.degradedSourcesDetail()
	case "starting":
		return "source workers are starting"
	default:
		return "source ingestion has not started"
	}
}

// degradedSourcesDetail names each degraded source with its stable error code,
// bounded error detail, and last error time so an operator can diagnose the
// failure without reading daemon logs.
func (daemon *Daemon) degradedSourcesDetail() string {
	daemon.mu.RLock()
	defer daemon.mu.RUnlock()
	parts := make([]string, 0, 4)
	for _, configured := range daemon.configuration.Sources {
		health := daemon.sources[configured.ID]
		if health.State != "degraded" {
			continue
		}
		part := fmt.Sprintf("source %s: %s", configured.ID, health.LastErrorCode)
		if health.LastErrorDetail != "" {
			part += " (" + health.LastErrorDetail + ")"
		}
		if !health.LastErrorAt.IsZero() {
			part += " at " + health.LastErrorAt.UTC().Format(time.RFC3339)
		}
		parts = append(parts, part)
		if len(parts) == 4 {
			break
		}
	}
	if len(parts) == 0 {
		return "one or more source readers have temporary errors"
	}
	detail := "degraded source readers: " + strings.Join(parts, "; ")
	if len(detail) > 512 {
		detail = detail[:512]
	}
	return detail
}

func (daemon *Daemon) threatIntelligenceStatus() ThreatIntelligenceStatus {
	status := daemon.threatIntel.Status()
	return ThreatIntelligenceStatus{
		Enabled:        status.Enabled,
		State:          status.State,
		IndicatorCount: status.IndicatorCount,
		LoadedAt:       status.LoadedAt,
		Detail:         status.Detail,
	}
}

func initialSourceHealth(configuredSources []config.SourceConfig) map[string]source.Health {
	health := make(map[string]source.Health, len(configuredSources))
	for _, configuredSource := range configuredSources {
		state := "disabled"
		if configuredSource.Enabled {
			state = "not_started"
		}
		health[configuredSource.ID] = source.Health{SourceID: configuredSource.ID, State: state}
	}
	return health
}

func initialSourceCounters(configuredSources []config.SourceConfig) map[string]sourceCounters {
	counters := make(map[string]sourceCounters, len(configuredSources))
	for _, configuredSource := range configuredSources {
		counters[configuredSource.ID] = sourceCounters{invalidByCode: make(map[string]uint64)}
	}
	return counters
}

func initialMetricCounters() metricCounters {
	return metricCounters{
		invalidEvents:      make(map[metrics.InvalidEventLabel]uint64),
		detectionSignals:   make(map[string]uint64),
		decisions:          make(map[metrics.DecisionLabel]uint64),
		automaticOutcomes:  make(map[string]uint64),
		firewallOperations: make(map[metrics.FirewallOperationLabel]uint64),
	}
}

func sumCounters(counters map[string]uint64) uint64 {
	var total uint64
	for _, count := range counters {
		total += count
	}
	return total
}

func optionalTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	copyValue := value
	return &copyValue
}

func eligibleDirectSources(sources []config.SourceConfig) int {
	count := 0
	for _, source := range sources {
		if source.Enabled && source.Topology == "direct" {
			count++
		}
	}
	return count
}

func ineligibleSources(sources []config.SourceConfig) int {
	count := 0
	for _, source := range sources {
		if source.Enabled && source.Topology != "direct" {
			count++
		}
	}
	return count
}

func firewallDiagnosticState(state string) string {
	switch state {
	case "ready":
		return "pass"
	case "review_required", "disabled":
		return "pending"
	case "conflict", "unavailable":
		return "warn"
	default:
		return "pending"
	}
}

func maxFloat(left, right float64) float64 {
	if left > right {
		return left
	}
	return right
}

func buildFirewallPlan(configuration config.Config) (firewall.Plan, error) {
	nftables := configuration.NFTables
	if !nftables.Enabled && nftables.Table == "" && nftables.Chain == "" && nftables.Integration == "" && nftables.IPv4Set == "" && nftables.IPv6Set == "" {
		nftables = config.NFTablesConfig{
			Family:      "inet",
			Table:       firewall.DedicatedTableName,
			Chain:       "input",
			Hook:        string(firewall.HookInput),
			Priority:    -10,
			Integration: string(firewall.IntegrationManagedBaseChain),
			IPv4Set:     "blocked_v4",
			IPv6Set:     "blocked_v6",
		}
	}
	defaultTimeout := configuration.Policy.DefaultBanDuration
	if defaultTimeout <= 0 {
		defaultTimeout = 10 * time.Minute
	}
	maximumElements := configuration.Policy.MaximumActiveBans
	if maximumElements <= 0 {
		maximumElements = 1
	}
	return firewall.NewPlan(firewall.PlanInput{
		TableName:             nftables.Table,
		ChainName:             nftables.Chain,
		Integration:           firewall.IntegrationMode(nftables.Integration),
		Hook:                  firewall.Hook(nftables.Hook),
		Priority:              nftables.Priority,
		IPv4SetName:           nftables.IPv4Set,
		IPv6SetName:           nftables.IPv6Set,
		DefaultTimeout:        defaultTimeout,
		MaximumElements:       maximumElements,
		EligibleDirectSources: eligibleDirectSources(configuration.Sources),
		IneligibleSourceCount: ineligibleSources(configuration.Sources),
	})
}

// firewallPlanLogArgs renders the expected typed plan as bounded debug fields.
func firewallPlanLogArgs(plan firewall.Plan) []any {
	sets := make([]map[string]any, 0, len(plan.Sets))
	for _, set := range plan.Sets {
		sets = append(sets, map[string]any{
			"name":               set.Name,
			"family":             string(set.AddressFamily),
			"default_timeout_ms": set.DefaultTimeoutMS,
			"max_elements":       set.MaximumElements,
		})
	}
	priority := 0
	if plan.Integration.Priority != nil {
		priority = *plan.Integration.Priority
	}
	return []any{
		slog.String("table", plan.Table.Name),
		slog.String("family", string(plan.Table.Family)),
		slog.String("chain", plan.Integration.Chain),
		slog.String("integration", string(plan.Integration.Mode)),
		slog.String("hook", string(plan.Integration.Hook)),
		slog.Int("priority", priority),
		slog.Any("sets", sets),
		slog.Int("eligible_direct_sources", plan.EligibleDirectSources),
	}
}

// logFirewallStatus emits the observed owned-resource structure for diagnostics.
func (daemon *Daemon) logFirewallStatus(operation string, status firewall.Status) {
	if daemon.logger == nil {
		return
	}
	sets := make([]map[string]any, 0, len(status.Table.Sets))
	for _, set := range status.Table.Sets {
		sets = append(sets, map[string]any{
			"name":               set.Name,
			"family":             string(set.AddressFamily),
			"has_timeout":        set.HasTimeout,
			"default_timeout_ms": set.DefaultTimeoutMS,
			"elements":           set.ElementCount,
		})
	}
	chains := make([]map[string]any, 0, len(status.Table.Chains))
	for _, chain := range status.Table.Chains {
		priority := 0
		if chain.Priority != nil {
			priority = *chain.Priority
		}
		chains = append(chains, map[string]any{
			"name":     chain.Name,
			"base":     chain.Base,
			"hook":     string(chain.Hook),
			"priority": priority,
			"type":     chain.Type,
			"rules":    len(chain.Rules),
		})
	}
	daemon.logger.Debug(operation,
		slog.String("state", status.State),
		slog.String("ownership", status.Table.Ownership),
		slog.String("detail", status.Table.Detail),
		slog.Bool("table_exists", status.Table.Exists),
		slog.Any("sets", sets),
		slog.Any("chains", chains),
	)
}

func persistPolicySnapshot(ctx context.Context, repository store.PolicyRepository, document policy.Document) (store.PolicySnapshot, error) {
	encoded, err := json.Marshal(document)
	if err != nil {
		return store.PolicySnapshot{}, fmt.Errorf("encode policy snapshot: %w", err)
	}
	digest := sha256.Sum256(encoded)
	snapshot := store.PolicySnapshot{
		ID:           uuid.NewString(),
		Version:      document.Version,
		ContentHash:  hex.EncodeToString(digest[:]),
		DocumentJSON: string(encoded),
		LoadedAt:     time.Now().UTC(),
	}
	activated, err := repository.Activate(ctx, snapshot)
	if err != nil {
		return store.PolicySnapshot{}, fmt.Errorf("persist policy snapshot: %w", err)
	}
	return activated, nil
}

func parsePrefixes(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() {
			return nil, fmt.Errorf("parse configured network prefix %q", value)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func manualMinimumDuration(configuration config.PolicyConfig) time.Duration {
	if configuration.MinimumBanDuration > 0 {
		return configuration.MinimumBanDuration
	}
	return time.Minute
}

func manualMaximumDuration(configuration config.PolicyConfig) time.Duration {
	if configuration.MaximumBanDuration > 0 {
		return configuration.MaximumBanDuration
	}
	return 24 * time.Hour
}

func manualMaximumActiveBans(configuration config.PolicyConfig) int {
	if configuration.MaximumActiveBans > 0 {
		return configuration.MaximumActiveBans
	}
	return 1
}

func (daemon *Daemon) enforcementStatus() EnforcementStatus {
	mode := daemon.currentMode()
	if mode == config.ModeObserve {
		return EnforcementStatus{State: "observe_only", Reason: "observe mode records policy decisions without automatic or manual firewall mutation"}
	}
	if !daemon.firewallOn {
		return EnforcementStatus{State: "degraded", Reason: "nftables.enabled is false; enforcement is disabled"}
	}
	if daemon.recoveryError != "" {
		return EnforcementStatus{State: "degraded", Reason: "manual block recovery requires operator review"}
	}
	if mode == config.ModeEnforce && eligibleDirectSources(daemon.configuration.Sources) == 0 {
		return EnforcementStatus{State: "degraded", Reason: "enforce mode has no enabled direct source eligible for automatic host enforcement"}
	}
	status := daemon.FirewallStatus(context.Background())
	if status.Table.Ownership != firewall.OwnershipCandidate || status.State == "conflict" || status.State == "unavailable" {
		return EnforcementStatus{State: "degraded", Reason: "enforcement requires a verified owned firewall foundation"}
	}
	fingerprint, err := daemon.firewallPlan.Fingerprint()
	if err != nil {
		return EnforcementStatus{State: "degraded", Reason: "the current firewall plan cannot be fingerprinted"}
	}
	authorized, err := daemon.repositories.Firewalls.IsAuthorized(context.Background(), fingerprint)
	if err != nil || !authorized {
		return EnforcementStatus{State: "degraded", Reason: "the current firewall plan is not explicitly authorized"}
	}
	if mode == config.ModeEnforce {
		return EnforcementStatus{State: "enforce_ready", Reason: "automatic mitigation is enabled for eligible direct sources and remains bounded by policy"}
	}
	return EnforcementStatus{State: "manual_ready", Reason: "manual blocks require explicit plan authorization and a confirmed kernel result"}
}

func (daemon *Daemon) persistDecision(decision policy.Decision) {
	if decision.ID == "" {
		decision.ID = uuid.NewString()
	}
	client, err := netip.ParseAddr(decision.ClientIP)
	if err != nil {
		daemon.logger.Debug("decision_persist_skipped",
			slog.String("decision_id", decision.ID),
			slog.String("client_ip", decision.ClientIP),
			slog.String("error", err.Error()),
		)
		return
	}
	explanation, err := json.Marshal(struct {
		Explanation   string               `json:"explanation"`
		Signals       []detect.Signal      `json:"signals"`
		ThreatMatches []policy.ThreatMatch `json:"threat_matches,omitempty"`
	}{Explanation: decision.Explanation, Signals: decision.Signals, ThreatMatches: decision.ThreatMatches})
	if err != nil {
		daemon.logger.Debug("decision_persist_skipped",
			slog.String("decision_id", decision.ID),
			slog.String("error", err.Error()),
		)
		return
	}
	peer := ""
	if decision.PeerIP != "" {
		if parsed, parseErr := netip.ParseAddr(decision.PeerIP); parseErr == nil {
			peer = parsed.Unmap().String()
		}
	}
	if err := daemon.repositories.Decisions.Create(context.Background(), store.DecisionEvent{
		ID:                decision.ID,
		OccurredAt:        decision.OccurredAt,
		Mode:              decision.Mode,
		SourceID:          decision.SourceID,
		VHost:             decision.VHost,
		ClientIP:          client.Unmap().String(),
		PeerIP:            peer,
		Family:            addressFamily(client.Unmap()),
		Action:            decision.Action,
		Score:             float64(decision.Score),
		ReasonCode:        decision.ReasonCode,
		ExplanationJSON:   string(explanation),
		PolicyVersionID:   daemon.policySnapshotID,
		EnforcementResult: "not_attempted",
	}); err != nil {
		daemon.logger.Debug("decision_persist_failed",
			slog.String("decision_id", decision.ID),
			slog.String("error", err.Error()),
		)
		return
	}
	daemon.logger.Debug("decision_persisted",
		slog.String("decision_id", decision.ID),
		slog.String("action", decision.Action),
		slog.String("reason_code", decision.ReasonCode),
	)
}

func (daemon *Daemon) processAutomatic(runContext context.Context) {
	defer daemon.workers.Done()
	for {
		select {
		case <-runContext.Done():
			return
		case first := <-daemon.automaticQueue:
			if daemon.currentMode() != config.ModeEnforce {
				daemon.persistDecision(first.Decision)
				_ = daemon.repositories.Decisions.UpdateEnforcement(context.Background(), first.Decision.ID, "skipped", "ineligible", "automatic enforcement mode is no longer active", "", 0)
				continue
			}
			work := []automaticWork{first}
		collecting:
			for len(work) < daemon.automaticBatch {
				select {
				case next := <-daemon.automaticQueue:
					work = append(work, next)
				default:
					break collecting
				}
			}
			requests := make([]mitigation.AutomaticRequest, 0, len(work))
			for _, item := range work {
				daemon.persistDecision(item.Decision)
				requests = append(requests, mitigation.AutomaticRequest{
					DecisionID: item.Decision.ID, Target: item.Decision.ClientIP,
					Duration:   daemon.configuration.Policy.DefaultBanDuration,
					ReasonCode: item.Decision.ReasonCode, Reason: item.Decision.ReasonCode + ": " + item.Decision.Explanation,
					SourceID: item.Decision.SourceID, VHostScope: item.Decision.VHost,
					PolicyVersionID: daemon.policySnapshotID, Actor: mitigation.Actor{ID: "daemon"},
					SourceEligible:    daemon.sourceIsDirect(item.Decision.SourceID),
					PeerMatchesClient: daemon.peerMatchesClient(item.Decision),
					MultipleSignals:   len(item.Decision.Signals) >= 2,
				})
			}
			results := daemon.mitigation.ApplyAutomaticBatch(runContext, requests)
			for index, result := range results {
				banID := ""
				if result.Ban.ID != "" {
					banID = result.Ban.ID
				}
				enforcement := "skipped"
				if result.Applied {
					enforcement = "applied"
				} else if result.Err != nil {
					enforcement = "failed"
				}
				reason := ""
				if result.Err != nil {
					reason = result.Err.Error()
				}
				_ = daemon.repositories.Decisions.UpdateEnforcement(runContext, requests[index].DecisionID, enforcement, result.Eligibility, reason, banID, requests[index].Duration)
				daemon.recordAutomaticOutcome(enforcement)
				daemon.logger.Debug("automatic_result",
					slog.String("decision_id", requests[index].DecisionID),
					slog.String("target", requests[index].Target),
					slog.String("enforcement", enforcement),
					slog.String("eligibility", result.Eligibility),
					slog.String("ban_id", banID),
					slog.String("reason", reason),
				)
			}
		}
	}
}

func (daemon *Daemon) sourceIsDirect(sourceID string) bool {
	for _, source := range daemon.configuration.Sources {
		if source.ID == sourceID {
			return source.Enabled && source.Topology == "direct"
		}
	}
	return false
}

func (daemon *Daemon) peerMatchesClient(decision policy.Decision) bool {
	if !daemon.configuration.Network.EnforceClientIPOnlyWhenPeerMatches || decision.PeerIP == "" {
		return false
	}
	client, clientErr := netip.ParseAddr(decision.ClientIP)
	peer, peerErr := netip.ParseAddr(decision.PeerIP)
	return clientErr == nil && peerErr == nil && client.Unmap() == peer.Unmap()
}

func addressFamily(address netip.Addr) int {
	if address.Is4() {
		return 4
	}
	return 6
}

func blockSummary(ban store.Ban) Block {
	return Block{
		ID:         ban.ID,
		Family:     ban.Family,
		Target:     ban.CIDR,
		State:      ban.State,
		Origin:     ban.Origin,
		ReasonCode: ban.ReasonCode,
		Reason:     ban.ReasonText,
		CreatedBy:  ban.CreatedBy,
		CreatedAt:  ban.CreatedAt,
		AppliedAt:  optionalTime(ban.AppliedAt),
		ExpiresAt:  optionalTime(ban.ExpiresAt),
		RevokedAt:  optionalTime(ban.RevokedAt),
		SyncError:  ban.NFTSyncError,
	}
}

func allowSummary(entry store.AllowEntry) AllowEntry {
	return AllowEntry{ID: entry.ID, Family: entry.Family, Target: entry.CIDR, Reason: entry.Reason, CreatedBy: entry.CreatedBy, CreatedAt: entry.CreatedAt}
}

func userSummary(user store.User) User {
	return User{
		ID:          user.ID,
		Username:    user.Username,
		Role:        user.Role,
		Enabled:     user.Enabled,
		CreatedAt:   user.CreatedAt,
		UpdatedAt:   user.UpdatedAt,
		LastLoginAt: optionalTime(user.LastLoginAt),
	}
}

func (daemon *Daemon) recordFirewallAudit(ctx context.Context, actor mitigation.Actor, at time.Time, operation, targetID, reason, requestID string) error {
	before, _ := json.Marshal(daemon.firewallPlan)
	if err := daemon.repositories.Audit.Record(ctx, store.AuditRecord{
		ID:          uuid.NewString(),
		OccurredAt:  at,
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   operation,
		TargetType:  "firewall_plan",
		TargetID:    targetID,
		Reason:      reason,
		AfterJSON:   string(before),
		RequestID:   requestID,
	}); err != nil {
		return fmt.Errorf("record firewall provisioning audit: %w", err)
	}
	return nil
}
