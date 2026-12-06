// Package app composes daemon lifecycle and read-only application services.
package app

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"os"
	"sync"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/build"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/event"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	firenftables "github.com/nginx-guard/nginx-guard/internal/firewall/nftables"
	"github.com/nginx-guard/nginx-guard/internal/pipeline"
	"github.com/nginx-guard/nginx-guard/internal/policy"
	"github.com/nginx-guard/nginx-guard/internal/source"
	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
	store "github.com/nginx-guard/nginx-guard/internal/store/sqlite"
)

// Daemon owns daemon-local dependencies and read-only foundation services.
type Daemon struct {
	configuration config.Config
	database      *sql.DB
	startedAt     time.Time
	queue         *pipeline.Queue
	events        *event.Buffer
	evaluator     *policy.Evaluator
	decisions     *policy.Buffer
	firewallPlan  firewall.Plan
	firewall      firewall.Inspector
	firewallOn    bool

	mu             sync.RWMutex
	sources        map[string]source.Health
	sourceCounters map[string]sourceCounters
	started        bool
	cancel         context.CancelFunc
	workers        sync.WaitGroup
}

type sourceCounters struct {
	eventsTotal          uint64
	decisionsTotal       uint64
	recommendationsTotal uint64
	invalidByCode        map[string]uint64
	lastEventAt          time.Time
}

const maxEventSnapshot = 500

// New opens daemon-owned dependencies and runs migrations before serving requests.
func New(ctx context.Context, configuration config.Config) (*Daemon, error) {
	if configuration.Runtime.Mode != config.ModeObserve {
		return nil, fmt.Errorf("unsupported runtime mode %q: this foundation supports observe mode only", configuration.Runtime.Mode)
	}
	firewallPlan, err := buildFirewallPlan(configuration)
	if err != nil {
		return nil, fmt.Errorf("build firewall plan: %w", err)
	}

	database, err := store.Open(ctx, configuration.Runtime.Database)
	if err != nil {
		return nil, err
	}

	document, err := loadPolicy(configuration.Policy.RulesFile)
	if err != nil {
		database.Close()
		return nil, err
	}
	evaluator, err := policy.NewEvaluator(document)
	if err != nil {
		database.Close()
		return nil, fmt.Errorf("create policy evaluator: %w", err)
	}

	decisionCapacity := configuration.Policy.RecentDecisions
	if decisionCapacity <= 0 {
		decisionCapacity = 512
	}
	daemon := &Daemon{
		configuration:  configuration,
		database:       database,
		startedAt:      time.Now().UTC(),
		queue:          pipeline.NewQueue(configuration.Ingestion.QueueCapacity),
		events:         event.NewBuffer(configuration.Ingestion.RecentEvents),
		evaluator:      evaluator,
		decisions:      policy.NewBuffer(decisionCapacity),
		firewallPlan:   firewallPlan,
		firewallOn:     configuration.NFTables.Enabled,
		sources:        initialSourceHealth(configuration.Sources),
		sourceCounters: initialSourceCounters(configuration.Sources),
	}
	if configuration.NFTables.Enabled {
		daemon.firewall = firenftables.NewAdapter()
	}
	return daemon, nil
}

// Start begins observe-only source ingestion and returns after workers are running.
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
	go daemon.expirePolicyState(context)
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
	if cancel != nil {
		cancel()
		daemon.workers.Wait()
	}
	if daemon.database == nil {
		return nil
	}
	return daemon.database.Close()
}

// Status returns the current observe-only daemon state.
func (daemon *Daemon) Status(ctx context.Context) (Status, error) {
	if err := daemon.database.PingContext(ctx); err != nil {
		return Status{}, fmt.Errorf("check database health: %w", err)
	}

	serviceState := "ready"
	if daemon.ingestionState() == "degraded" {
		serviceState = "degraded"
	}
	firewallStatus := daemon.FirewallStatus(ctx)
	return Status{
		Version:   build.Version,
		StartedAt: daemon.startedAt,
		Mode:      daemon.configuration.Runtime.Mode,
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
		Enforcement: EnforcementStatus{
			State:  "unavailable",
			Reason: "M3 provides inspection and dry-run planning only; no firewall mutation is available",
		},
	}, nil
}

// FirewallStatus inspects the configured dedicated table without modifying nftables.
func (daemon *Daemon) FirewallStatus(ctx context.Context) firewall.Status {
	if !daemon.firewallOn || daemon.firewall == nil {
		return firewall.DisabledStatus()
	}
	status, err := daemon.firewall.Inspect(ctx, daemon.firewallPlan)
	if err != nil {
		return firewall.UnavailableStatus()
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

// PolicyStatus returns the active in-memory observe-only policy state.
func (daemon *Daemon) PolicyStatus(_ context.Context) (PolicyStatus, error) {
	document := daemon.evaluator.Document()
	stats := daemon.evaluator.Stats()
	return PolicyStatus{
		ID:               document.ID,
		Version:          document.Version,
		Mode:             daemon.configuration.Runtime.Mode,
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
			OccurredAt:    value.OccurredAt,
			PolicyID:      value.PolicyID,
			PolicyVersion: value.PolicyVersion,
			SourceID:      value.SourceID,
			VHost:         value.VHost,
			Scope:         value.Scope,
			ClientIP:      value.ClientIP,
			PeerIP:        value.PeerIP,
			Action:        value.Action,
			Score:         value.Score,
			ReasonCode:    value.ReasonCode,
			Explanation:   value.Explanation,
			Signals:       signals,
		})
	}
	return summaries, nil
}

// Diagnostics reports current foundation checks without changing firewall state.
func (daemon *Daemon) Diagnostics(ctx context.Context) (Diagnostics, error) {
	firewallStatus := daemon.FirewallStatus(ctx)
	checks := []Check{
		{Name: "configuration", State: "pass", Detail: "configuration was strictly validated before startup"},
		{Name: "operating_mode", State: "pass", Detail: "daemon is running in observe mode"},
		{Name: "database", State: "pass", Detail: "SQLite migrations and foreign-key enforcement are ready"},
		{Name: "ingestion", State: daemon.ingestionDiagnosticState(), Detail: daemon.ingestionDiagnosticDetail()},
		{Name: "firewall", State: firewallDiagnosticState(firewallStatus.State), Detail: firewallStatus.Table.Detail},
	}
	if err := daemon.database.PingContext(ctx); err != nil {
		checks[2] = Check{Name: "database", State: "fail", Detail: "database health check failed"}
		return Diagnostics{Overall: "degraded", Checks: checks}, fmt.Errorf("check database health: %w", err)
	}
	overall := "ready"
	if daemon.ingestionState() == "degraded" {
		overall = "degraded"
	}
	return Diagnostics{Overall: overall, Checks: checks}, nil
}

func (daemon *Daemon) consume(context context.Context, parsers map[string]*nginxsource.Parser) {
	defer daemon.workers.Done()
	for {
		select {
		case <-context.Done():
			return
		case record := <-daemon.queue.Records():
			parser, exists := parsers[record.SourceID]
			if !exists {
				continue
			}
			parsed, err := parser.Parse(record)
			if err != nil {
				daemon.recordInvalid(record.SourceID, nginxsource.ErrorCode(err))
				continue
			}
			daemon.events.Add(parsed)
			daemon.recordEvent(parsed.SourceID, parsed.ReceivedAt)
			decision, decisionErr := daemon.evaluator.Evaluate(parsed)
			if decisionErr != nil {
				continue
			}
			daemon.decisions.Add(decision)
			daemon.recordDecision(parsed.SourceID, decision.Action)
		}
	}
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
		}
	}
}

func loadPolicy(path string) (policy.Document, error) {
	if _, err := os.Stat(path); err == nil {
		document, loadErr := policy.LoadFile(path)
		if loadErr != nil {
			return policy.Document{}, fmt.Errorf("load policy: %w", loadErr)
		}
		return document, nil
	} else if !os.IsNotExist(err) {
		return policy.Document{}, fmt.Errorf("inspect policy path: %w", err)
	}
	return policy.DefaultDocument(), nil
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
		return "one or more source readers have temporary errors"
	case "starting":
		return "source workers are starting"
	default:
		return "source ingestion has not started"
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
