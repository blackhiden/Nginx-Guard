package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/source"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

func validSettingsTestConfiguration(t *testing.T) config.Config {
	t.Helper()
	databasePath := filepath.Join(t.TempDir(), "guard.db")
	contents := fmt.Sprintf(`
version: 1
runtime:
  socket: /tmp/nginx-guard/daemon.sock
  database: %s
  log_level: info
  mode: observe
sources:
  - id: nginx-main
    type: file
    path: /tmp/nginx-guard/access.json
    format: nginx_guard_json
    topology: direct
    enabled: true
    default_vhost: example.invalid
ingestion:
  queue_capacity: 128
  max_record_bytes: 65536
  poll_interval: 100ms
  recent_events: 50
network:
  protected_cidrs:
    - 127.0.0.0/8
  trusted_proxies: []
  enforce_client_ip_only_when_peer_matches: true
aggregation:
  window: 60s
  cleanup_interval: 10s
  max_tracked_sources: 100
  max_events_per_source_window: 1000
policy:
  default_action: observe
  minimum_ban_duration: 1m
  default_ban_duration: 10m
  maximum_ban_duration: 24h
  maximum_active_bans: 500
  cooldown: 5m
  rules_file: /tmp/nginx-guard/policies.d
nftables:
  enabled: false
  family: inet
  table: nginx_guard
  chain: input
  hook: input
  priority: -10
  integration: managed_base_chain
  ipv4_set: blocked_v4
  ipv6_set: blocked_v6
metrics:
  enabled: false
  listen: 127.0.0.1:9817
`, databasePath)
	configuration, err := config.Parse([]byte(contents))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	return configuration
}

func TestRuntimeSettingsReportsEffectiveConfigurationAndRestartRequirement(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	initial, err := daemon.RuntimeSettings(context.Background())
	if err != nil {
		t.Fatalf("RuntimeSettings() returned an error: %v", err)
	}
	if initial.NFTablesEnabled || initial.NFTablesSource != "sqlite" || initial.RestartRequired {
		t.Fatalf("initial settings = %#v, want SQLite firewall value without restart requirement", initial)
	}
	if initial.Ingestion.QueueCapacity != 128 || initial.Ingestion.PollIntervalMS != 100 || len(initial.Sources) != 1 || initial.Sources[0].ID != "nginx-main" {
		t.Fatalf("initial settings = %#v, want imported effective ingestion and sources", initial)
	}
	if initial.UpdatedBy != "system:yaml-import" {
		t.Fatalf("initial settings = %#v, want import actor", initial)
	}

	updated, err := daemon.UpdateRuntimeSettings(context.Background(), RuntimeSettingsUpdate{
		NFTablesEnabled: true,
		Ingestion:       IngestionSettingsView{QueueCapacity: 256, MaxRecordBytes: 4096, PollIntervalMS: 50, RecentEvents: 25},
		Sources: []SourceSettingsView{{
			ID: "nginx-fixed", Path: "/var/log/nginx/fixed.json", Enabled: true, Topology: "observe_only", DefaultVHost: "fixed.invalid",
		}},
	}, mitigation.Actor{ID: "user:admin"}, "request-1")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings() returned an error: %v", err)
	}
	if !updated.RestartRequired {
		t.Fatalf("updated settings = %#v, want restart_required", updated)
	}
	if updated.NFTablesSource != "sqlite" || updated.UpdatedBy != "user:admin" {
		t.Fatalf("updated settings = %#v, want sqlite source and actor", updated)
	}
	if !updated.NFTablesEnabled || updated.Ingestion.QueueCapacity != 256 || len(updated.Sources) != 1 || updated.Sources[0].ID != "nginx-fixed" {
		t.Fatalf("updated settings = %#v, want persisted desired values", updated)
	}

	records, err := daemon.Audit(context.Background(), AuditFilter{Operation: "settings.update", Limit: 10})
	if err != nil || len(records) != 1 {
		t.Fatalf("audit records = %#v, %v, want one settings.update record", records, err)
	}
	auditRecords, err := daemon.repositories.Audit.List(context.Background(), store.AuditFilter{Operation: "settings.update", Limit: 10})
	if err != nil || len(auditRecords) != 1 {
		t.Fatalf("stored audit records = %#v, %v, want one settings.update record", auditRecords, err)
	}
	if len(auditRecords[0].BeforeJSON) == 0 || len(auditRecords[0].AfterJSON) == 0 || len(auditRecords[0].BeforeJSON) > maxSettingsAuditBytes || len(auditRecords[0].AfterJSON) > maxSettingsAuditBytes {
		t.Fatalf("settings audit payloads = %q / %q, want bounded before/after JSON", auditRecords[0].BeforeJSON, auditRecords[0].AfterJSON)
	}
	storedRecord, err := daemon.repositories.Configuration.Get(context.Background())
	if err != nil {
		t.Fatalf("Configuration.Get() returned an error: %v", err)
	}
	stored, err := config.UnmarshalStorage([]byte(storedRecord.ConfigJSON))
	if err != nil {
		t.Fatalf("UnmarshalStorage() returned an error: %v", err)
	}
	if len(stored.Network.ProtectedCIDRs) != 1 || stored.Network.ProtectedCIDRs[0] != "127.0.0.0/8" {
		t.Fatalf("stored configuration lost unrelated fields after settings update: %#v", stored.Network)
	}
}

func TestUpdateRuntimeSettingsRejectsInvalidSettings(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	_, err = daemon.UpdateRuntimeSettings(context.Background(), RuntimeSettingsUpdate{
		NFTablesEnabled: false,
		Ingestion:       IngestionSettingsView{QueueCapacity: 0, MaxRecordBytes: 4096, PollIntervalMS: 50, RecentEvents: 25},
		Sources:         []SourceSettingsView{{ID: "nginx-main", Path: "/var/log/nginx/access.json", Enabled: true, Topology: "direct"}},
	}, mitigation.Actor{ID: "user:admin"}, "request-2")
	if !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("UpdateRuntimeSettings() error = %v, want ErrInvalidSettings", err)
	}
	record, err := daemon.repositories.Configuration.Get(context.Background())
	if err != nil {
		t.Fatalf("Configuration.Get() returned an error: %v", err)
	}
	stored, err := config.UnmarshalStorage([]byte(record.ConfigJSON))
	if err != nil {
		t.Fatalf("UnmarshalStorage() returned an error: %v", err)
	}
	if stored.NFTables.Enabled || stored.Ingestion.QueueCapacity != 128 {
		t.Fatalf("stored configuration = %#v, want unchanged configuration after rejection", stored)
	}
}

func TestRequestRestartRequiresConfirmationAndRecordsAudit(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	restarted := make(chan struct{}, 1)
	daemon.SetRestartFunc(func() { restarted <- struct{}{} })

	if err := daemon.RequestRestart(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-3", false); !errors.Is(err, ErrRestartConfirmationRequired) {
		t.Fatalf("RequestRestart(confirm=false) error = %v, want ErrRestartConfirmationRequired", err)
	}
	if err := daemon.RequestRestart(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-4", true); err != nil {
		t.Fatalf("RequestRestart(confirm=true) returned an error: %v", err)
	}
	select {
	case <-restarted:
	case <-time.After(3 * time.Second):
		t.Fatal("restart hook was not called")
	}
	records, err := daemon.Audit(context.Background(), AuditFilter{Operation: "system.restart", Limit: 10})
	if err != nil || len(records) != 1 {
		t.Fatalf("audit records = %#v, %v, want one system.restart record", records, err)
	}
}

func TestRequestRestartUnavailableWithoutHook(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	if err := daemon.RequestRestart(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-5", true); !errors.Is(err, ErrRestartUnavailable) {
		t.Fatalf("RequestRestart() error = %v, want ErrRestartUnavailable", err)
	}
}

func TestIngestionDiagnosticDetailNamesDegradedSources(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	daemon.mu.Lock()
	daemon.started = true
	daemon.sources["nginx-main"] = source.Health{
		SourceID:        "nginx-main",
		State:           "degraded",
		LastErrorCode:   "source_not_found",
		LastErrorDetail: "open /var/log/nginx/access.json: no such file or directory",
		LastErrorAt:     time.Date(2026, 12, 22, 21, 0, 0, 0, time.UTC),
	}
	daemon.mu.Unlock()

	if state := daemon.ingestionDiagnosticState(); state != "warn" {
		t.Fatalf("ingestionDiagnosticState() = %q, want warn", state)
	}
	detail := daemon.ingestionDiagnosticDetail()
	for _, want := range []string{"nginx-main", "source_not_found", "no such file or directory", "2026-12-22T21:00:00Z"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("ingestionDiagnosticDetail() = %q, want %q", detail, want)
		}
	}
}

func TestConfigurationEquivalentForApplyIgnoresModeOnly(t *testing.T) {
	t.Parallel()

	left := validSettingsTestConfiguration(t)
	right := left
	right.Runtime.Mode = config.ModeEnforce
	if !configurationEquivalentForApply(left, right) {
		t.Fatal("configurationEquivalentForApply() = false, want true when only mode differs")
	}
	right.NFTables.Enabled = !right.NFTables.Enabled
	if configurationEquivalentForApply(left, right) {
		t.Fatal("configurationEquivalentForApply() = true, want false when stored configuration differs")
	}
}

func TestUpdateRuntimeSettingsPersistsDetectionPolicyAndBumpsVersion(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	initial, err := daemon.RuntimeSettings(context.Background())
	if err != nil {
		t.Fatalf("RuntimeSettings() returned an error: %v", err)
	}
	if initial.Policy.Source != "builtin" || initial.Policy.ID != "m2-observe-default" || initial.Policy.Version != 1 {
		t.Fatalf("initial policy settings = %#v, want builtin default document", initial.Policy)
	}

	policyUpdate := PolicySettingsUpdate{
		Scope:                     "host",
		WindowSeconds:             60,
		RequestRate:               &PolicySignalSettingsView{Threshold: 90, Weight: 30},
		PathDiversity:             &PolicySignalSettingsView{Threshold: 15, Weight: 25},
		StatusRatios:              []PolicyStatusRatioSettingsView{{Status: 404, Threshold: 0.4, Weight: 30}},
		ObserveScore:              25,
		RecommendationScore:       70,
		RequireMultipleSignals:    true,
		MinimumBanDurationSeconds: 120,
		DefaultBanDurationSeconds: 600,
		MaximumBanDurationSeconds: 3600,
		CooldownSeconds:           300,
		MaximumActiveBans:         500,
	}
	baseUpdate := RuntimeSettingsUpdate{
		Ingestion: IngestionSettingsView{QueueCapacity: 128, MaxRecordBytes: 65536, PollIntervalMS: 100, RecentEvents: 50},
		Sources:   []SourceSettingsView{{ID: "nginx-main", Path: "/tmp/nginx-guard/access.json", Enabled: true, Topology: "direct"}},
		Policy:    &policyUpdate,
	}
	updated, err := daemon.UpdateRuntimeSettings(context.Background(), baseUpdate, mitigation.Actor{ID: "user:admin"}, "request-policy-1")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings() returned an error: %v", err)
	}
	if updated.Policy.Source != "sqlite" || updated.Policy.Version != 2 || updated.Policy.WindowSeconds != 60 {
		t.Fatalf("updated policy settings = %#v, want sqlite policy version 2", updated.Policy)
	}
	if updated.Policy.RequestRate == nil || updated.Policy.RequestRate.Threshold != 90 || len(updated.Policy.StatusRatios) != 1 || updated.Policy.StatusRatios[0].Status != 404 {
		t.Fatalf("updated policy signals = %#v, want persisted signals", updated.Policy)
	}
	if updated.Policy.DefaultBanDurationSeconds != 600 || updated.Policy.CooldownSeconds != 300 || updated.Policy.MaximumActiveBans != 500 {
		t.Fatalf("updated mitigation bounds = %#v, want persisted bounds", updated.Policy)
	}
	if !updated.RestartRequired {
		t.Fatal("updated settings did not report restart_required")
	}

	// Repeating the same policy keeps the version stable.
	unchanged, err := daemon.UpdateRuntimeSettings(context.Background(), baseUpdate, mitigation.Actor{ID: "user:admin"}, "request-policy-2")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings(repeat) returned an error: %v", err)
	}
	if unchanged.Policy.Version != 2 {
		t.Fatalf("unchanged policy version = %d, want 2", unchanged.Policy.Version)
	}

	// An invalid policy is rejected and leaves the stored document unchanged.
	invalidPolicy := policyUpdate
	invalidPolicy.WindowSeconds = 0
	invalidUpdate := baseUpdate
	invalidUpdate.Policy = &invalidPolicy
	if _, err := daemon.UpdateRuntimeSettings(context.Background(), invalidUpdate, mitigation.Actor{ID: "user:admin"}, "request-policy-3"); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("UpdateRuntimeSettings(invalid policy) error = %v, want ErrInvalidSettings", err)
	}
	storedRecord, err := daemon.repositories.Configuration.Get(context.Background())
	if err != nil {
		t.Fatalf("Configuration.Get() returned an error: %v", err)
	}
	stored, err := config.UnmarshalStorage([]byte(storedRecord.ConfigJSON))
	if err != nil {
		t.Fatalf("UnmarshalStorage() returned an error: %v", err)
	}
	if stored.Policy.Rules == nil || stored.Policy.Rules.Version != 2 {
		t.Fatalf("stored policy rules = %#v, want persisted version 2", stored.Policy.Rules)
	}
}
