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
	if initial.NFTablesEnabled || initial.NFTablesSource != "yaml" || initial.RestartRequired {
		t.Fatalf("initial settings = %#v, want YAML firewall value without restart requirement", initial)
	}
	if initial.Ingestion.QueueCapacity != 128 || initial.Ingestion.PollIntervalMS != 100 || len(initial.Sources) != 1 || initial.Sources[0].ID != "nginx-main" {
		t.Fatalf("initial settings = %#v, want effective YAML ingestion and sources", initial)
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
	if updated.NFTablesSource != "webui" || updated.UpdatedBy != "user:admin" {
		t.Fatalf("updated settings = %#v, want webui source and actor", updated)
	}
	if !updated.NFTablesEnabled || updated.Ingestion.QueueCapacity != 256 || len(updated.Sources) != 1 || updated.Sources[0].ID != "nginx-fixed" {
		t.Fatalf("updated settings = %#v, want persisted desired values", updated)
	}

	records, err := daemon.Audit(context.Background(), AuditFilter{Operation: "settings.update", Limit: 10})
	if err != nil || len(records) != 1 {
		t.Fatalf("audit records = %#v, %v, want one settings.update record", records, err)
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
	settings, err := daemon.repositories.Settings.Get(context.Background())
	if err != nil {
		t.Fatalf("Settings.Get() returned an error: %v", err)
	}
	if settings.NFTablesEnabled != nil || settings.QueueCapacity != nil {
		t.Fatalf("stored settings = %#v, want no persisted overrides after rejection", settings)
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

func TestRuntimeSettingsEqualComparesOverrides(t *testing.T) {
	t.Parallel()

	enabled := true
	left := store.RuntimeSettings{NFTablesEnabled: &enabled, Sources: []store.SourceOverride{{ID: "nginx-main"}}}
	right := store.RuntimeSettings{NFTablesEnabled: &enabled, Sources: []store.SourceOverride{{ID: "nginx-main"}}}
	if !runtimeSettingsEqual(left, right) {
		t.Fatal("runtimeSettingsEqual() = false, want true for equal overrides")
	}
	right.Sources[0].Path = "/var/log/nginx/other.json"
	if runtimeSettingsEqual(left, right) {
		t.Fatal("runtimeSettingsEqual() = true, want false for changed source path")
	}
}
