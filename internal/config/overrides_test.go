package config

import (
	"strings"
	"testing"
	"time"
)

func TestApplyOverridesReturnsUnchangedConfigurationWithoutOverrides(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	updated, err := configuration.ApplyOverrides(Overrides{})
	if err != nil {
		t.Fatalf("ApplyOverrides() returned an error: %v", err)
	}
	if updated.NFTables.Enabled != configuration.NFTables.Enabled || updated.Ingestion != configuration.Ingestion || len(updated.Sources) != len(configuration.Sources) {
		t.Fatalf("ApplyOverrides() changed the configuration without overrides: %#v", updated)
	}
}

func TestApplyOverridesAppliesFirewallIngestionAndSources(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	enabled := true
	queueCapacity := 256
	maxRecordBytes := 4096
	pollInterval := 50 * time.Millisecond
	recentEvents := 25
	updated, err := configuration.ApplyOverrides(Overrides{
		NFTablesEnabled: &enabled,
		QueueCapacity:   &queueCapacity,
		MaxRecordBytes:  &maxRecordBytes,
		PollInterval:    &pollInterval,
		RecentEvents:    &recentEvents,
		Sources: []SourceConfig{{
			ID:           "nginx-fixed",
			Type:         "file",
			Path:         "/var/log/nginx/fixed.json",
			Format:       "nginx_guard_json",
			Topology:     "observe_only",
			Enabled:      true,
			DefaultVHost: "fixed.invalid",
		}},
	})
	if err != nil {
		t.Fatalf("ApplyOverrides() returned an error: %v", err)
	}
	if !updated.NFTables.Enabled || updated.Ingestion.QueueCapacity != 256 || updated.Ingestion.MaxRecordBytes != 4096 || updated.Ingestion.PollInterval != 50*time.Millisecond || updated.Ingestion.RecentEvents != 25 {
		t.Fatalf("ApplyOverrides() did not apply ingestion overrides: %#v", updated)
	}
	if len(updated.Sources) != 1 || updated.Sources[0].ID != "nginx-fixed" {
		t.Fatalf("ApplyOverrides() did not apply source overrides: %#v", updated.Sources)
	}
	if configuration.NFTables.Enabled || configuration.Ingestion.QueueCapacity != 128 || configuration.Sources[0].ID != "nginx-main" {
		t.Fatalf("ApplyOverrides() mutated the receiver: %#v", configuration)
	}
}

func TestApplyOverridesRejectsInvalidValues(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	invalidQueue := 0
	if _, err := configuration.ApplyOverrides(Overrides{QueueCapacity: &invalidQueue}); err == nil || !strings.Contains(err.Error(), "ingestion.queue_capacity") {
		t.Fatalf("ApplyOverrides() error = %v, want queue capacity validation error", err)
	}
	if _, err := configuration.ApplyOverrides(Overrides{Sources: []SourceConfig{}}); err == nil || !strings.Contains(err.Error(), "at least one source") {
		t.Fatalf("ApplyOverrides() error = %v, want source validation error", err)
	}
}
