package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
)

func TestDaemonIngestsCanonicalEventsAndCountsInvalidRecords(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	logPath := filepath.Join(directory, "access.json")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatalf("create log source: %v", err)
	}
	configuration := config.Config{
		Runtime: config.RuntimeConfig{
			Database: filepath.Join(directory, "guard.db"),
			Mode:     config.ModeObserve,
		},
		Sources: []config.SourceConfig{{
			ID:           "nginx-main",
			Type:         "file",
			Path:         logPath,
			Format:       "nginx_guard_json",
			Topology:     "direct",
			Enabled:      true,
			DefaultVHost: "fallback.example.invalid",
		}},
		Ingestion: config.IngestionConfig{
			QueueCapacity:  8,
			MaxRecordBytes: 1024,
			PollInterval:   10 * time.Millisecond,
			RecentEvents:   4,
		},
		Policy: config.PolicyConfig{RecentDecisions: 4},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() {
		if err := daemon.Close(); err != nil {
			t.Errorf("Close() returned an error: %v", err)
		}
	})
	if err := daemon.Start(context.Background()); err != nil {
		t.Fatalf("Start() returned an error: %v", err)
	}

	waitForApp(t, func() bool {
		sources, err := daemon.Sources(context.Background())
		return err == nil && len(sources) == 1 && sources[0].State == "ready"
	})
	appendLog(t, logPath, `{"time":"2026-12-06T06:00:00Z","client_ip":"203.0.113.10","peer_ip":"203.0.113.10","server_name":"www.example.invalid","method":"GET","uri":"/account?token=redacted","status":200}`+"\n")
	appendLog(t, logPath, "not-json\n")

	waitForApp(t, func() bool {
		sources, err := daemon.Sources(context.Background())
		return err == nil && sources[0].EventsTotal == 1 && sources[0].InvalidTotal == 1
	})
	events, err := daemon.Events(context.Background(), EventFilter{Limit: 10})
	if err != nil {
		t.Fatalf("Events() returned an error: %v", err)
	}
	if len(events) != 1 || events[0].URIPath != "/account" || events[0].ClientIP != "203.0.113.10" {
		t.Fatalf("Events() = %#v, want canonical query-free event", events)
	}
	status, err := daemon.Status(context.Background())
	if err != nil {
		t.Fatalf("Status() returned an error: %v", err)
	}
	if status.Health.Ingestion != "running" || status.Queue.Capacity != 8 {
		t.Fatalf("Status() = %#v, want running ingestion with configured queue", status)
	}
	if capped, err := daemon.Events(context.Background(), EventFilter{Limit: 1000}); err != nil || len(capped) > 500 {
		t.Fatalf("Events() did not enforce bounded response: len=%d err=%v", len(capped), err)
	}
	decisions, err := daemon.Decisions(context.Background(), DecisionFilter{Limit: 10})
	if err != nil || len(decisions) != 1 || decisions[0].Action != "allow" {
		t.Fatalf("Decisions() = %#v, %v; want one bounded allow decision", decisions, err)
	}
	sources, err := daemon.Sources(context.Background())
	if err != nil || sources[0].DecisionsTotal != 1 || sources[0].Recommendations != 0 {
		t.Fatalf("Sources() = %#v, %v; want source decision counters", sources, err)
	}
}

func TestDaemonAddsThreatIntelEnrichmentWithoutChangingPolicyAction(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	logPath := filepath.Join(directory, "access.json")
	feedPath := filepath.Join(directory, "threat.jsonl")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feedPath, []byte(`{"indicator":"203.0.113.10","source":"reviewed-feed","expires_at":"2099-01-01T00:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemon, err := New(context.Background(), config.Config{
		Runtime:     config.RuntimeConfig{Database: filepath.Join(directory, "guard.db"), Mode: config.ModeObserve},
		Sources:     []config.SourceConfig{{ID: "nginx-main", Type: "file", Path: logPath, Format: "nginx_guard_json", Topology: "direct", Enabled: true}},
		Ingestion:   config.IngestionConfig{QueueCapacity: 8, MaxRecordBytes: 1024, PollInterval: 10 * time.Millisecond, RecentEvents: 4},
		ThreatIntel: config.ThreatIntelligenceConfig{Enabled: true, Path: feedPath, ReloadInterval: time.Minute, MaxIndicators: 10, MaxRecordBytes: 1024},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	if err := daemon.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitForApp(t, func() bool {
		sources, sourceErr := daemon.Sources(context.Background())
		return sourceErr == nil && len(sources) == 1 && sources[0].State == "ready"
	})
	appendLog(t, logPath, `{"time":"2026-12-07T12:00:00Z","client_ip":"203.0.113.10","peer_ip":"203.0.113.10","method":"GET","uri":"/safe","status":200}`+"\n")
	waitForApp(t, func() bool {
		decisions, decisionErr := daemon.Decisions(context.Background(), DecisionFilter{Limit: 4})
		return decisionErr == nil && len(decisions) == 1 && len(decisions[0].ThreatMatches) == 1
	})
	decisions, err := daemon.Decisions(context.Background(), DecisionFilter{Limit: 4})
	if err != nil {
		t.Fatal(err)
	}
	if decisions[0].Action != "allow" || decisions[0].Score != 0 || decisions[0].ThreatMatches[0].Source != "reviewed-feed" {
		t.Fatalf("decision = %#v, want unchanged allow action with enrichment", decisions[0])
	}
	status, err := daemon.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.ThreatIntel.State != "ready" || status.ThreatIntel.IndicatorCount != 1 {
		t.Fatalf("threat-intelligence status = %#v", status.ThreatIntel)
	}
}

func TestDaemonObservesMultipleSourcesConcurrently(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	firstPath := filepath.Join(directory, "first.json")
	secondPath := filepath.Join(directory, "second.json")
	for _, path := range []string{firstPath, secondPath} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("create source %q: %v", path, err)
		}
	}
	daemon, err := New(context.Background(), config.Config{
		Runtime: config.RuntimeConfig{Database: filepath.Join(directory, "guard.db"), Mode: config.ModeObserve},
		Sources: []config.SourceConfig{
			{ID: "first", Type: "file", Path: firstPath, Format: "nginx_guard_json", Topology: "direct", Enabled: true},
			{ID: "second", Type: "file", Path: secondPath, Format: "nginx_guard_json", Topology: "observe_only", Enabled: true},
		},
		Ingestion: config.IngestionConfig{QueueCapacity: 8, MaxRecordBytes: 1024, PollInterval: 10 * time.Millisecond, RecentEvents: 4},
	})
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() {
		if err := daemon.Close(); err != nil {
			t.Errorf("Close() returned an error: %v", err)
		}
	})
	if err := daemon.Start(context.Background()); err != nil {
		t.Fatalf("Start() returned an error: %v", err)
	}

	waitForApp(t, func() bool {
		sources, err := daemon.Sources(context.Background())
		return err == nil && len(sources) == 2 && sources[0].State == "ready" && sources[1].State == "ready"
	})
	appendLog(t, firstPath, `{"time":"2026-12-06T06:00:00Z","client_ip":"203.0.113.20","peer_ip":"-","method":"GET","uri":"/first","status":200}`+"\n")
	appendLog(t, secondPath, `{"time":"2026-12-06T06:00:01Z","client_ip":"2001:db8::20","peer_ip":"-","method":"GET","uri":"/second","status":204}`+"\n")

	waitForApp(t, func() bool {
		sources, err := daemon.Sources(context.Background())
		return err == nil && sources[0].EventsTotal == 1 && sources[1].EventsTotal == 1
	})
	events, err := daemon.Events(context.Background(), EventFilter{Limit: 10})
	if err != nil {
		t.Fatalf("Events() returned an error: %v", err)
	}
	if len(events) != 2 || events[0].SourceID == events[1].SourceID {
		t.Fatalf("Events() = %#v, want one event from each source", events)
	}
}

func appendLog(t *testing.T, path, contents string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open log source: %v", err)
	}
	defer file.Close()
	if _, err := file.WriteString(contents); err != nil {
		t.Fatalf("append log source: %v", err)
	}
}

func waitForApp(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for daemon state")
}
