package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/control"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
)

func TestConfigValidateUsesLocalConfiguration(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := strings.Replace(testConfiguration, "/tmp/nginx-guard/access.json", filepath.Join(t.TempDir(), "access.json"), 1)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write configuration: %v", err)
	}

	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"config", "validate", "--file", path}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned an error: %v", err)
	}
	if !strings.Contains(stdout.String(), "configuration valid") {
		t.Fatalf("output = %q, want validation result", stdout.String())
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	t.Parallel()

	if err := Run(context.Background(), []string{"unknown"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("Run() succeeded for unknown command")
	}
}

func TestEventsReplayUsesParserAndReportsInvalidRecords(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "events.jsonl")
	contents := "{\"time\":\"2026-12-06T06:00:00Z\",\"client_ip\":\"203.0.113.10\",\"peer_ip\":\"-\",\"method\":\"GET\",\"uri\":\"/safe?token=hidden\",\"status\":200}\nnot-json\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write replay input: %v", err)
	}
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"events", "replay", "--file", path}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned an error: %v", err)
	}
	if !strings.Contains(stdout.String(), "records=2 accepted=1 invalid=1") || !strings.Contains(stdout.String(), "/safe") {
		t.Fatalf("replay output = %q", stdout.String())
	}
}

func TestPolicyTestReplaysParserAggregationAndEvaluation(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	policyPath := filepath.Join(directory, "policy.yaml")
	inputPath := filepath.Join(directory, "events.jsonl")
	policyContents := `id: replay-test
version: 1
limits:
  max_tracked_keys: 10
  max_events_per_key: 10
  max_paths: 10
rules:
  scope: host
  window: 1m
  signals:
    request_rate: {threshold: 2, weight: 30}
  decision: {observe_score: 30, recommendation_score: 30, require_multiple_signals: false}
`
	inputContents := "{\"time\":\"2026-12-06T06:00:00Z\",\"client_ip\":\"203.0.113.10\",\"peer_ip\":\"-\",\"method\":\"GET\",\"uri\":\"/one\",\"status\":200}\n{\"time\":\"2026-12-06T06:00:01Z\",\"client_ip\":\"203.0.113.10\",\"peer_ip\":\"-\",\"method\":\"GET\",\"uri\":\"/two\",\"status\":200}\n"
	if err := os.WriteFile(policyPath, []byte(policyContents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inputPath, []byte(inputContents), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"policy", "test", "--policy", policyPath, "--input", inputPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned an error: %v", err)
	}
	if !strings.Contains(stdout.String(), "records=2 accepted=2 invalid=0 oversized=0 decisions=2") || !strings.Contains(stdout.String(), "recommend_block") {
		t.Fatalf("policy test output = %q", stdout.String())
	}
}

func TestPolicyCalibrateCountsBenignRecommendationCandidates(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	policyPath := filepath.Join(directory, "policy.yaml")
	inputPath := filepath.Join(directory, "events.jsonl")
	policyContents := `id: calibration-test
version: 1
limits:
  max_tracked_keys: 10
  max_events_per_key: 10
  max_paths: 10
rules:
  scope: host
  window: 1m
  signals:
    request_rate: {threshold: 2, weight: 30}
  decision: {observe_score: 30, recommendation_score: 30, require_multiple_signals: false}
`
	inputContents := "{\"time\":\"2026-12-06T06:00:00Z\",\"client_ip\":\"203.0.113.10\",\"peer_ip\":\"-\",\"method\":\"GET\",\"uri\":\"/one\",\"status\":200}\n{\"time\":\"2026-12-06T06:00:01Z\",\"client_ip\":\"203.0.113.10\",\"peer_ip\":\"-\",\"method\":\"GET\",\"uri\":\"/two\",\"status\":200}\n"
	if err := os.WriteFile(policyPath, []byte(policyContents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inputPath, []byte(inputContents), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"policy", "calibrate", "--policy", policyPath, "--input", inputPath, "--traffic-classification", "benign", "--output", "json"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned an error: %v", err)
	}
	var result calibrationOutput
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode calibration result: %v", err)
	}
	if len(result.InputSHA256) != 64 || result.DecisionsTotal != 2 || result.Recommendations != 1 || result.FalsePositiveCandidates == nil || *result.FalsePositiveCandidates != 1 {
		t.Fatalf("calibration result = %#v", result)
	}
}

func TestPolicyCalibrateDoesNotCallRecommendationsFalsePositivesForUnknownTraffic(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	policyPath := filepath.Join(directory, "policy.yaml")
	inputPath := filepath.Join(directory, "events.jsonl")
	if err := os.WriteFile(policyPath, []byte(`id: calibration-test
version: 1
limits: {max_tracked_keys: 10, max_events_per_key: 10, max_paths: 10}
rules:
  scope: host
  window: 1m
  signals: {request_rate: {threshold: 1, weight: 30}}
  decision: {observe_score: 30, recommendation_score: 30}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inputPath, []byte("{\"time\":\"2026-12-06T06:00:00Z\",\"client_ip\":\"203.0.113.10\",\"peer_ip\":\"-\",\"method\":\"GET\",\"uri\":\"/one\",\"status\":200}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"policy", "calibrate", "--policy", policyPath, "--input", inputPath, "--output", "json"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned an error: %v", err)
	}
	var result calibrationOutput
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode calibration result: %v", err)
	}
	if result.TrafficClassification != "unknown" || result.FalsePositiveCandidates != nil {
		t.Fatalf("calibration result = %#v, want unknown classification without false-positive candidates", result)
	}
}

func TestDecisionsListUsesLocalControlAPI(t *testing.T) {
	t.Parallel()
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := control.NewServer(socketPath, cliStubService{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if shutdownErr := server.Shutdown(ctx); shutdownErr != nil {
			t.Errorf("Shutdown() returned %v", shutdownErr)
		}
		if serveErr := <-done; serveErr != nil {
			t.Errorf("Serve() returned %v", serveErr)
		}
	})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"decisions", "list", "--socket", socketPath, "--action", "observe"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	if !strings.Contains(stdout.String(), "observe_threshold_met") {
		t.Fatalf("decisions output = %q", stdout.String())
	}
}

func TestFirewallCommandsUseLocalControlAPI(t *testing.T) {
	t.Parallel()
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := control.NewServer(socketPath, cliStubService{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if shutdownErr := server.Shutdown(ctx); shutdownErr != nil {
			t.Errorf("Shutdown() returned %v", shutdownErr)
		}
		if serveErr := <-done; serveErr != nil {
			t.Errorf("Serve() returned %v", serveErr)
		}
	})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"firewall", "status", "--socket", socketPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("firewall status returned %v", err)
	}
	if !strings.Contains(stdout.String(), "MUTATION ALLOWED  false") {
		t.Fatalf("firewall status output = %q", stdout.String())
	}
	stdout.Reset()
	if err := Run(context.Background(), []string{"firewall", "plan", "--socket", socketPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("firewall plan returned %v", err)
	}
	if !strings.Contains(stdout.String(), "DRY RUN") || !strings.Contains(stdout.String(), "RULE") || !strings.Contains(stdout.String(), "PREFLIGHT") {
		t.Fatalf("firewall plan output = %q", stdout.String())
	}
}

type cliStubService struct{}

func (cliStubService) Status(context.Context) (app.Status, error)          { return app.Status{}, nil }
func (cliStubService) Sources(context.Context) ([]app.SourceStatus, error) { return nil, nil }
func (cliStubService) Events(context.Context, app.EventFilter) ([]app.EventSummary, error) {
	return nil, nil
}
func (cliStubService) PolicyStatus(context.Context) (app.PolicyStatus, error) {
	return app.PolicyStatus{}, nil
}
func (cliStubService) Decisions(context.Context, app.DecisionFilter) ([]app.DecisionSummary, error) {
	return []app.DecisionSummary{{OccurredAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC), SourceID: "nginx-main", ClientIP: "203.0.113.10", Action: "observe", ReasonCode: "observe_threshold_met"}}, nil
}
func (cliStubService) Diagnostics(context.Context) (app.Diagnostics, error) {
	return app.Diagnostics{}, nil
}
func (cliStubService) FirewallStatus(context.Context) firewall.Status {
	return firewall.DisabledStatus()
}
func (cliStubService) FirewallPlan(context.Context) firewall.PlanResult {
	plan, _ := firewall.NewPlan(firewall.PlanInput{TableName: firewall.DedicatedTableName, ChainName: "input", Integration: firewall.IntegrationManualJump, IPv4SetName: "blocked_v4", IPv6SetName: "blocked_v6", DefaultTimeout: time.Minute, MaximumElements: 1})
	return firewall.PlanResult{Plan: plan, Preflight: firewall.DisabledStatus()}
}

func TestLocalDoctorChecksUnreadableSourceAsDegraded(t *testing.T) {
	t.Parallel()

	configuration, err := config.Parse([]byte(testConfiguration))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	checks := localDoctorChecks(configuration)
	if !hasDegradedCheck(checks) {
		t.Fatal("unreadable configured source did not degrade diagnostics")
	}
}

const testConfiguration = `
version: 1
runtime:
  socket: /tmp/nginx-guard/daemon.sock
  database: /tmp/nginx-guard/guard.db
  log_level: info
  mode: observe
sources:
  - id: nginx-main
    type: file
    path: /tmp/nginx-guard/access.json
    format: nginx_guard_json
    topology: direct
    enabled: true
network:
  protected_cidrs:
    - 127.0.0.0/8
    - ::1/128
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
`
