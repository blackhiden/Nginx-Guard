package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestUpdateStatusUsesLocalControlAPI(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"update", "status", "--socket", socketPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	output := stdout.String()
	for _, want := range []string{"CURRENT VERSION", "v1.0.0", "STAGED VERSION", "v1.1.0", "CHANNEL", "stable", "LAST ERROR", "previous check failed"} {
		if !strings.Contains(output, want) {
			t.Fatalf("update status output = %q, want %q", output, want)
		}
	}
	if strings.Contains(output, "/var/lib/nginx-guard") || strings.Contains(output, "https://") {
		t.Fatalf("update status output leaked a path or URL: %q", output)
	}
}

func TestUpdateCheckUsesLocalControlAPI(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"update", "check", "--socket", socketPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	output := stdout.String()
	for _, want := range []string{"STATUS", "available", "REASON", "newer_release", "MANIFEST VERSION", "v1.1.0", "CHANNEL", "stable"} {
		if !strings.Contains(output, want) {
			t.Fatalf("update check output = %q, want %q", output, want)
		}
	}
}

func TestUpdateDownloadStagesBundleFromReader(t *testing.T) {
	t.Parallel()
	server := &fakeUpdateServer{}
	socketPath := startFakeUpdateServer(t, server)
	var stdout bytes.Buffer
	if err := downloadUpdateFrom(context.Background(), []string{"--socket", socketPath}, &stdout, strings.NewReader("release-bundle")); err != nil {
		t.Fatalf("downloadUpdateFrom() returned %v", err)
	}
	output := stdout.String()
	for _, want := range []string{"STATE", "staged", "VERSION", "v1.1.0", "MANIFEST HASH", "abc123"} {
		if !strings.Contains(output, want) {
			t.Fatalf("update download output = %q, want %q", output, want)
		}
	}
	if got := string(server.bundle()); got != "release-bundle" {
		t.Fatalf("forwarded bundle = %q, want %q", got, "release-bundle")
	}
}

func TestUpdateRollbackRequiresConfirmation(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	err := Run(context.Background(), []string{"update", "rollback", "--socket", socketPath}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "usage: nginx-guard update rollback --yes") {
		t.Fatalf("update rollback without --yes error = %v, want usage error", err)
	}
}

func TestUpdateRollbackUsesLocalControlAPI(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"update", "rollback", "--yes", "--socket", socketPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	output := stdout.String()
	for _, want := range []string{"STATE", "applying", "VERSION", "v1.1.0", "MANIFEST HASH", "abc123"} {
		if !strings.Contains(output, want) {
			t.Fatalf("update rollback output = %q, want %q", output, want)
		}
	}
	if strings.Contains(output, "/var/lib/nginx-guard") || strings.Contains(output, "https://") {
		t.Fatalf("update rollback output leaked a path or URL: %q", output)
	}
}

func TestUpdateRollbackReportsDisabledFeature(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{disabled: true})
	err := Run(context.Background(), []string{"update", "rollback", "--yes", "--socket", socketPath}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "update_disabled") {
		t.Fatalf("update rollback error = %v, want update_disabled", err)
	}
}

func TestUpdateStatusJSONOutputIsStable(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"update", "status", "--socket", socketPath, "--output", "json"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	var response control.UpdateStatusResponse
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatalf("decode update status JSON: %v", err)
	}
	if response.Update.CurrentVersion != "v1.0.0" || response.Update.StagedVersion != "v1.1.0" || response.Update.Channel != "stable" || response.Update.LastError != "previous check failed" {
		t.Fatalf("update status JSON = %#v", response.Update)
	}
}

func TestUpdateCheckReportsDisabledFeature(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{disabled: true})
	err := Run(context.Background(), []string{"update", "check", "--socket", socketPath}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "update_disabled") {
		t.Fatalf("update check error = %v, want update_disabled", err)
	}
}

func TestUpdateRejectsUnknownSubcommand(t *testing.T) {
	t.Parallel()
	err := Run(context.Background(), []string{"update", "bogus"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "usage: nginx-guard update status|check|download|apply|rollback") {
		t.Fatalf("update bogus error = %v, want usage error", err)
	}
}

func TestUpdateApplyRequiresConfirmation(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	err := Run(context.Background(), []string{"update", "apply", "--socket", socketPath}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "usage: nginx-guard update apply --yes") {
		t.Fatalf("update apply without --yes error = %v, want usage error", err)
	}
}

func TestUpdateApplyUsesLocalControlAPI(t *testing.T) {
	t.Parallel()
	server := &fakeUpdateServer{}
	socketPath := startFakeUpdateServer(t, server)
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"update", "apply", "--yes", "--socket", socketPath}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	output := stdout.String()
	for _, want := range []string{"CONFIRMED", "true", "STATE", "applying", "STAGED VERSION", "v1.1.0", "MANIFEST HASH", "abc123"} {
		if !strings.Contains(output, want) {
			t.Fatalf("update apply output = %q, want %q", output, want)
		}
	}
	if strings.Contains(output, "/var/lib/nginx-guard") || strings.Contains(output, "https://") {
		t.Fatalf("update apply output leaked a path or URL: %q", output)
	}
	if !server.applyConfirmed() {
		t.Fatal("update apply did not send confirm: true to the daemon")
	}
}

func TestUpdateApplyReportsDisabledFeature(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{disabled: true})
	err := Run(context.Background(), []string{"update", "apply", "--yes", "--socket", socketPath}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "update_disabled") {
		t.Fatalf("update apply error = %v, want update_disabled", err)
	}
}

func TestUpdateApplyJSONOutputIsStable(t *testing.T) {
	t.Parallel()
	socketPath := startFakeUpdateServer(t, &fakeUpdateServer{})
	var stdout bytes.Buffer
	if err := Run(context.Background(), []string{"update", "apply", "--yes", "--socket", socketPath, "--output", "json"}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run() returned %v", err)
	}
	var response control.UpdateApplyResponse
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatalf("decode update apply JSON: %v", err)
	}
	if response.Apply.State != "applying" || response.Apply.Version != "v1.1.0" || response.Apply.ManifestHash != "abc123" {
		t.Fatalf("update apply JSON = %#v", response.Apply)
	}
}

type fakeUpdateServer struct {
	disabled     bool
	mu           sync.Mutex
	lastBundle   []byte
	applyConfirm bool
}

func (server *fakeUpdateServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/update", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeFakeControlError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		writeFakeControlJSON(writer, control.UpdateStatusResponse{Update: app.UpdateStatus{
			Enabled:        !server.disabled,
			State:          "staged",
			CurrentVersion: "v1.0.0",
			StagedVersion:  "v1.1.0",
			Channel:        "stable",
			LastError:      "previous check failed",
			UpdatedAt:      time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		}})
	})
	mux.HandleFunc("/v1/update/check", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeFakeControlError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if server.disabled {
			writeFakeControlError(writer, http.StatusConflict, "update_disabled")
			return
		}
		writeFakeControlJSON(writer, control.UpdateAvailabilityResponse{Availability: app.UpdateAvailability{
			Status:          "available",
			Reason:          "newer_release",
			CurrentVersion:  "v1.0.0",
			ManifestVersion: "v1.1.0",
			Channel:         "stable",
			CheckedAt:       time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		}})
	})
	mux.HandleFunc("/v1/update/download", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeFakeControlError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if server.disabled {
			writeFakeControlError(writer, http.StatusConflict, "update_disabled")
			return
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			writeFakeControlError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		server.mu.Lock()
		server.lastBundle = body
		server.mu.Unlock()
		writeFakeControlJSON(writer, control.UpdateDownloadResponse{Download: app.UpdateDownloadResult{
			State:        "staged",
			Version:      "v1.1.0",
			ManifestHash: "abc123",
			StagedAt:     time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		}})
	})
	mux.HandleFunc("/v1/update/apply", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeFakeControlError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if server.disabled {
			writeFakeControlError(writer, http.StatusConflict, "update_disabled")
			return
		}
		var body control.UpdateApplyRequest
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			writeFakeControlError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		server.mu.Lock()
		server.applyConfirm = body.Confirm
		server.mu.Unlock()
		writeFakeControlJSON(writer, control.UpdateApplyResponse{Apply: app.UpdateApplyResult{
			State:        "applying",
			Version:      "v1.1.0",
			ManifestHash: "abc123",
			IssuedAt:     time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		}})
	})
	mux.HandleFunc("/v1/update/rollback", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeFakeControlError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if server.disabled {
			writeFakeControlError(writer, http.StatusConflict, "update_disabled")
			return
		}
		writeFakeControlJSON(writer, control.UpdateRollbackResponse{Rollback: app.UpdateRollbackResult{
			State:        "applying",
			Version:      "v1.1.0",
			ManifestHash: "abc123",
			IssuedAt:     time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		}})
	})
	return mux
}

func (server *fakeUpdateServer) bundle() []byte {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]byte(nil), server.lastBundle...)
}

func (server *fakeUpdateServer) applyConfirmed() bool {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.applyConfirm
}

func startFakeUpdateServer(t *testing.T, server *fakeUpdateServer) string {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen on fake control socket: %v", err)
	}
	httpServer := &http.Server{Handler: server.handler()}
	done := make(chan error, 1)
	go func() { done <- httpServer.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown() returned %v", err)
		}
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve() returned %v", err)
		}
	})
	return socketPath
}

func writeFakeControlJSON(writer http.ResponseWriter, value any) {
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(value)
}

func writeFakeControlError(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(control.ErrorResponse{Code: code, Message: code})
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
