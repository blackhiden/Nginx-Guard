package app

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/policy"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

func TestNewUsesDurableObserveModeForFreshDatabase(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{config.ModeObserve, config.ModeManual, config.ModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			configuration := config.Config{
				Runtime: config.RuntimeConfig{Mode: mode, Database: filepath.Join(t.TempDir(), "guard.db")},
				Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
			}
			daemon, err := New(context.Background(), configuration)
			if err != nil {
				t.Fatalf("New() returned an error: %v", err)
			}
			t.Cleanup(func() { _ = daemon.Close() })
			if daemon.configuration.Runtime.Mode != config.ModeObserve {
				t.Fatalf("fresh database mode = %q, want observe", daemon.configuration.Runtime.Mode)
			}
		})
	}
}

func TestNewEnabledFirewallIsPlanAndInspectionOnly(t *testing.T) {
	t.Parallel()

	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
		NFTables: config.NFTablesConfig{
			Enabled:     true,
			Family:      "inet",
			Table:       firewall.DedicatedTableName,
			Chain:       "input",
			Hook:        "input",
			Priority:    -10,
			Integration: "managed_base_chain",
			IPv4Set:     "blocked_v4",
			IPv6Set:     "blocked_v6",
		},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	plan := daemon.FirewallPlan(context.Background()).Plan
	if !plan.DryRun || plan.MutationAllowed {
		t.Fatalf("plan = %#v, want inspection and dry-run only", plan)
	}
}

func TestNewPersistsPolicySnapshotAndDecisionReference(t *testing.T) {
	t.Parallel()

	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	var activeSnapshots int
	if err := daemon.database.QueryRow("SELECT COUNT(*) FROM policy_versions WHERE active = 1").Scan(&activeSnapshots); err != nil {
		t.Fatalf("count active policy snapshots: %v", err)
	}
	if activeSnapshots != 1 || daemon.policySnapshotID == "" {
		t.Fatalf("active snapshots = %d, snapshot id = %q", activeSnapshots, daemon.policySnapshotID)
	}
	daemon.persistDecision(policy.Decision{
		OccurredAt:  time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		PolicyID:    "test",
		SourceID:    "nginx-main",
		ClientIP:    "203.0.113.8",
		Action:      policy.ActionObserve,
		ReasonCode:  policy.ReasonObserveThreshold,
		Explanation: "bounded test decision",
	})
	var clientIP, policyVersionID string
	if err := daemon.database.QueryRow("SELECT client_ip, policy_version_id FROM decision_events").Scan(&clientIP, &policyVersionID); err != nil {
		t.Fatalf("read durable decision: %v", err)
	}
	if clientIP != "203.0.113.8" || policyVersionID != daemon.policySnapshotID {
		t.Fatalf("durable decision = client %q policy %q", clientIP, policyVersionID)
	}
}

func TestPersistDecisionStoresBoundedThreatEnrichmentInExistingExplanation(t *testing.T) {
	t.Parallel()

	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	daemon.persistDecision(policy.Decision{
		ID:          "decision-threat",
		OccurredAt:  time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		SourceID:    "nginx-main",
		ClientIP:    "203.0.113.8",
		Action:      policy.ActionAllow,
		ReasonCode:  policy.ReasonNoThreshold,
		Explanation: "no threshold",
		ThreatMatches: []policy.ThreatMatch{{
			Source:    "reviewed-feed",
			Indicator: "203.0.113.8/32",
			ExpiresAt: time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC),
		}},
	})
	var explanation string
	if err := daemon.database.QueryRow("SELECT explanation_json FROM decision_events WHERE id = ?", "decision-threat").Scan(&explanation); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(explanation, "reviewed-feed") || !strings.Contains(explanation, "203.0.113.8/32") {
		t.Fatalf("explanation = %s, want bounded threat metadata", explanation)
	}
}

func TestModeTransitionPersistsAndAuditsManualMode(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "guard.db")
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: path},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := daemon.SetMode(context.Background(), config.ModeManual, mitigation.Actor{ID: "local:1000"}, "mode-change"); err != nil {
		t.Fatalf("SetMode() returned an error: %v", err)
	}
	if daemon.currentMode() != config.ModeManual {
		t.Fatalf("effective mode = %q, want manual", daemon.currentMode())
	}
	if err := daemon.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if restarted.currentMode() != config.ModeManual {
		t.Fatalf("restarted mode = %q, want manual", restarted.currentMode())
	}
	var operation string
	if err := restarted.database.QueryRow("SELECT operation FROM audit_log WHERE operation = 'policy.mode.change'").Scan(&operation); err != nil {
		t.Fatalf("read mode audit: %v", err)
	}
}

func TestUpdateServiceDisabledByDefault(t *testing.T) {
	t.Parallel()

	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	status, err := daemon.UpdateStatus(context.Background())
	if err != nil {
		t.Fatalf("UpdateStatus() returned an error: %v", err)
	}
	if status.Enabled || status.State != store.UpdateStateDisabled {
		t.Fatalf("UpdateStatus() = %#v, want disabled", status)
	}
	if _, err := daemon.CheckUpdate(context.Background(), mitigation.Actor{ID: "local:1000"}, "check"); !errors.Is(err, ErrUpdateDisabled) {
		t.Fatalf("CheckUpdate() error = %v, want ErrUpdateDisabled", err)
	}
	if _, err := daemon.DownloadUpdate(context.Background(), mitigation.Actor{ID: "local:1000"}, "download", strings.NewReader("bundle")); !errors.Is(err, ErrUpdateDisabled) {
		t.Fatalf("DownloadUpdate() error = %v, want ErrUpdateDisabled", err)
	}
	if _, err := daemon.ApplyUpdate(context.Background(), mitigation.Actor{ID: "local:1000"}, "apply", true); !errors.Is(err, ErrUpdateDisabled) {
		t.Fatalf("ApplyUpdate() error = %v, want ErrUpdateDisabled", err)
	}
}

func TestUpdateStatusReturnsDurableStateWithoutPaths(t *testing.T) {
	t.Parallel()

	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	if err := daemon.repositories.Update.SetState(context.Background(), store.UpdateState{
		CurrentVersion: "v1.0.0",
		StagedVersion:  "v1.1.0",
		StagedPath:     "/var/lib/nginx-guard/updates/versions/v1.1.0",
		State:          store.UpdateStateStaged,
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SetState() returned an error: %v", err)
	}
	status, err := daemon.UpdateStatus(context.Background())
	if err != nil {
		t.Fatalf("UpdateStatus() returned an error: %v", err)
	}
	if status.StagedVersion != "v1.1.0" || status.State != store.UpdateStateStaged {
		t.Fatalf("UpdateStatus() = %#v, want staged v1.1.0", status)
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "/var/lib") {
		t.Fatalf("UpdateStatus() exposed a filesystem path: %s", encoded)
	}
}
