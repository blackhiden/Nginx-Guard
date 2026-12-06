package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/policy"
)

func TestNewRejectsUnsupportedMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		configuration config.Config
		want          string
	}{
		{
			name: "manual mode",
			configuration: config.Config{
				Runtime: config.RuntimeConfig{Mode: config.ModeManual},
			},
			want: "supports observe mode only",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(context.Background(), test.configuration)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("New() error = %v, want %q", err, test.want)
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
