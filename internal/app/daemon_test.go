package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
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
