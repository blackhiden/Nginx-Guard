package firewall

import (
	"strings"
	"testing"
	"time"
)

func TestNewPlanBuildsTypedIPv4AndIPv6TimeoutSets(t *testing.T) {
	t.Parallel()

	plan, err := NewPlan(PlanInput{
		TableName:             DedicatedTableName,
		ChainName:             "input",
		Integration:           IntegrationManagedBaseChain,
		Hook:                  HookInput,
		Priority:              -10,
		IPv4SetName:           "blocked_v4",
		IPv6SetName:           "blocked_v6",
		DefaultTimeout:        10 * time.Minute,
		MaximumElements:       500,
		EligibleDirectSources: 1,
	})
	if err != nil {
		t.Fatalf("NewPlan() returned an error: %v", err)
	}
	if !plan.DryRun || plan.MutationAllowed || len(plan.Sets) != 2 || len(plan.Rules) != 2 {
		t.Fatalf("plan = %#v, want dry-run-only IPv4 and IPv6 sets with matching drop rules", plan)
	}
	if plan.Sets[0].AddressFamily != AddressFamilyIPv4 || plan.Sets[1].AddressFamily != AddressFamilyIPv6 {
		t.Fatalf("sets = %#v, want IPv4 then IPv6", plan.Sets)
	}
}

func TestNewPlanRejectsUnsafeAndIncompatibleDefinitions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input PlanInput
		want  string
	}{
		{
			name:  "different table",
			input: PlanInput{TableName: "filter", ChainName: "input", Integration: IntegrationManagedBaseChain, Hook: HookInput, IPv4SetName: "blocked_v4", IPv6SetName: "blocked_v6", DefaultTimeout: time.Minute, MaximumElements: 1},
			want:  "table name",
		},
		{
			name:  "missing input hook",
			input: PlanInput{TableName: DedicatedTableName, ChainName: "input", Integration: IntegrationManagedBaseChain, Hook: "forward", IPv4SetName: "blocked_v4", IPv6SetName: "blocked_v6", DefaultTimeout: time.Minute, MaximumElements: 1},
			want:  "input hook",
		},
		{
			name:  "duplicate set names",
			input: PlanInput{TableName: DedicatedTableName, ChainName: "input", Integration: IntegrationManualJump, IPv4SetName: "blocked", IPv6SetName: "blocked", DefaultTimeout: time.Minute, MaximumElements: 1},
			want:  "duplicated",
		},
		{
			name:  "unbounded elements",
			input: PlanInput{TableName: DedicatedTableName, ChainName: "input", Integration: IntegrationManualJump, IPv4SetName: "blocked_v4", IPv6SetName: "blocked_v6", DefaultTimeout: time.Minute},
			want:  "maximum elements",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewPlan(test.input)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("NewPlan() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestManualJumpPlanDoesNotDefineBaseHook(t *testing.T) {
	t.Parallel()

	plan, err := NewPlan(PlanInput{
		TableName:       DedicatedTableName,
		ChainName:       "input",
		Integration:     IntegrationManualJump,
		IPv4SetName:     "blocked_v4",
		IPv6SetName:     "blocked_v6",
		DefaultTimeout:  time.Minute,
		MaximumElements: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Integration.Hook != "" || plan.Integration.Priority != nil {
		t.Fatalf("manual-jump integration = %#v, want no base-chain hook or priority", plan.Integration)
	}
}

func TestPlanRejectsMutationFlags(t *testing.T) {
	t.Parallel()

	plan := testPlan(t, IntegrationManagedBaseChain)
	plan.DryRun = false
	plan.MutationAllowed = true
	if err := plan.Validate(); err == nil || !strings.Contains(err.Error(), "dry-run only") {
		t.Fatalf("Validate() error = %v, want dry-run-only rejection", err)
	}
}

func TestPlanRejectsRuleWithWrongSetFamily(t *testing.T) {
	t.Parallel()

	plan := testPlan(t, IntegrationManagedBaseChain)
	plan.Rules[1].SetName = "blocked_v4"
	if err := plan.Validate(); err == nil || !strings.Contains(err.Error(), "matching timeout set") {
		t.Fatalf("Validate() error = %v, want mismatched-rule rejection", err)
	}
}
