package firewall

import (
	"testing"
	"time"
)

func TestAssessRecognizesOnlyExactStructuralCandidate(t *testing.T) {
	t.Parallel()

	plan := testPlan(t, IntegrationManagedBaseChain)
	plan.EligibleDirectSources = 1
	priority := -10
	status := Assess(plan, ObservedTable{
		Exists: TableIdentity{Family: TableFamilyINet, Name: DedicatedTableName},
		Chains: []ChainStatus{{Name: "input", Base: true, Hook: HookInput, Priority: &priority, Type: "filter", Rules: ruleStatuses(plan.Rules)}},
		Sets: []SetStatus{
			{Name: "blocked_v4", AddressFamily: AddressFamilyIPv4, HasTimeout: true, DefaultTimeoutMS: time.Minute.Milliseconds()},
			{Name: "blocked_v6", AddressFamily: AddressFamilyIPv6, HasTimeout: true, DefaultTimeoutMS: time.Minute.Milliseconds()},
		},
	}, nil, nil)
	if status.Table.Ownership != OwnershipCandidate || status.MutationAllowed {
		t.Fatalf("status = %#v, want structural candidate with mutation disabled", status)
	}
	if status.Features.TimeoutSets != "observed" {
		t.Fatalf("timeout feature = %q, want observed", status.Features.TimeoutSets)
	}
}

func TestAssessDetectsOwnershipMismatchAndPriorityConflict(t *testing.T) {
	t.Parallel()

	plan := testPlan(t, IntegrationManagedBaseChain)
	plan.EligibleDirectSources = 1
	priority := -10
	status := Assess(plan, ObservedTable{
		Exists: TableIdentity{Family: TableFamilyINet, Name: DedicatedTableName},
		Chains: []ChainStatus{{Name: "input", Base: true, Hook: HookInput, Priority: &priority, Type: "filter", Rules: ruleStatuses(plan.Rules)}},
		Sets: []SetStatus{
			{Name: "blocked_v4", AddressFamily: AddressFamilyIPv4, HasTimeout: true, DefaultTimeoutMS: time.Minute.Milliseconds()},
			{Name: "blocked_v6", AddressFamily: AddressFamilyIPv4, HasTimeout: true, DefaultTimeoutMS: time.Minute.Milliseconds()},
		},
	}, []BaseChainObservation{{Table: TableIdentity{Family: "ip", Name: "filter"}, Chain: "input", Hook: HookInput, Priority: priority}}, nil)
	if status.Table.Ownership != OwnershipConflict || status.State != "conflict" {
		t.Fatalf("status = %#v, want ownership and priority conflict", status)
	}
	if len(status.Conflicts) != 1 || status.Conflicts[0].Code != "hook_priority_conflict" {
		t.Fatalf("conflicts = %#v", status.Conflicts)
	}
}

func TestAssessReportsFirewallManagerForReview(t *testing.T) {
	t.Parallel()

	plan := testPlan(t, IntegrationManualJump)
	plan.EligibleDirectSources = 1
	status := Assess(plan, ObservedTable{}, nil, []TableIdentity{{Family: TableFamilyINet, Name: "firewalld"}})
	if status.State != "review_required" || len(status.Conflicts) != 1 || status.Conflicts[0].Code != "firewall_manager_present" {
		t.Fatalf("status = %#v, want manager review warning", status)
	}
}

func TestAssessWarnsWhenNoDirectSourceIsEligible(t *testing.T) {
	t.Parallel()

	status := Assess(testPlan(t, IntegrationManualJump), ObservedTable{}, nil, nil)
	if status.State != "review_required" || len(status.Conflicts) != 1 || status.Conflicts[0].Code != "no_eligible_direct_sources" {
		t.Fatalf("status = %#v, want direct-source eligibility warning", status)
	}
}

func TestAssessDoesNotClaimTimeoutSupportWithoutEvidence(t *testing.T) {
	t.Parallel()

	status := Assess(testPlan(t, IntegrationManualJump), ObservedTable{}, nil, nil)
	if status.Features.TimeoutSets != "not_observed" {
		t.Fatalf("timeout feature = %q, want not_observed", status.Features.TimeoutSets)
	}
}

func testPlan(t *testing.T, integration IntegrationMode) Plan {
	t.Helper()
	plan, err := NewPlan(PlanInput{
		TableName:       DedicatedTableName,
		ChainName:       "input",
		Integration:     integration,
		Hook:            HookInput,
		Priority:        -10,
		IPv4SetName:     "blocked_v4",
		IPv6SetName:     "blocked_v6",
		DefaultTimeout:  time.Minute,
		MaximumElements: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func ruleStatuses(rules []RuleDefinition) []RuleStatus {
	statuses := make([]RuleStatus, 0, len(rules))
	for _, rule := range rules {
		statuses = append(statuses, RuleStatus{AddressFamily: rule.AddressFamily, SetName: rule.SetName, Action: rule.Action})
	}
	return statuses
}
