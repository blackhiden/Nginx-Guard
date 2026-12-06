package firewall

import "fmt"

const (
	// OwnershipAbsent means the dedicated table is not present.
	OwnershipAbsent = "absent"
	// OwnershipCandidate means the table matches the M3 structural signature but is never mutation-authorized.
	OwnershipCandidate = "structural_candidate"
	// OwnershipConflict means the dedicated table exists but differs from the M3 structural signature.
	OwnershipConflict = "conflict"
)

// Status reports read-only firewall inspection and preflight results.
type Status struct {
	State           string      `json:"state"`
	ReadOnly        bool        `json:"read_only"`
	MutationAllowed bool        `json:"mutation_allowed"`
	Features        Features    `json:"features"`
	Table           TableStatus `json:"table"`
	Conflicts       []Conflict  `json:"conflicts"`
}

// Features records nftables capabilities that can be established without mutation.
type Features struct {
	Netlink     string `json:"netlink"`
	INetFamily  string `json:"inet_family"`
	TimeoutSets string `json:"timeout_sets"`
}

// TableStatus reports the configured dedicated table and its expected resources.
type TableStatus struct {
	Exists    bool          `json:"exists"`
	Ownership string        `json:"ownership"`
	Detail    string        `json:"detail"`
	Chains    []ChainStatus `json:"chains"`
	Sets      []SetStatus   `json:"sets"`
}

// ChainStatus is a transport-safe view of one chain in the dedicated table.
type ChainStatus struct {
	Name     string       `json:"name"`
	Base     bool         `json:"base"`
	Hook     Hook         `json:"hook,omitempty"`
	Priority *int         `json:"priority,omitempty"`
	Type     string       `json:"type,omitempty"`
	Rules    []RuleStatus `json:"rules,omitempty"`
}

// RuleStatus is a transport-safe view of a typed timeout-set lookup rule.
type RuleStatus struct {
	AddressFamily AddressFamily `json:"address_family,omitempty"`
	SetName       string        `json:"set_name,omitempty"`
	Action        RuleAction    `json:"action,omitempty"`
}

// SetStatus is a transport-safe view of one set in the dedicated table.
type SetStatus struct {
	Name             string        `json:"name"`
	AddressFamily    AddressFamily `json:"address_family,omitempty"`
	HasTimeout       bool          `json:"has_timeout"`
	DefaultTimeoutMS int64         `json:"default_timeout_ms,omitempty"`
	ElementCount     int           `json:"element_count"`
}

// Conflict records a preflight condition that prevents a managed base-chain plan from being considered ready.
type Conflict struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// ObservedTable contains normalized read-only data from an nftables adapter.
type ObservedTable struct {
	Exists TableIdentity
	Chains []ChainStatus
	Sets   []SetStatus
}

// TableIdentity identifies a table found during read-only inspection.
type TableIdentity struct {
	Family TableFamily
	Name   string
}

// BaseChainObservation identifies a base chain that can conflict with the input-hook plan.
type BaseChainObservation struct {
	Table    TableIdentity
	Chain    string
	Hook     Hook
	Priority int
}

// Assess converts normalized observations into a safe ownership and preflight result.
func Assess(plan Plan, table ObservedTable, baseChains []BaseChainObservation, tables []TableIdentity) Status {
	status := Status{
		State:           "ready",
		ReadOnly:        true,
		MutationAllowed: false,
		Features: Features{
			Netlink:     "available",
			INetFamily:  "available",
			TimeoutSets: timeoutSetFeature(table),
		},
		Table: TableStatus{
			Chains: table.Chains,
			Sets:   table.Sets,
		},
	}
	if table.Exists.Name == "" {
		status.Table.Ownership = OwnershipAbsent
		status.Table.Detail = "the dedicated table is absent; M3 will not create it"
	} else {
		status.Table.Exists = true
		status.Table.Ownership, status.Table.Detail = assessOwnership(plan, table)
		if status.Table.Ownership == OwnershipConflict {
			status.State = "conflict"
		}
	}
	status.Conflicts = detectConflicts(plan, baseChains, tables)
	for _, conflict := range status.Conflicts {
		if conflict.Severity == "error" {
			status.State = "conflict"
			break
		}
		if status.State == "ready" {
			status.State = "review_required"
		}
	}
	return status
}

func timeoutSetFeature(table ObservedTable) string {
	for _, set := range table.Sets {
		if set.HasTimeout {
			return "observed"
		}
	}
	return "not_observed"
}

// UnavailableStatus returns a stable result when a read-only inspection cannot be completed.
func UnavailableStatus() Status {
	return Status{
		State:           "unavailable",
		ReadOnly:        true,
		MutationAllowed: false,
		Features: Features{
			Netlink:     "unavailable",
			INetFamily:  "unknown",
			TimeoutSets: "unknown",
		},
		Table: TableStatus{
			Ownership: "unknown",
			Detail:    "read-only nftables inspection could not complete",
		},
	}
}

// DisabledStatus reports that the operator has not enabled the M3 inspection adapter.
func DisabledStatus() Status {
	return Status{
		State:           "disabled",
		ReadOnly:        true,
		MutationAllowed: false,
		Features: Features{
			Netlink:     "not_requested",
			INetFamily:  "not_requested",
			TimeoutSets: "not_requested",
		},
		Table: TableStatus{
			Ownership: "not_inspected",
			Detail:    "nftables.enabled is false; M3 inspection and planning are disabled",
		},
	}
}

func assessOwnership(plan Plan, table ObservedTable) (string, string) {
	if table.Exists.Family != plan.Table.Family || table.Exists.Name != plan.Table.Name {
		return OwnershipConflict, "a table with the configured name has an unexpected identity"
	}
	if len(table.Chains) != 1 {
		return OwnershipConflict, "the dedicated table has an unexpected chain count"
	}
	chain := table.Chains[0]
	if chain.Name != plan.Integration.Chain {
		return OwnershipConflict, "the dedicated table chain does not match the configured plan"
	}
	if plan.Integration.Mode == IntegrationManagedBaseChain {
		if !chain.Base || chain.Hook != plan.Integration.Hook || chain.Priority == nil || plan.Integration.Priority == nil || *chain.Priority != *plan.Integration.Priority || chain.Type != "filter" {
			return OwnershipConflict, "the dedicated base chain does not match the configured hook, priority, and filter type"
		}
	} else if chain.Base {
		return OwnershipConflict, "manual-jump integration requires a regular, non-base chain"
	}
	if len(chain.Rules) != len(plan.Rules) {
		return OwnershipConflict, "the dedicated table chain has an unexpected rule count"
	}
	for index, expected := range plan.Rules {
		observed := chain.Rules[index]
		if observed.AddressFamily != expected.AddressFamily || observed.SetName != expected.SetName || observed.Action != expected.Action {
			return OwnershipConflict, fmt.Sprintf("rule %d does not match its required timeout-set lookup and drop action", index)
		}
	}
	if len(table.Sets) != len(plan.Sets) {
		return OwnershipConflict, "the dedicated table has an unexpected set count"
	}
	for _, expected := range plan.Sets {
		found := false
		for _, observed := range table.Sets {
			if observed.Name != expected.Name {
				continue
			}
			found = true
			if observed.AddressFamily != expected.AddressFamily || !observed.HasTimeout || observed.DefaultTimeoutMS != expected.DefaultTimeoutMS {
				return OwnershipConflict, fmt.Sprintf("set %q does not match its required address family and timeout definition", expected.Name)
			}
		}
		if !found {
			return OwnershipConflict, fmt.Sprintf("required set %q is missing", expected.Name)
		}
	}
	return OwnershipCandidate, "the table matches the M3 structural signature; mutation remains disabled until a later ownership protocol authorizes it"
}

func detectConflicts(plan Plan, baseChains []BaseChainObservation, tables []TableIdentity) []Conflict {
	conflicts := make([]Conflict, 0)
	if plan.EligibleDirectSources == 0 {
		conflicts = append(conflicts, Conflict{
			Code:     "no_eligible_direct_sources",
			Severity: "warning",
			Detail:   "no enabled direct source is eligible for future host input-hook enforcement; proxied and observe-only sources remain ineligible",
		})
	}
	if plan.Integration.Mode == IntegrationManagedBaseChain {
		for _, chain := range baseChains {
			if chain.Table == (TableIdentity{Family: plan.Table.Family, Name: plan.Table.Name}) && chain.Chain == plan.Integration.Chain {
				continue
			}
			if chain.Hook == plan.Integration.Hook && plan.Integration.Priority != nil && chain.Priority == *plan.Integration.Priority && compatibleFamily(chain.Table.Family, plan.Table.Family) {
				conflicts = append(conflicts, Conflict{
					Code:     "hook_priority_conflict",
					Severity: "error",
					Detail:   fmt.Sprintf("base chain %s %s/%s already uses hook %s at priority %d", chain.Table.Family, chain.Table.Name, chain.Chain, chain.Hook, chain.Priority),
				})
			}
		}
	}
	for _, table := range tables {
		if table.Name == "firewalld" || table.Name == "ufw" {
			conflicts = append(conflicts, Conflict{
				Code:     "firewall_manager_present",
				Severity: "warning",
				Detail:   fmt.Sprintf("table %s %s suggests a firewall manager is present; review integration and prefer manual-jump where appropriate", table.Family, table.Name),
			})
		}
	}
	return conflicts
}

func compatibleFamily(observed, planned TableFamily) bool {
	if planned == TableFamilyINet {
		return observed == TableFamilyINet || observed == "ip" || observed == "ip6"
	}
	return observed == planned
}
