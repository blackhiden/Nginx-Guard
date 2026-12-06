package firewall

import (
	"errors"
	"fmt"
	"time"
)

const (
	// DedicatedTableName is the sole nftables table name reserved for nginx-guard.
	DedicatedTableName = "nginx_guard"
	// OwnershipMarker identifies the M3 resource signature in typed plans.
	OwnershipMarker = "nginx-guard:foundation:v1"
)

// TableFamily identifies an nftables table family.
type TableFamily string

const (
	// TableFamilyINet supports separate IPv4 and IPv6 sets in one table.
	TableFamilyINet TableFamily = "inet"
)

// AddressFamily identifies the address type accepted by a timeout set.
type AddressFamily string

const (
	// AddressFamilyIPv4 identifies an IPv4 address set.
	AddressFamilyIPv4 AddressFamily = "ipv4"
	// AddressFamilyIPv6 identifies an IPv6 address set.
	AddressFamilyIPv6 AddressFamily = "ipv6"
)

// IntegrationMode determines how the application-owned chain reaches the input hook.
type IntegrationMode string

const (
	// IntegrationManagedBaseChain creates an application-owned base chain at the input hook.
	IntegrationManagedBaseChain IntegrationMode = "managed_base_chain"
	// IntegrationManualJump creates a regular chain that an administrator may jump to manually.
	IntegrationManualJump IntegrationMode = "manual_jump"
)

// Hook identifies an nftables hook supported by this foundation.
type Hook string

const (
	// HookInput is the only future enforcement hook supported in M3.
	HookInput Hook = "input"
)

// PlanInput contains validated values used to build an nftables foundation plan.
type PlanInput struct {
	TableName             string
	ChainName             string
	Integration           IntegrationMode
	Hook                  Hook
	Priority              int
	IPv4SetName           string
	IPv6SetName           string
	DefaultTimeout        time.Duration
	MaximumElements       int
	EligibleDirectSources int
	IneligibleSourceCount int
}

// Plan is a typed, dry-run-only description of the nginx-guard nftables foundation.
type Plan struct {
	Table                 TableDefinition  `json:"table"`
	Integration           IntegrationPlan  `json:"integration"`
	Sets                  []TimeoutSet     `json:"sets"`
	Rules                 []RuleDefinition `json:"rules"`
	EligibleDirectSources int              `json:"eligible_direct_sources"`
	IneligibleSourceCount int              `json:"ineligible_source_count"`
	DryRun                bool             `json:"dry_run"`
	MutationAllowed       bool             `json:"mutation_allowed"`
}

// RuleAction identifies the fixed terminal action allowed by the M3 foundation.
type RuleAction string

const (
	// RuleActionDrop drops a packet whose source address belongs to an owned timeout set.
	RuleActionDrop RuleAction = "drop"
)

// RuleDefinition is an immutable address-family set lookup and terminal action.
type RuleDefinition struct {
	AddressFamily AddressFamily `json:"address_family"`
	SetName       string        `json:"set_name"`
	Action        RuleAction    `json:"action"`
}

// PlanResult combines a dry-run plan with the read-only preflight used to assess it.
type PlanResult struct {
	Plan      Plan   `json:"plan"`
	Preflight Status `json:"preflight"`
}

// TableDefinition identifies the sole table this foundation may inspect.
type TableDefinition struct {
	Family          TableFamily `json:"family"`
	Name            string      `json:"name"`
	OwnershipMarker string      `json:"ownership_marker"`
}

// IntegrationPlan describes the owned local chain without accepting an external chain expression.
type IntegrationPlan struct {
	Mode     IntegrationMode `json:"mode"`
	Chain    string          `json:"chain"`
	Hook     Hook            `json:"hook,omitempty"`
	Priority *int            `json:"priority,omitempty"`
}

// TimeoutSet defines one address-family-specific timeout set.
type TimeoutSet struct {
	Name             string        `json:"name"`
	AddressFamily    AddressFamily `json:"address_family"`
	DefaultTimeoutMS int64         `json:"default_timeout_ms"`
	MaximumElements  int           `json:"maximum_elements"`
}

// NewPlan creates a complete, validated M3 plan. It never accesses the kernel.
func NewPlan(input PlanInput) (Plan, error) {
	priority := input.Priority
	plan := Plan{
		Table: TableDefinition{
			Family:          TableFamilyINet,
			Name:            input.TableName,
			OwnershipMarker: OwnershipMarker,
		},
		Integration: IntegrationPlan{
			Mode:  input.Integration,
			Chain: input.ChainName,
		},
		Sets: []TimeoutSet{
			{
				Name:             input.IPv4SetName,
				AddressFamily:    AddressFamilyIPv4,
				DefaultTimeoutMS: input.DefaultTimeout.Milliseconds(),
				MaximumElements:  input.MaximumElements,
			},
			{
				Name:             input.IPv6SetName,
				AddressFamily:    AddressFamilyIPv6,
				DefaultTimeoutMS: input.DefaultTimeout.Milliseconds(),
				MaximumElements:  input.MaximumElements,
			},
		},
		Rules: []RuleDefinition{
			{AddressFamily: AddressFamilyIPv4, SetName: input.IPv4SetName, Action: RuleActionDrop},
			{AddressFamily: AddressFamilyIPv6, SetName: input.IPv6SetName, Action: RuleActionDrop},
		},
		EligibleDirectSources: input.EligibleDirectSources,
		IneligibleSourceCount: input.IneligibleSourceCount,
		DryRun:                true,
		MutationAllowed:       false,
	}
	if input.Integration == IntegrationManagedBaseChain {
		plan.Integration.Hook = input.Hook
		plan.Integration.Priority = &priority
	}
	if err := plan.Validate(); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// Validate checks that a plan remains bounded, typed, and limited to the dedicated table.
func (plan Plan) Validate() error {
	var validationErrors []error
	if plan.Table.Family != TableFamilyINet {
		validationErrors = append(validationErrors, errors.New("firewall table family must be inet"))
	}
	if plan.Table.Name != DedicatedTableName {
		validationErrors = append(validationErrors, fmt.Errorf("firewall table name must be %q", DedicatedTableName))
	}
	if plan.Table.OwnershipMarker != OwnershipMarker {
		validationErrors = append(validationErrors, errors.New("firewall ownership marker is invalid"))
	}
	if !validIdentifier(plan.Table.Name) {
		validationErrors = append(validationErrors, errors.New("firewall table name is invalid"))
	}
	if !validIdentifier(plan.Integration.Chain) {
		validationErrors = append(validationErrors, errors.New("firewall chain name is invalid"))
	}
	if plan.EligibleDirectSources < 0 || plan.IneligibleSourceCount < 0 {
		validationErrors = append(validationErrors, errors.New("firewall source eligibility counts must not be negative"))
	}

	switch plan.Integration.Mode {
	case IntegrationManagedBaseChain:
		if plan.Integration.Hook != HookInput {
			validationErrors = append(validationErrors, errors.New("managed base-chain integration requires the input hook"))
		}
		if plan.Integration.Priority == nil || *plan.Integration.Priority < -1000 || *plan.Integration.Priority > 1000 {
			validationErrors = append(validationErrors, errors.New("managed base-chain priority must be between -1000 and 1000"))
		}
	case IntegrationManualJump:
		if plan.Integration.Hook != "" || plan.Integration.Priority != nil {
			validationErrors = append(validationErrors, errors.New("manual-jump integration must not define a base-chain hook or priority"))
		}
	default:
		validationErrors = append(validationErrors, fmt.Errorf("firewall integration mode %q is unsupported", plan.Integration.Mode))
	}

	if len(plan.Sets) != 2 {
		validationErrors = append(validationErrors, errors.New("firewall plan requires exactly one IPv4 and one IPv6 timeout set"))
	} else {
		seenNames := make(map[string]struct{}, len(plan.Sets))
		seenFamilies := make(map[AddressFamily]struct{}, len(plan.Sets))
		for _, set := range plan.Sets {
			if !validIdentifier(set.Name) {
				validationErrors = append(validationErrors, fmt.Errorf("firewall set name %q is invalid", set.Name))
			}
			if _, exists := seenNames[set.Name]; exists {
				validationErrors = append(validationErrors, fmt.Errorf("firewall set name %q is duplicated", set.Name))
			}
			seenNames[set.Name] = struct{}{}
			if set.AddressFamily != AddressFamilyIPv4 && set.AddressFamily != AddressFamilyIPv6 {
				validationErrors = append(validationErrors, fmt.Errorf("firewall set %q has unsupported address family %q", set.Name, set.AddressFamily))
			}
			if _, exists := seenFamilies[set.AddressFamily]; exists {
				validationErrors = append(validationErrors, fmt.Errorf("firewall set family %q is duplicated", set.AddressFamily))
			}
			seenFamilies[set.AddressFamily] = struct{}{}
			if set.DefaultTimeoutMS <= 0 {
				validationErrors = append(validationErrors, fmt.Errorf("firewall set %q timeout must be positive", set.Name))
			}
			if set.MaximumElements <= 0 {
				validationErrors = append(validationErrors, fmt.Errorf("firewall set %q maximum elements must be positive", set.Name))
			}
		}
		if _, exists := seenFamilies[AddressFamilyIPv4]; !exists {
			validationErrors = append(validationErrors, errors.New("firewall plan is missing an IPv4 timeout set"))
		}
		if _, exists := seenFamilies[AddressFamilyIPv6]; !exists {
			validationErrors = append(validationErrors, errors.New("firewall plan is missing an IPv6 timeout set"))
		}
	}
	if len(plan.Rules) != 2 {
		validationErrors = append(validationErrors, errors.New("firewall plan requires exactly one IPv4 and one IPv6 drop rule"))
	} else {
		setByFamily := make(map[AddressFamily]string, len(plan.Sets))
		for _, set := range plan.Sets {
			setByFamily[set.AddressFamily] = set.Name
		}
		seenFamilies := make(map[AddressFamily]struct{}, len(plan.Rules))
		for _, rule := range plan.Rules {
			if rule.AddressFamily != AddressFamilyIPv4 && rule.AddressFamily != AddressFamilyIPv6 {
				validationErrors = append(validationErrors, fmt.Errorf("firewall rule has unsupported address family %q", rule.AddressFamily))
			}
			if _, exists := seenFamilies[rule.AddressFamily]; exists {
				validationErrors = append(validationErrors, fmt.Errorf("firewall rule family %q is duplicated", rule.AddressFamily))
			}
			seenFamilies[rule.AddressFamily] = struct{}{}
			if rule.Action != RuleActionDrop {
				validationErrors = append(validationErrors, fmt.Errorf("firewall rule for %q must use the drop action", rule.AddressFamily))
			}
			if rule.SetName == "" || rule.SetName != setByFamily[rule.AddressFamily] {
				validationErrors = append(validationErrors, fmt.Errorf("firewall rule for %q must reference its matching timeout set", rule.AddressFamily))
			}
		}
	}
	if !plan.DryRun || plan.MutationAllowed {
		validationErrors = append(validationErrors, errors.New("M3 firewall plans must be dry-run only with mutation disabled"))
	}
	return errors.Join(validationErrors...)
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || character == '_' || (index > 0 && character >= '0' && character <= '9') {
			continue
		}
		return false
	}
	return true
}
