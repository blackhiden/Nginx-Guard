// Package nftables implements the nginx-guard firewall boundary with the Go nftables netlink client.
package nftables

import (
	"context"
	"fmt"
	"time"

	gonftables "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"golang.org/x/sys/unix"
)

// Adapter inspects or provisions only the dedicated nginx-guard foundation.
type Adapter struct {
	newConnection func() (*gonftables.Conn, error)
}

// NewAdapter creates an adapter. Creating it does not access or modify nftables.
func NewAdapter() *Adapter {
	return &Adapter{newConnection: func() (*gonftables.Conn, error) { return gonftables.New() }}
}

// Inspect reads the kernel ruleset using nftables GET operations only.
func (adapter *Adapter) Inspect(ctx context.Context, plan firewall.Plan) (firewall.Status, error) {
	if err := ctx.Err(); err != nil {
		return firewall.Status{}, err
	}
	if err := plan.Validate(); err != nil {
		return firewall.Status{}, fmt.Errorf("validate firewall plan: %w", err)
	}
	connection, err := adapter.newConnection()
	if err != nil {
		return firewall.Status{}, fmt.Errorf("open nftables netlink connection: %w", err)
	}
	tables, err := connection.ListTables()
	if err != nil {
		return firewall.Status{}, fmt.Errorf("list nftables tables: %w", err)
	}
	chains, err := connection.ListChains()
	if err != nil {
		return firewall.Status{}, fmt.Errorf("list nftables chains: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return firewall.Status{}, err
	}

	identities := make([]firewall.TableIdentity, 0, len(tables))
	baseChains := make([]firewall.BaseChainObservation, 0)
	var dedicatedTable *gonftables.Table
	for _, table := range tables {
		identity := tableIdentity(table)
		identities = append(identities, identity)
		if identity.Family == plan.Table.Family && identity.Name == plan.Table.Name {
			dedicatedTable = table
		}
	}
	for _, chain := range chains {
		if chain.Hooknum == nil || chain.Priority == nil || chain.Table == nil {
			continue
		}
		hook, supported := hookFor(*chain.Hooknum)
		if !supported {
			continue
		}
		baseChains = append(baseChains, firewall.BaseChainObservation{
			Table:    tableIdentity(chain.Table),
			Chain:    chain.Name,
			Hook:     hook,
			Priority: int(*chain.Priority),
		})
	}

	observed := firewall.ObservedTable{}
	if dedicatedTable != nil {
		observed.Exists = tableIdentity(dedicatedTable)
		chainStatuses, chainErr := chainsForTable(connection, chains, dedicatedTable)
		if chainErr != nil {
			return firewall.Status{}, chainErr
		}
		observed.Chains = chainStatuses
		sets, listErr := connection.GetSets(dedicatedTable)
		if listErr != nil {
			return firewall.Status{}, fmt.Errorf("list dedicated nftables sets: %w", listErr)
		}
		for _, set := range sets {
			elements, elementErr := connection.GetSetElements(set)
			if elementErr != nil {
				return firewall.Status{}, fmt.Errorf("list dedicated nftables set %q elements: %w", set.Name, elementErr)
			}
			observed.Sets = append(observed.Sets, setStatus(set, len(elements)))
		}
	}
	return firewall.Assess(plan, observed, baseChains, identities), nil
}

// Provision creates only absent resources named by a validated M3 plan. It never deletes, flushes,
// replaces, or alters existing nftables resources, and it is intentionally not exposed to the M3 API.
func (adapter *Adapter) Provision(ctx context.Context, plan firewall.Plan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	status, err := adapter.Inspect(ctx, plan)
	if err != nil {
		return err
	}
	if status.State == "conflict" {
		return fmt.Errorf("refuse to provision conflicting firewall plan")
	}
	if status.Table.Exists {
		if status.Table.Ownership != firewall.OwnershipCandidate {
			return fmt.Errorf("refuse to provision table with ownership state %q", status.Table.Ownership)
		}
		return nil
	}
	for _, conflict := range status.Conflicts {
		if conflict.Severity == "error" {
			return fmt.Errorf("refuse to provision firewall plan: %s", conflict.Code)
		}
	}

	connection, err := adapter.newConnection()
	if err != nil {
		return fmt.Errorf("open nftables netlink connection: %w", err)
	}
	table := connection.CreateTable(&gonftables.Table{Name: plan.Table.Name, Family: gonftables.TableFamilyINet})
	setsByName := make(map[string]*gonftables.Set, len(plan.Sets))
	for _, definition := range plan.Sets {
		keyType := gonftables.TypeIPAddr
		if definition.AddressFamily == firewall.AddressFamilyIPv6 {
			keyType = gonftables.TypeIP6Addr
		}
		set := &gonftables.Set{
			Table:      table,
			Name:       definition.Name,
			HasTimeout: true,
			Timeout:    durationFromMilliseconds(definition.DefaultTimeoutMS),
			KeyType:    keyType,
			Size:       uint32(definition.MaximumElements),
		}
		if err := connection.AddSet(set, nil); err != nil {
			return fmt.Errorf("build timeout set %q: %w", definition.Name, err)
		}
		setsByName[definition.Name] = set
	}
	chain := &gonftables.Chain{Name: plan.Integration.Chain, Table: table}
	if plan.Integration.Mode == firewall.IntegrationManagedBaseChain {
		hook := gonftables.ChainHookInput
		priority := gonftables.ChainPriority(*plan.Integration.Priority)
		chain.Hooknum = hook
		chain.Priority = &priority
		chain.Type = gonftables.ChainTypeFilter
		policy := gonftables.ChainPolicyAccept
		chain.Policy = &policy
	}
	connection.AddChain(chain)
	for _, definition := range plan.Rules {
		set := setsByName[definition.SetName]
		if set == nil {
			return fmt.Errorf("plan rule references unknown set %q", definition.SetName)
		}
		connection.AddRule(&gonftables.Rule{Table: table, Chain: chain, Exprs: expressionsForRule(definition, set)})
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("create nginx-guard nftables foundation: %w", err)
	}
	return nil
}

func chainsForTable(connection *gonftables.Conn, chains []*gonftables.Chain, table *gonftables.Table) ([]firewall.ChainStatus, error) {
	result := make([]firewall.ChainStatus, 0)
	for _, chain := range chains {
		if chain.Table == nil || chain.Table.Family != table.Family || chain.Table.Name != table.Name {
			continue
		}
		status := firewall.ChainStatus{Name: chain.Name, Type: string(chain.Type)}
		if chain.Hooknum != nil && chain.Priority != nil {
			if hook, supported := hookFor(*chain.Hooknum); supported {
				priority := int(*chain.Priority)
				status.Base = true
				status.Hook = hook
				status.Priority = &priority
			}
		}
		rules, err := connection.GetRules(table, chain)
		if err != nil {
			return nil, fmt.Errorf("list dedicated nftables chain %q rules: %w", chain.Name, err)
		}
		for _, rule := range rules {
			status.Rules = append(status.Rules, ruleStatus(rule))
		}
		result = append(result, status)
	}
	return result, nil
}

func expressionsForRule(definition firewall.RuleDefinition, set *gonftables.Set) []expr.Any {
	offset := uint32(12)
	length := uint32(4)
	nfproto := byte(unix.NFPROTO_IPV4)
	if definition.AddressFamily == firewall.AddressFamilyIPv6 {
		offset = 8
		length = 16
		nfproto = byte(unix.NFPROTO_IPV6)
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

func ruleStatus(rule *gonftables.Rule) firewall.RuleStatus {
	if len(rule.Exprs) != 5 {
		return firewall.RuleStatus{}
	}
	meta, metaOK := rule.Exprs[0].(*expr.Meta)
	comparison, comparisonOK := rule.Exprs[1].(*expr.Cmp)
	payload, payloadOK := rule.Exprs[2].(*expr.Payload)
	lookup, lookupOK := rule.Exprs[3].(*expr.Lookup)
	verdict, verdictOK := rule.Exprs[4].(*expr.Verdict)
	if !metaOK || !comparisonOK || !payloadOK || !lookupOK || !verdictOK || meta.Key != expr.MetaKeyNFPROTO || meta.Register != 1 || comparison.Op != expr.CmpOpEq || comparison.Register != 1 || verdict.Kind != expr.VerdictDrop || payload.Base != expr.PayloadBaseNetworkHeader || payload.DestRegister != 1 || lookup.SourceRegister != 1 {
		return firewall.RuleStatus{}
	}
	family := firewall.AddressFamily("")
	switch {
	case payload.Offset == 12 && payload.Len == 4 && len(comparison.Data) == 1 && comparison.Data[0] == byte(unix.NFPROTO_IPV4):
		family = firewall.AddressFamilyIPv4
	case payload.Offset == 8 && payload.Len == 16 && len(comparison.Data) == 1 && comparison.Data[0] == byte(unix.NFPROTO_IPV6):
		family = firewall.AddressFamilyIPv6
	default:
		return firewall.RuleStatus{}
	}
	return firewall.RuleStatus{AddressFamily: family, SetName: lookup.SetName, Action: firewall.RuleActionDrop}
}

func setStatus(set *gonftables.Set, elementCount int) firewall.SetStatus {
	return firewall.SetStatus{
		Name:             set.Name,
		AddressFamily:    addressFamilyFor(set.KeyType.Name),
		HasTimeout:       set.HasTimeout,
		DefaultTimeoutMS: set.Timeout.Milliseconds(),
		ElementCount:     elementCount,
	}
}

func tableIdentity(table *gonftables.Table) firewall.TableIdentity {
	return firewall.TableIdentity{Family: tableFamilyFor(table.Family), Name: table.Name}
}

func tableFamilyFor(family gonftables.TableFamily) firewall.TableFamily {
	switch family {
	case gonftables.TableFamilyINet:
		return firewall.TableFamilyINet
	case gonftables.TableFamilyIPv4:
		return "ip"
	case gonftables.TableFamilyIPv6:
		return "ip6"
	default:
		return firewall.TableFamily(fmt.Sprintf("nft_family_%d", family))
	}
}

func hookFor(hook gonftables.ChainHook) (firewall.Hook, bool) {
	if hook == *gonftables.ChainHookInput {
		return firewall.HookInput, true
	}
	return "", false
}

func addressFamilyFor(name string) firewall.AddressFamily {
	switch name {
	case gonftables.TypeIPAddr.Name:
		return firewall.AddressFamilyIPv4
	case gonftables.TypeIP6Addr.Name:
		return firewall.AddressFamilyIPv6
	default:
		return "unknown"
	}
}

func durationFromMilliseconds(milliseconds int64) time.Duration {
	return time.Duration(milliseconds) * time.Millisecond
}
