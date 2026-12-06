package nftables

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	gonftables "github.com/google/nftables"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
)

// Mutate applies one typed add or remove batch after re-verifying the owned foundation.
func (adapter *Adapter) Mutate(ctx context.Context, plan firewall.Plan, change firewall.Change) error {
	if err := validateChange(plan, change); err != nil {
		return err
	}
	status, err := adapter.Inspect(ctx, plan)
	if err != nil {
		return fmt.Errorf("inspect firewall before mutation: %w", err)
	}
	if status.Table.Ownership != firewall.OwnershipCandidate || status.State == "conflict" || status.State == "unavailable" || hasErrorConflict(status.Conflicts) {
		return errors.New("refuse mutation because the dedicated firewall foundation is absent, unowned, drifted, or conflicting")
	}

	connection, err := adapter.newConnection()
	if err != nil {
		return fmt.Errorf("open nftables netlink connection: %w", err)
	}
	table, sets, err := ownedSets(connection, plan)
	if err != nil {
		return err
	}
	presentBySet, err := currentElements(connection, sets)
	if err != nil {
		return err
	}
	changesBySet := make(map[string][]gonftables.SetElement, len(sets))
	for _, element := range change.Elements {
		definition, _, err := matchingSet(plan, sets, element)
		if err != nil {
			return err
		}
		present := presentBySet[definition.Name][string(element.Address.AsSlice())]
		if (change.Operation == firewall.MutationAdd && present) || (change.Operation == firewall.MutationRemove && !present) {
			continue
		}
		value := gonftables.SetElement{Key: element.Address.AsSlice()}
		if change.Operation == firewall.MutationAdd {
			value.Timeout = time.Until(element.ExpiresAt)
			if value.Timeout <= 0 {
				return errors.New("refuse to add an already expired firewall element")
			}
		}
		changesBySet[definition.Name] = append(changesBySet[definition.Name], value)
	}
	for _, definition := range plan.Sets {
		values := changesBySet[definition.Name]
		if len(values) == 0 {
			continue
		}
		set := sets[definition.Name]
		if change.Operation == firewall.MutationAdd {
			if err := connection.SetAddElements(set, values); err != nil {
				return fmt.Errorf("build add batch for set %q: %w", definition.Name, err)
			}
		} else if err := connection.SetDeleteElements(set, values); err != nil {
			return fmt.Errorf("build remove batch for set %q: %w", definition.Name, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("apply typed firewall element batch: %w", err)
	}
	if err := confirmChange(ctx, adapter, table, plan, change); err != nil {
		return err
	}
	return nil
}

func currentElements(connection *gonftables.Conn, sets map[string]*gonftables.Set) (map[string]map[string]bool, error) {
	present := make(map[string]map[string]bool, len(sets))
	for name, set := range sets {
		elements, err := connection.GetSetElements(set)
		if err != nil {
			return nil, fmt.Errorf("list current elements for set %q: %w", name, err)
		}
		addresses := make(map[string]bool, len(elements))
		for _, element := range elements {
			addresses[string(element.Key)] = true
		}
		present[name] = addresses
	}
	return present, nil
}

func validateChange(plan firewall.Plan, change firewall.Change) error {
	if err := plan.Validate(); err != nil {
		return fmt.Errorf("validate firewall plan: %w", err)
	}
	if change.Operation != firewall.MutationAdd && change.Operation != firewall.MutationRemove {
		return errors.New("firewall mutation operation is unsupported")
	}
	if len(change.Elements) == 0 || len(change.Elements) > planMaximumElements(plan) {
		return errors.New("firewall mutation element count is invalid")
	}
	seen := make(map[string]struct{}, len(change.Elements))
	for _, element := range change.Elements {
		if !element.Address.IsValid() || element.Address.Is4In6() {
			return errors.New("firewall mutation element address is invalid")
		}
		if change.Operation == firewall.MutationAdd && element.ExpiresAt.IsZero() {
			return errors.New("firewall add element expiry is required")
		}
		key := element.Address.String()
		if _, exists := seen[key]; exists {
			return errors.New("firewall mutation contains a duplicate address")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func planMaximumElements(plan firewall.Plan) int {
	maximum := 0
	for _, set := range plan.Sets {
		if maximum == 0 || set.MaximumElements < maximum {
			maximum = set.MaximumElements
		}
	}
	return maximum
}

func hasErrorConflict(conflicts []firewall.Conflict) bool {
	for _, conflict := range conflicts {
		if conflict.Severity == "error" {
			return true
		}
	}
	return false
}

func ownedSets(connection *gonftables.Conn, plan firewall.Plan) (*gonftables.Table, map[string]*gonftables.Set, error) {
	tables, err := connection.ListTables()
	if err != nil {
		return nil, nil, fmt.Errorf("list nftables tables for mutation: %w", err)
	}
	var table *gonftables.Table
	for _, candidate := range tables {
		if tableIdentity(candidate) == (firewall.TableIdentity{Family: plan.Table.Family, Name: plan.Table.Name}) {
			table = candidate
			break
		}
	}
	if table == nil {
		return nil, nil, errors.New("refuse mutation because the dedicated firewall table is absent")
	}
	observed, err := connection.GetSets(table)
	if err != nil {
		return nil, nil, fmt.Errorf("list owned firewall sets for mutation: %w", err)
	}
	sets := make(map[string]*gonftables.Set, len(observed))
	for _, set := range observed {
		sets[set.Name] = set
	}
	for _, definition := range plan.Sets {
		set := sets[definition.Name]
		if set == nil || !set.HasTimeout || set.Timeout.Milliseconds() != definition.DefaultTimeoutMS || addressFamilyFor(set.KeyType.Name) != definition.AddressFamily {
			return nil, nil, fmt.Errorf("refuse mutation because owned set %q no longer matches the approved plan", definition.Name)
		}
	}
	return table, sets, nil
}

func matchingSet(plan firewall.Plan, sets map[string]*gonftables.Set, element firewall.Element) (firewall.TimeoutSet, *gonftables.Set, error) {
	family := firewall.AddressFamilyIPv6
	if element.Address.Is4() {
		family = firewall.AddressFamilyIPv4
	}
	for _, definition := range plan.Sets {
		if definition.AddressFamily != family {
			continue
		}
		set := sets[definition.Name]
		if set == nil {
			return firewall.TimeoutSet{}, nil, fmt.Errorf("matching firewall set %q is unavailable", definition.Name)
		}
		return definition, set, nil
	}
	return firewall.TimeoutSet{}, nil, errors.New("firewall mutation address family does not match an owned set")
}

func confirmChange(ctx context.Context, adapter *Adapter, table *gonftables.Table, plan firewall.Plan, change firewall.Change) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	connection, err := adapter.newConnection()
	if err != nil {
		return fmt.Errorf("open nftables confirmation connection: %w", err)
	}
	confirmedTable, sets, err := ownedSets(connection, plan)
	if err != nil {
		return err
	}
	if confirmedTable.Name != table.Name || confirmedTable.Family != table.Family {
		return errors.New("firewall table changed while confirming mutation")
	}
	for _, element := range change.Elements {
		_, set, err := matchingSet(plan, sets, element)
		if err != nil {
			return err
		}
		elements, err := connection.GetSetElements(set)
		if err != nil {
			return fmt.Errorf("read set %q after mutation: %w", set.Name, err)
		}
		present := false
		for _, observed := range elements {
			if bytes.Equal(observed.Key, element.Address.AsSlice()) {
				present = true
				break
			}
		}
		if change.Operation == firewall.MutationAdd && !present {
			return fmt.Errorf("firewall did not confirm added address %s", element.Address)
		}
		if change.Operation == firewall.MutationRemove && present {
			return fmt.Errorf("firewall did not confirm removed address %s", element.Address)
		}
	}
	return nil
}
