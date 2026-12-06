package nftables

import (
	"context"
	"errors"
	"fmt"

	gonftables "github.com/google/nftables"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
)

// DisableOwnedFoundation removes the dedicated table only after its complete typed signature is verified.
func (adapter *Adapter) DisableOwnedFoundation(ctx context.Context, plan firewall.Plan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	status, err := adapter.Inspect(ctx, plan)
	if err != nil {
		return fmt.Errorf("inspect firewall before emergency disable: %w", err)
	}
	if status.Table.Ownership != firewall.OwnershipCandidate || status.State == "conflict" || status.State == "unavailable" || hasErrorConflict(status.Conflicts) {
		return errors.New("refuse emergency disable because the dedicated firewall foundation is absent, unowned, drifted, or conflicting")
	}
	connection, err := adapter.newConnection()
	if err != nil {
		return fmt.Errorf("open nftables netlink connection: %w", err)
	}
	tables, err := connection.ListTables()
	if err != nil {
		return fmt.Errorf("list nftables tables before emergency disable: %w", err)
	}
	var table *gonftables.Table
	for _, candidate := range tables {
		if tableIdentity(candidate) == (firewall.TableIdentity{Family: plan.Table.Family, Name: plan.Table.Name}) {
			table = candidate
			break
		}
	}
	if table == nil {
		return errors.New("refuse emergency disable because the dedicated firewall table is absent")
	}
	connection.DelTable(table)
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("remove verified nginx-guard firewall foundation: %w", err)
	}
	confirmation, err := adapter.Inspect(ctx, plan)
	if err != nil {
		return fmt.Errorf("confirm emergency disable: %w", err)
	}
	if confirmation.Table.Ownership != firewall.OwnershipAbsent {
		return errors.New("emergency disable did not confirm the dedicated firewall table is absent")
	}
	return nil
}
