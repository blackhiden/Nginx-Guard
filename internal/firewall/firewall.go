// Package firewall defines typed, transport-independent firewall planning and inspection contracts.
package firewall

import "context"

// Inspector reads firewall state without modifying the kernel ruleset.
type Inspector interface {
	Inspect(context.Context, Plan) (Status, error)
}

// FoundationProvisioner creates only absent nginx-guard foundation resources.
// It is not exposed through the M3 control API.
type FoundationProvisioner interface {
	Provision(context.Context, Plan) error
}
