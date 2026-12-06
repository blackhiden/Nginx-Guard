// Package firewall defines typed, transport-independent firewall planning and inspection contracts.
package firewall

import (
	"context"
	"net/netip"
	"time"
)

// Inspector reads firewall state without modifying the kernel ruleset.
type Inspector interface {
	Inspect(context.Context, Plan) (Status, error)
}

// FoundationCreator creates only an absent, verified nginx-guard foundation from a complete typed plan.
type FoundationCreator interface {
	ProvisionOwnedFoundation(context.Context, Plan) error
}

// FoundationDisabler removes only a verified, explicitly owned nginx-guard foundation.
type FoundationDisabler interface {
	DisableOwnedFoundation(context.Context, Plan) error
}

// MutationOperation identifies the only set-element changes accepted by M4.
type MutationOperation string

const (
	// MutationAdd adds typed timeout elements to their matching owned set.
	MutationAdd MutationOperation = "add"
	// MutationRemove removes typed elements from their matching owned set.
	MutationRemove MutationOperation = "remove"
)

// Element is one normalized host address and, for additions, its exact expiry.
type Element struct {
	Address   netip.Addr
	ExpiresAt time.Time
}

// Change is a bounded, typed set-element mutation. It cannot describe rules, chains, tables, or raw expressions.
type Change struct {
	Operation MutationOperation
	Elements  []Element
}

// Mutator applies a validated, confirmed batch only to verified owned timeout sets.
type Mutator interface {
	Mutate(context.Context, Plan, Change) error
}
