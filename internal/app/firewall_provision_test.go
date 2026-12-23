package app

import (
	"context"
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
)

type stubFirewall struct {
	status      firewall.Status
	after       firewall.Status
	provisioned bool
}

func (stub *stubFirewall) Inspect(context.Context, firewall.Plan) (firewall.Status, error) {
	if stub.provisioned {
		return stub.after, nil
	}
	return stub.status, nil
}

func (stub *stubFirewall) ProvisionOwnedFoundation(context.Context, firewall.Plan) error {
	stub.provisioned = true
	return nil
}

func TestProvisionFirewallFoundationAllowsReviewRequiredPreflight(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	stub := &stubFirewall{
		status: firewall.Status{
			State: "review_required",
			Table: firewall.TableStatus{Ownership: firewall.OwnershipAbsent, Detail: "the dedicated table is absent; M3 will not create it"},
			Conflicts: []firewall.Conflict{{
				Code: "no_eligible_direct_sources", Severity: "warning", Detail: "no enabled direct source is eligible",
			}},
		},
		after: firewall.Status{
			State: "review_required",
			Table: firewall.TableStatus{Ownership: firewall.OwnershipCandidate, Detail: "the table matches the M3 structural signature"},
		},
	}
	daemon.firewallOn = true
	daemon.firewall = stub
	daemon.provisioner = stub

	fingerprint, err := daemon.firewallPlan.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint() returned an error: %v", err)
	}
	if err := daemon.ProvisionFirewallFoundation(context.Background(), mitigation.Actor{ID: "user:admin"}, fingerprint, "request-1"); err != nil {
		t.Fatalf("ProvisionFirewallFoundation() returned an error: %v", err)
	}
	if !stub.provisioned {
		t.Fatal("ProvisionOwnedFoundation() was not called")
	}
}

func TestProvisionFirewallFoundationRefusesConflictPreflight(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	stub := &stubFirewall{
		status: firewall.Status{
			State: "conflict",
			Table: firewall.TableStatus{Ownership: firewall.OwnershipAbsent, Detail: "the dedicated table is absent; M3 will not create it"},
		},
	}
	daemon.firewallOn = true
	daemon.firewall = stub
	daemon.provisioner = stub

	fingerprint, err := daemon.firewallPlan.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint() returned an error: %v", err)
	}
	if err := daemon.ProvisionFirewallFoundation(context.Background(), mitigation.Actor{ID: "user:admin"}, fingerprint, "request-2"); err == nil {
		t.Fatal("ProvisionFirewallFoundation() accepted a conflict preflight")
	}
	if stub.provisioned {
		t.Fatal("ProvisionOwnedFoundation() was called for a conflict preflight")
	}
}
