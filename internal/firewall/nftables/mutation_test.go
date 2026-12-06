package nftables

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
)

func TestValidateChangeRejectsUnsafeTypedMutations(t *testing.T) {
	t.Parallel()

	plan, err := firewall.NewPlan(firewall.PlanInput{
		TableName:             firewall.DedicatedTableName,
		ChainName:             "input",
		Integration:           firewall.IntegrationManagedBaseChain,
		Hook:                  firewall.HookInput,
		Priority:              -10,
		IPv4SetName:           "blocked_v4",
		IPv6SetName:           "blocked_v6",
		DefaultTimeout:        time.Minute,
		MaximumElements:       1,
		EligibleDirectSources: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change firewall.Change
		want   string
	}{
		{name: "empty", change: firewall.Change{Operation: firewall.MutationAdd}, want: "element count"},
		{name: "unsupported operation", change: firewall.Change{Operation: "rule", Elements: []firewall.Element{{Address: netip.MustParseAddr("203.0.113.8")}}}, want: "operation"},
		{name: "missing expiry", change: firewall.Change{Operation: firewall.MutationAdd, Elements: []firewall.Element{{Address: netip.MustParseAddr("203.0.113.8")}}}, want: "expiry"},
		{name: "duplicate", change: firewall.Change{Operation: firewall.MutationRemove, Elements: []firewall.Element{{Address: netip.MustParseAddr("203.0.113.8")}, {Address: netip.MustParseAddr("203.0.113.8")}}}, want: "element count"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := validateChange(plan, test.change); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateChange() error = %v, want %q", err, test.want)
			}
		})
	}
}
