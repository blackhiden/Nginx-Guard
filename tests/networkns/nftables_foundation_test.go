package networkns_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
	nftadapter "github.com/nginx-guard/nginx-guard/internal/firewall/nftables"
)

const networkNamespaceChild = "NGINX_GUARD_NETWORKNS_CHILD"

var expiresDisplay = regexp.MustCompile(` expires [^ }\n]+`)

func TestFoundationInPrivateNetworkNamespace(t *testing.T) {
	if os.Getenv(networkNamespaceChild) == "1" {
		testFoundationInPrivateNetworkNamespace(t)
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not available")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not available")
	}

	command := exec.Command("unshare", "--user", "--map-root-user", "--net", os.Args[0], "-test.run=^TestFoundationInPrivateNetworkNamespace$", "-test.v")
	command.Env = append(os.Environ(), networkNamespaceChild+"=1")
	output, err := command.CombinedOutput()
	if err == nil {
		return
	}
	if isNamespaceUnavailable(output) {
		t.Skipf("private user/network namespace is unavailable: %s", strings.TrimSpace(string(output)))
	}
	t.Fatalf("private namespace integration test failed: %v\n%s", err, output)
}

func testFoundationInPrivateNetworkNamespace(t *testing.T) {
	createUnrelatedTable(t)
	before := nftOutput(t, "list", "table", "inet", "unrelated")
	plan := namespacePlan(t)
	adapter := nftadapter.NewAdapter()
	if err := adapter.ProvisionOwnedFoundation(context.Background(), plan); err != nil {
		t.Fatalf("ProvisionOwnedFoundation() returned an error: %v", err)
	}
	after := nftOutput(t, "list", "table", "inet", "unrelated")
	if normalizeNftOutput(after) != normalizeNftOutput(before) {
		t.Fatalf("unrelated table changed\nbefore:\n%s\nafter:\n%s", before, after)
	}

	status, err := adapter.Inspect(context.Background(), plan)
	if err != nil {
		t.Fatalf("Inspect() returned an error: %v", err)
	}
	if status.Table.Ownership != firewall.OwnershipCandidate || status.MutationAllowed {
		t.Fatalf("initial status = %#v, want structural candidate with mutation disabled", status)
	}
	if len(status.Table.Sets) != 2 {
		t.Fatalf("sets = %#v, want IPv4 and IPv6 timeout sets", status.Table.Sets)
	}

	expiresAt := time.Now().Add(time.Second)
	if err := adapter.Mutate(context.Background(), plan, firewall.Change{Operation: firewall.MutationAdd, Elements: []firewall.Element{
		{Address: netip.MustParseAddr("192.0.2.10"), ExpiresAt: expiresAt},
		{Address: netip.MustParseAddr("2001:db8::10"), ExpiresAt: expiresAt},
	}}); err != nil {
		t.Fatalf("Mutate(add) returned an error: %v", err)
	}
	status, err = adapter.Inspect(context.Background(), plan)
	if err != nil {
		t.Fatalf("Inspect() after timeout elements returned an error: %v", err)
	}
	if !setHasElementCount(status.Table.Sets, firewall.AddressFamilyIPv4, 1) || !setHasElementCount(status.Table.Sets, firewall.AddressFamilyIPv6, 1) {
		t.Fatalf("set status = %#v, want one IPv4 and one IPv6 timeout element", status.Table.Sets)
	}

	time.Sleep(1500 * time.Millisecond)
	if output := nftOutput(t, "list", "set", "inet", "nginx_guard", "blocked_v4"); strings.Contains(output, "192.0.2.10") {
		t.Fatalf("expired IPv4 timeout element remains: %s", output)
	}
	if output := nftOutput(t, "list", "set", "inet", "nginx_guard", "blocked_v6"); strings.Contains(output, "2001:db8::10") {
		t.Fatalf("expired IPv6 timeout element remains: %s", output)
	}

	removeExpiresAt := time.Now().Add(time.Minute)
	if err := adapter.Mutate(context.Background(), plan, firewall.Change{Operation: firewall.MutationAdd, Elements: []firewall.Element{
		{Address: netip.MustParseAddr("192.0.2.11"), ExpiresAt: removeExpiresAt},
		{Address: netip.MustParseAddr("2001:db8::11"), ExpiresAt: removeExpiresAt},
	}}); err != nil {
		t.Fatalf("Mutate(add for removal) returned an error: %v", err)
	}
	if err := adapter.Mutate(context.Background(), plan, firewall.Change{Operation: firewall.MutationRemove, Elements: []firewall.Element{
		{Address: netip.MustParseAddr("192.0.2.11")},
		{Address: netip.MustParseAddr("2001:db8::11")},
	}}); err != nil {
		t.Fatalf("Mutate(remove) returned an error: %v", err)
	}
	if output := nftOutput(t, "list", "set", "inet", "nginx_guard", "blocked_v4"); strings.Contains(output, "192.0.2.11") {
		t.Fatalf("removed IPv4 element remains: %s", output)
	}
	if output := nftOutput(t, "list", "set", "inet", "nginx_guard", "blocked_v6"); strings.Contains(output, "2001:db8::11") {
		t.Fatalf("removed IPv6 element remains: %s", output)
	}
	if final := nftOutput(t, "list", "table", "inet", "unrelated"); normalizeNftOutput(final) != normalizeNftOutput(before) {
		t.Fatalf("unrelated table changed after timeout handling\nbefore:\n%s\nafter:\n%s", before, final)
	}
	if err := adapter.DisableOwnedFoundation(context.Background(), plan); err != nil {
		t.Fatalf("DisableOwnedFoundation() returned an error: %v", err)
	}
	if output := nftOutput(t, "list", "tables"); strings.Contains(output, "nginx_guard") {
		t.Fatalf("owned firewall table remains after emergency disable: %s", output)
	}
	if final := nftOutput(t, "list", "table", "inet", "unrelated"); normalizeNftOutput(final) != normalizeNftOutput(before) {
		t.Fatalf("unrelated table changed after emergency disable\nbefore:\n%s\nafter:\n%s", before, final)
	}
	if err := adapter.ProvisionOwnedFoundation(context.Background(), plan); err != nil {
		t.Fatalf("ProvisionOwnedFoundation() after emergency disable returned an error: %v", err)
	}
	runNft(t, "-f", "-", "add rule inet nginx_guard input counter\n")
	if err := adapter.Mutate(context.Background(), plan, firewall.Change{Operation: firewall.MutationAdd, Elements: []firewall.Element{{Address: netip.MustParseAddr("192.0.2.12"), ExpiresAt: time.Now().Add(time.Minute)}}}); err == nil {
		t.Fatal("Mutate() succeeded after owned-table drift")
	}
	if final := nftOutput(t, "list", "table", "inet", "unrelated"); normalizeNftOutput(final) != normalizeNftOutput(before) {
		t.Fatalf("unrelated table changed after drift refusal\nbefore:\n%s\nafter:\n%s", before, final)
	}
}

func TestFoundationProvisionAcceptsReviewRequiredPlan(t *testing.T) {
	if os.Getenv(networkNamespaceChild) == "1" {
		testFoundationProvisionAcceptsReviewRequiredPlan(t)
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not available")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not available")
	}
	command := exec.Command("unshare", "--user", "--map-root-user", "--net", os.Args[0], "-test.run=^TestFoundationProvisionAcceptsReviewRequiredPlan$", "-test.v")
	command.Env = append(os.Environ(), networkNamespaceChild+"=1")
	output, err := command.CombinedOutput()
	if err == nil {
		return
	}
	if isNamespaceUnavailable(output) {
		t.Skipf("private user/network namespace is unavailable: %s", strings.TrimSpace(string(output)))
	}
	t.Fatalf("private namespace integration test failed: %v\n%s", err, output)
}

func testFoundationProvisionAcceptsReviewRequiredPlan(t *testing.T) {
	plan, err := firewall.NewPlan(firewall.PlanInput{
		TableName:             firewall.DedicatedTableName,
		ChainName:             "input",
		Integration:           firewall.IntegrationManagedBaseChain,
		Hook:                  firewall.HookInput,
		Priority:              -10,
		IPv4SetName:           "blocked_v4",
		IPv6SetName:           "blocked_v6",
		DefaultTimeout:        time.Minute,
		MaximumElements:       16,
		EligibleDirectSources: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter := nftadapter.NewAdapter()
	status, err := adapter.Inspect(context.Background(), plan)
	if err != nil {
		t.Fatalf("Inspect() returned an error: %v", err)
	}
	if status.State != "review_required" || status.Table.Ownership != firewall.OwnershipAbsent {
		t.Fatalf("status = %#v, want review_required with an absent table", status)
	}
	if err := adapter.ProvisionOwnedFoundation(context.Background(), plan); err != nil {
		t.Fatalf("ProvisionOwnedFoundation() returned an error for a review_required plan: %v", err)
	}
	status, err = adapter.Inspect(context.Background(), plan)
	if err != nil {
		t.Fatalf("Inspect() after provisioning returned an error: %v", err)
	}
	if status.Table.Ownership != firewall.OwnershipCandidate {
		t.Fatalf("status after provisioning = %#v, want structural candidate", status)
	}
}

func namespacePlan(t *testing.T) firewall.Plan {
	t.Helper()
	plan, err := firewall.NewPlan(firewall.PlanInput{
		TableName:             firewall.DedicatedTableName,
		ChainName:             "input",
		Integration:           firewall.IntegrationManagedBaseChain,
		Hook:                  firewall.HookInput,
		Priority:              -10,
		IPv4SetName:           "blocked_v4",
		IPv6SetName:           "blocked_v6",
		DefaultTimeout:        time.Minute,
		MaximumElements:       16,
		EligibleDirectSources: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func createUnrelatedTable(t *testing.T) {
	t.Helper()
	runNft(t, "-f", "-", "table inet unrelated {\n  set preserve {\n    type ipv4_addr\n    flags timeout\n    timeout 1m\n  }\n  chain preserve {\n  }\n}\nadd element inet unrelated preserve { 198.51.100.2 timeout 1m }\n")
}

func runNft(t *testing.T, first, second, input string) {
	t.Helper()
	command := exec.Command("nft", first, second)
	command.Stdin = strings.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("nft %s %s failed: %v\n%s", first, second, err, output)
	}
}

func nftOutput(t *testing.T, arguments ...string) string {
	t.Helper()
	command := exec.Command("nft", arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("nft %s failed: %v\n%s", strings.Join(arguments, " "), err, output)
	}
	return string(output)
}

func setHasElementCount(sets []firewall.SetStatus, family firewall.AddressFamily, want int) bool {
	for _, set := range sets {
		if set.AddressFamily == family && set.ElementCount == want && set.HasTimeout {
			return true
		}
	}
	return false
}

func isNamespaceUnavailable(output []byte) bool {
	message := strings.ToLower(string(output))
	return errors.Is(fmt.Errorf("%s", message), os.ErrPermission) || strings.Contains(message, "operation not permitted") || strings.Contains(message, "unshare failed")
}

func normalizeNftOutput(output string) string {
	return expiresDisplay.ReplaceAllString(output, "")
}
