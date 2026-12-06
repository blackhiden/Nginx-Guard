package networkns_test

import (
	"context"
	"errors"
	"fmt"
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
	if err := adapter.Provision(context.Background(), plan); err != nil {
		t.Fatalf("Provision() returned an error: %v", err)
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

	runNft(t, "-f", "-", "add element inet nginx_guard blocked_v4 { 192.0.2.10 timeout 1s }\nadd element inet nginx_guard blocked_v6 { 2001:db8::10 timeout 1s }\n")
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
	if final := nftOutput(t, "list", "table", "inet", "unrelated"); normalizeNftOutput(final) != normalizeNftOutput(before) {
		t.Fatalf("unrelated table changed after timeout handling\nbefore:\n%s\nafter:\n%s", before, final)
	}
}

func namespacePlan(t *testing.T) firewall.Plan {
	t.Helper()
	plan, err := firewall.NewPlan(firewall.PlanInput{
		TableName:       firewall.DedicatedTableName,
		ChainName:       "input",
		Integration:     firewall.IntegrationManagedBaseChain,
		Hook:            firewall.HookInput,
		Priority:        -10,
		IPv4SetName:     "blocked_v4",
		IPv6SetName:     "blocked_v6",
		DefaultTimeout:  time.Minute,
		MaximumElements: 16,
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
