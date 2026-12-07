package control

import (
	"context"
	"path/filepath"
	"testing"
)

func TestForwardRejectsPathsOutsideWebUIAllowlistBeforeDialing(t *testing.T) {
	t.Parallel()

	client, err := NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Forward(context.Background(), ForwardRequest{Method: "POST", Path: "/v1/firewall/emergency-disable"}); err == nil {
		t.Fatal("Forward() accepted an unlisted WebUI forwarding path")
	}
}

func TestForwardAllowsModeAndAuditContracts(t *testing.T) {
	t.Parallel()

	client, err := NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{modePath, auditPath, automaticPath, reconcilePath, automaticPath + "/rollback"} {
		if _, err := client.Forward(context.Background(), ForwardRequest{Method: "GET", Path: path}); err == nil {
			t.Fatalf("Forward() unexpectedly dialed unconfigured path %q", path)
		}
	}
}
