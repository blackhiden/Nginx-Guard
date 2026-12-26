package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAllowedForwardPathIncludesUpdateRoutes(t *testing.T) {
	t.Parallel()

	for _, path := range []string{updatePath, updatePath + "/check", updatePath + "/download", updatePath + "/apply", updatePath + "/rollback", updatePath + "/auto", updatePath + "/source", settingsPath, systemPath + "/restart", firewallPath + "/provision", aiPath + "/test"} {
		if !allowedForwardPath(path) {
			t.Fatalf("allowedForwardPath(%q) = false, want true", path)
		}
	}
}

func TestUnixClientCallsUpdateRoutes(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := NewServer(socketPath, updateStubService{mutationStubService: &mutationStubService{}}, PeerPolicy{ControlUIDs: []int{os.Getuid()}})
	if err != nil {
		t.Fatalf("NewServer() returned an error: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve() }()
	t.Cleanup(func() {
		shutdownContext, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
		<-serveDone
	})

	client, err := NewClient(socketPath)
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	status, err := client.UpdateStatus(context.Background())
	if err != nil || status.Update.State != "idle" {
		t.Fatalf("UpdateStatus() = %#v, %v", status, err)
	}
	availability, err := client.CheckUpdate(context.Background())
	if err != nil || availability.Availability.Status != "up_to_date" {
		t.Fatalf("CheckUpdate() = %#v, %v", availability, err)
	}
	download, err := client.DownloadUpdate(context.Background(), strings.NewReader("bundle"))
	if err != nil || download.Download.State != "staged" {
		t.Fatalf("DownloadUpdate() = %#v, %v", download, err)
	}
	apply, err := client.ApplyUpdate(context.Background(), UpdateApplyRequest{Confirm: true})
	if err != nil || apply.Apply.State != "applying" {
		t.Fatalf("ApplyUpdate() = %#v, %v", apply, err)
	}
	rollback, err := client.RollbackUpdate(context.Background(), UpdateRollbackRequest{Confirm: true})
	if err != nil || rollback.Rollback.State != "applying" {
		t.Fatalf("RollbackUpdate() = %#v, %v", rollback, err)
	}
}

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
