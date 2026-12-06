package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
)

type stubService struct{}

func (stubService) Status(context.Context) (app.Status, error) {
	return app.Status{Mode: "observe", Health: app.Health{State: "ready"}}, nil
}

func (stubService) Sources(context.Context) ([]app.SourceStatus, error) {
	return []app.SourceStatus{{ID: "nginx-main", State: "not_started"}}, nil
}

func (stubService) Events(context.Context, app.EventFilter) ([]app.EventSummary, error) {
	return []app.EventSummary{{SourceID: "nginx-main", URIPath: "/safe", Status: 200}}, nil
}

func (stubService) PolicyStatus(context.Context) (app.PolicyStatus, error) {
	return app.PolicyStatus{ID: "m2-observe-default", Version: 1, Mode: "observe"}, nil
}

func (stubService) Decisions(context.Context, app.DecisionFilter) ([]app.DecisionSummary, error) {
	return []app.DecisionSummary{{SourceID: "nginx-main", ClientIP: "203.0.113.10", Action: "observe", ReasonCode: "observe_threshold_met"}}, nil
}

func (stubService) Diagnostics(context.Context) (app.Diagnostics, error) {
	return app.Diagnostics{Overall: "ready"}, nil
}

func (stubService) FirewallStatus(context.Context) firewall.Status {
	return firewall.DisabledStatus()
}

func (stubService) FirewallPlan(context.Context) firewall.PlanResult {
	return firewall.PlanResult{}
}

func TestHandlerServesVersionedReadOnlyEndpoints(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(newHandler(stubService{}))
	t.Cleanup(server.Close)

	response, err := http.Get(server.URL + statusPath)
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status response = %d, want %d", response.StatusCode, http.StatusOK)
	}

	response, err = http.Post(server.URL+statusPath, "application/json", nil)
	if err != nil {
		t.Fatalf("POST status: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status response = %d, want %d", response.StatusCode, http.StatusMethodNotAllowed)
	}

	response, err = http.Get(server.URL + eventsPath + "?source=nginx-main&limit=1")
	if err != nil {
		t.Fatalf("GET events: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("events response = %d, want %d", response.StatusCode, http.StatusOK)
	}

	response, err = http.Get(server.URL + eventsPath + "?limit=0")
	if err != nil {
		t.Fatalf("GET invalid events: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid events response = %d, want %d", response.StatusCode, http.StatusBadRequest)
	}

	response, err = http.Get(server.URL + policyPath)
	if err != nil {
		t.Fatalf("GET policy: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("policy response = %d, want %d", response.StatusCode, http.StatusOK)
	}

	response, err = http.Get(server.URL + decisionsPath + "?client_ip=not-an-ip")
	if err != nil {
		t.Fatalf("GET invalid decisions: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid decisions response = %d, want %d", response.StatusCode, http.StatusBadRequest)
	}

	response, err = http.Get(server.URL + decisionsPath + "?action=block")
	if err != nil {
		t.Fatalf("GET invalid decision action: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid decision action response = %d, want %d", response.StatusCode, http.StatusBadRequest)
	}

	response, err = http.Get(server.URL + firewallPath + "/status")
	if err != nil {
		t.Fatalf("GET firewall status: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("firewall status response = %d, want %d", response.StatusCode, http.StatusOK)
	}

	response, err = http.Get(server.URL + firewallPath + "/plan")
	if err != nil {
		t.Fatalf("GET firewall plan: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("firewall plan response = %d, want %d", response.StatusCode, http.StatusOK)
	}
}

func TestUnixClientCallsControlServer(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := NewServer(socketPath, stubService{})
	if err != nil {
		t.Fatalf("NewServer() returned an error: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve() }()
	t.Cleanup(func() {
		shutdownContext, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			t.Errorf("Shutdown() returned an error: %v", err)
		}
		if err := <-serveDone; err != nil {
			t.Errorf("Serve() returned an error: %v", err)
		}
	})

	client, err := NewClient(socketPath)
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	response, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf("Status() returned an error: %v", err)
	}
	if response.Status.Mode != "observe" {
		t.Fatalf("status mode = %q, want observe", response.Status.Mode)
	}
	events, err := client.Events(context.Background(), app.EventFilter{SourceID: "nginx-main", Limit: 1})
	if err != nil {
		t.Fatalf("Events() returned an error: %v", err)
	}
	if len(events.Events) != 1 || events.Events[0].URIPath != "/safe" {
		t.Fatalf("Events() = %#v, want bounded event response", events)
	}
	policy, err := client.Policy(context.Background())
	if err != nil || policy.Policy.ID != "m2-observe-default" {
		t.Fatalf("Policy() = %#v, %v", policy, err)
	}
	decisions, err := client.Decisions(context.Background(), app.DecisionFilter{Action: "observe", Limit: 1})
	if err != nil || len(decisions.Decisions) != 1 || decisions.Decisions[0].ReasonCode != "observe_threshold_met" {
		t.Fatalf("Decisions() = %#v, %v", decisions, err)
	}
	firewallStatus, err := client.FirewallStatus(context.Background())
	if err != nil || firewallStatus.Firewall.State != "disabled" {
		t.Fatalf("FirewallStatus() = %#v, %v", firewallStatus, err)
	}
}

func TestPrepareSocketPathRefusesRegularFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "daemon.sock")
	if err := os.WriteFile(path, []byte("do not delete"), 0o600); err != nil {
		t.Fatalf("write test file: %v", err)
	}
	if err := prepareSocketPath(path); err == nil {
		t.Fatal("prepareSocketPath() succeeded for regular file")
	}
}
