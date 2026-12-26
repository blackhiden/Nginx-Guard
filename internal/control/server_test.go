package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/auth"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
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
	plan, _ := firewall.NewPlan(firewall.PlanInput{TableName: firewall.DedicatedTableName, ChainName: "input", Integration: firewall.IntegrationManualJump, IPv4SetName: "blocked_v4", IPv6SetName: "blocked_v6", DefaultTimeout: time.Minute, MaximumElements: 1})
	return firewall.PlanResult{Plan: plan, Preflight: firewall.DisabledStatus()}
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

func TestNewServerCreatesRestrictiveSocketAndDirectory(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "nested", "daemon.sock")
	server, err := NewServer(socketPath, stubService{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Shutdown(context.Background()) })
	socketInfo, err := os.Stat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if socketInfo.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %o, want 660", socketInfo.Mode().Perm())
	}
	directoryInfo, err := os.Stat(filepath.Dir(socketPath))
	if err != nil {
		t.Fatal(err)
	}
	if directoryInfo.Mode().Perm() != 0o750 {
		t.Fatalf("socket directory mode = %o, want 750", directoryInfo.Mode().Perm())
	}
}

func TestMutationRoutesRejectRequestsWithoutVerifiedPeer(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(newHandler(&mutationStubService{}, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}}))
	t.Cleanup(server.Close)
	response, err := http.Post(server.URL+blocksPath, "application/json", bytes.NewBufferString(`{"target":"203.0.113.8","duration_ms":60000,"reason":"incident"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	assertErrorCode(t, response, http.StatusForbidden, "peer_unauthorized")
}

func TestMutationRoutesValidateJSONAndBrowserAuthorization(t *testing.T) {
	t.Parallel()

	service := &mutationStubService{}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	for _, test := range []struct {
		name       string
		method     string
		path       string
		body       string
		session    string
		csrf       string
		wantStatus int
		wantCode   string
	}{
		{name: "missing session", method: http.MethodPost, path: blocksPath, body: `{"target":"203.0.113.8","duration_ms":60000,"reason":"incident"}`, wantStatus: http.StatusUnauthorized, wantCode: "unauthenticated"},
		{name: "viewer forbidden", method: http.MethodPost, path: blocksPath, body: `{"target":"203.0.113.8","duration_ms":60000,"reason":"incident"}`, session: "viewer", csrf: "csrf", wantStatus: http.StatusForbidden, wantCode: "forbidden"},
		{name: "missing csrf", method: http.MethodPost, path: blocksPath, body: `{"target":"203.0.113.8","duration_ms":60000,"reason":"incident"}`, session: "operator", wantStatus: http.StatusForbidden, wantCode: "csrf_invalid"},
		{name: "malformed json", method: http.MethodPost, path: blocksPath, body: `{`, session: "operator", csrf: "csrf", wantStatus: http.StatusBadRequest, wantCode: "invalid_request"},
		{name: "unknown json field", method: http.MethodPost, path: blocksPath, body: `{"target":"203.0.113.8","duration_ms":60000,"reason":"incident","rule":"drop"}`, session: "operator", csrf: "csrf", wantStatus: http.StatusBadRequest, wantCode: "invalid_request"},
		{name: "oversized json", method: http.MethodPost, path: blocksPath, body: `{"target":"203.0.113.8","duration_ms":60000,"reason":"` + strings.Repeat("x", 17000) + `"}`, session: "operator", csrf: "csrf", wantStatus: http.StatusBadRequest, wantCode: "invalid_request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body)).WithContext(browserContext)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set(SessionHeader, test.session)
			request.Header.Set(CSRFHeader, test.csrf)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			assertRecorderErrorCode(t, response, test.wantStatus, test.wantCode)
		})
	}

	request := httptest.NewRequest(http.MethodPost, blocksPath, strings.NewReader(`{"target":"203.0.113.8","duration_ms":60000,"reason":"incident"}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || service.added.Target != "203.0.113.8" || service.added.Duration != time.Minute {
		t.Fatalf("authorized block response = %d %#v", response.Code, service.added)
	}
}

func TestModeAndAuditRoutesRequireAdminForMutationAndExposeBoundedReadData(t *testing.T) {
	t.Parallel()

	service := &mutationStubService{}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	preview := httptest.NewRequest(http.MethodGet, modePath+"?mode=manual", nil).WithContext(browserContext)
	preview.Header.Set(SessionHeader, "operator")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, preview)
	if response.Code != http.StatusOK {
		t.Fatalf("mode preview status = %d, body=%s", response.Code, response.Body.String())
	}

	change := httptest.NewRequest(http.MethodPost, modePath, strings.NewReader(`{"mode":"enforce"}`)).WithContext(browserContext)
	change.Header.Set("Content-Type", "application/json")
	change.Header.Set(SessionHeader, "operator")
	change.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, change)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	adminChange := httptest.NewRequest(http.MethodPost, modePath, strings.NewReader(`{"mode":"manual"}`)).WithContext(browserContext)
	adminChange.Header.Set("Content-Type", "application/json")
	adminChange.Header.Set(SessionHeader, "admin")
	adminChange.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, adminChange)
	if response.Code != http.StatusOK {
		t.Fatalf("admin mode transition status = %d, body=%s", response.Code, response.Body.String())
	}

	audit := httptest.NewRequest(http.MethodGet, auditPath+"?limit=1", nil).WithContext(browserContext)
	audit.Header.Set(SessionHeader, "operator")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, audit)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "policy.mode.change") {
		t.Fatalf("audit response = %d %s", response.Code, response.Body.String())
	}
}

func TestPeerAuthorizationExtractsLinuxUnixCredentials(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	server, err := NewServer(socketPath, &mutationStubService{}, PeerPolicy{ControlUIDs: []int{os.Getuid()}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		context, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(context)
		<-done
	})

	client, err := NewClient(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AddBlock(context.Background(), BlockAddRequest{Target: "203.0.113.8", DurationMS: time.Minute.Milliseconds(), Reason: "incident"}); err != nil {
		t.Fatalf("peer-authorized AddBlock() returned an error: %v", err)
	}
}

type mutationStubService struct {
	added          mitigation.AddRequest
	provisionError error
}

func (service mutationStubService) BootstrapAdmin(context.Context, string, string, string, string) (app.User, error) {
	return app.User{ID: "admin", Role: "admin", Enabled: true}, nil
}
func (service mutationStubService) CreateUser(context.Context, string, string, string, string, string) (app.User, error) {
	return app.User{ID: "user", Role: "viewer", Enabled: true}, nil
}
func (service mutationStubService) Users(context.Context) ([]app.User, error) { return nil, nil }
func (service mutationStubService) DisableUser(context.Context, string, string, string) error {
	return nil
}
func (service mutationStubService) ResetUserPassword(context.Context, string, string, string, string) error {
	return nil
}
func (service mutationStubService) Login(_ context.Context, username, password, _, _, _ string) (auth.SessionCredentials, error) {
	if username == "" || password == "" {
		return auth.SessionCredentials{}, auth.ErrInvalidCredentials
	}
	return auth.SessionCredentials{Token: "operator", CSRFToken: "csrf", ExpiresAt: time.Now().Add(time.Hour), Principal: auth.Principal{UserID: "operator", Role: "operator", SessionID: "session"}}, nil
}
func (service mutationStubService) BrowserPrincipal(_ context.Context, token string) (auth.Principal, error) {
	switch token {
	case "operator":
		return auth.Principal{UserID: "operator", Role: "operator", SessionID: "session"}, nil
	case "admin":
		return auth.Principal{UserID: "admin", Role: "admin", SessionID: "admin-session"}, nil
	case "viewer":
		return auth.Principal{UserID: "viewer", Role: "viewer", SessionID: "viewer-session"}, nil
	default:
		return auth.Principal{}, auth.ErrUnauthenticated
	}
}
func (service mutationStubService) ValidateBrowserCSRF(_ context.Context, _, value string) error {
	if value != "csrf" {
		return auth.ErrInvalidCSRF
	}
	return nil
}
func (service mutationStubService) Logout(context.Context, auth.Principal, string) error { return nil }
func (service mutationStubService) AuthorizeFirewallPlan(context.Context, mitigation.Actor, string) (string, error) {
	return "plan", nil
}
func (service mutationStubService) ProvisionFirewallFoundation(context.Context, mitigation.Actor, string, string) error {
	return service.provisionError
}
func (service mutationStubService) EmergencyDisableFirewall(context.Context, mitigation.Actor, string) error {
	return nil
}
func (service *mutationStubService) AddBlock(_ context.Context, request mitigation.AddRequest) (app.Block, error) {
	service.added = request
	return app.Block{ID: "block", Target: request.Target, State: "active", ExpiresAt: timePointer(time.Now().Add(request.Duration))}, nil
}
func (service mutationStubService) RemoveBlock(_ context.Context, request mitigation.RemoveRequest) (app.Block, error) {
	return app.Block{ID: "block", Target: request.Target, State: "revoked"}, nil
}
func (service mutationStubService) Blocks(context.Context, app.BlockFilter) ([]app.Block, error) {
	return nil, nil
}
func (service mutationStubService) AddAllow(_ context.Context, request mitigation.AllowRequest) (app.AllowEntry, error) {
	return app.AllowEntry{ID: "allow", Target: request.Target}, nil
}
func (service mutationStubService) RemoveAllow(context.Context, mitigation.AllowRequest) error {
	return nil
}
func (service mutationStubService) Allows(context.Context) ([]app.AllowEntry, error) { return nil, nil }
func (service mutationStubService) Status(context.Context) (app.Status, error) {
	return app.Status{}, nil
}
func (service mutationStubService) Sources(context.Context) ([]app.SourceStatus, error) {
	return nil, nil
}
func (service mutationStubService) Events(context.Context, app.EventFilter) ([]app.EventSummary, error) {
	return nil, nil
}
func (service mutationStubService) PolicyStatus(context.Context) (app.PolicyStatus, error) {
	return app.PolicyStatus{}, nil
}
func (service mutationStubService) Decisions(context.Context, app.DecisionFilter) ([]app.DecisionSummary, error) {
	return nil, nil
}
func (service mutationStubService) Diagnostics(context.Context) (app.Diagnostics, error) {
	return app.Diagnostics{}, nil
}
func (service mutationStubService) FirewallStatus(context.Context) firewall.Status {
	return firewall.DisabledStatus()
}
func (service mutationStubService) FirewallPlan(context.Context) firewall.PlanResult {
	return firewall.PlanResult{}
}

func (service mutationStubService) ModePreview(context.Context, string) (app.ModePreview, error) {
	return app.ModePreview{CurrentMode: "observe", RequestedMode: "manual", Safe: true, Reason: "test"}, nil
}
func (service mutationStubService) Audit(context.Context, app.AuditFilter) ([]app.AuditRecord, error) {
	return []app.AuditRecord{{Operation: "policy.mode.change", TargetType: "operating_mode"}}, nil
}
func (service *mutationStubService) SetMode(context.Context, string, mitigation.Actor, string) (app.ModePreview, error) {
	return app.ModePreview{CurrentMode: "manual", RequestedMode: "manual", Safe: true, Reason: "test"}, nil
}

func assertErrorCode(t *testing.T, response *http.Response, status int, code string) {
	t.Helper()
	if response.StatusCode != status {
		t.Fatalf("status = %d, want %d", response.StatusCode, status)
	}
	var errorResponse ErrorResponse
	if err := json.NewDecoder(response.Body).Decode(&errorResponse); err != nil || errorResponse.Code != code {
		t.Fatalf("error response = %#v, %v, want %q", errorResponse, err, code)
	}
}

func assertRecorderErrorCode(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status = %d, want %d body=%s", response.Code, status, response.Body.String())
	}
	var errorResponse ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &errorResponse); err != nil || errorResponse.Code != code {
		t.Fatalf("error response = %#v, %v, want %q", errorResponse, err, code)
	}
}

type updateStubService struct {
	*mutationStubService
	disabled bool
	status   app.UpdateStatus
}

func (service updateStubService) UpdateStatus(context.Context) (app.UpdateStatus, error) {
	if service.status.State != "" {
		return service.status, nil
	}
	return app.UpdateStatus{Enabled: !service.disabled, State: "idle", CurrentVersion: "v1.0.0", Channel: "stable"}, nil
}

func (service updateStubService) CheckUpdate(context.Context, mitigation.Actor, string) (app.UpdateAvailability, error) {
	if service.disabled {
		return app.UpdateAvailability{}, app.ErrUpdateDisabled
	}
	return app.UpdateAvailability{Status: "up_to_date", Reason: "up_to_date", CurrentVersion: "v1.0.0", Channel: "stable"}, nil
}

func (service updateStubService) DownloadUpdate(context.Context, mitigation.Actor, string, io.Reader) (app.UpdateDownloadResult, error) {
	if service.disabled {
		return app.UpdateDownloadResult{}, app.ErrUpdateDisabled
	}
	return app.UpdateDownloadResult{State: "staged", Version: "v1.1.0", ManifestHash: "hash"}, nil
}

func (service updateStubService) ApplyUpdate(_ context.Context, _ mitigation.Actor, _ string, confirm bool) (app.UpdateApplyResult, error) {
	if service.disabled {
		return app.UpdateApplyResult{}, app.ErrUpdateDisabled
	}
	if !confirm {
		return app.UpdateApplyResult{}, app.ErrUpdateConfirmationRequired
	}
	return app.UpdateApplyResult{State: "applying", Version: "v1.1.0", ManifestHash: strings.Repeat("a", 64), IssuedAt: time.Now().UTC()}, nil
}

func (service updateStubService) RollbackUpdate(_ context.Context, _ mitigation.Actor, _ string, confirm bool) (app.UpdateRollbackResult, error) {
	if service.disabled {
		return app.UpdateRollbackResult{}, app.ErrUpdateDisabled
	}
	if !confirm {
		return app.UpdateRollbackResult{}, app.ErrUpdateConfirmationRequired
	}
	return app.UpdateRollbackResult{State: "applying", Version: "v1.1.0", ManifestHash: strings.Repeat("a", 64), IssuedAt: time.Now().UTC()}, nil
}

func (service updateStubService) AutoUpdate(_ context.Context, _ mitigation.Actor, _ string, confirm bool) (app.UpdateAutoResult, error) {
	if service.disabled {
		return app.UpdateAutoResult{}, app.ErrUpdateDisabled
	}
	if !confirm {
		return app.UpdateAutoResult{}, app.ErrUpdateConfirmationRequired
	}
	return app.UpdateAutoResult{State: "checking"}, nil
}

func (service updateStubService) SourceBuild(_ context.Context, _ mitigation.Actor, _ string, confirm bool) (app.UpdateAutoResult, error) {
	if service.disabled {
		return app.UpdateAutoResult{}, app.ErrSourceBuildDisabled
	}
	if !confirm {
		return app.UpdateAutoResult{}, app.ErrUpdateConfirmationRequired
	}
	return app.UpdateAutoResult{State: "fetching"}, nil
}

func TestUpdateRoutesRequireAuthenticationAndAdmin(t *testing.T) {
	t.Parallel()

	service := updateStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	status := httptest.NewRequest(http.MethodGet, updatePath, nil).WithContext(browserContext)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, status)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	status = httptest.NewRequest(http.MethodGet, updatePath, nil).WithContext(browserContext)
	status.Header.Set(SessionHeader, "viewer")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, status)
	if response.Code != http.StatusOK {
		t.Fatalf("viewer update status = %d, body=%s", response.Code, response.Body.String())
	}

	status = httptest.NewRequest(http.MethodPost, updatePath, nil).WithContext(browserContext)
	status.Header.Set(SessionHeader, "viewer")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, status)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")

	check := httptest.NewRequest(http.MethodPost, updatePath+"/check", strings.NewReader(`{}`)).WithContext(browserContext)
	check.Header.Set("Content-Type", "application/json")
	check.Header.Set(SessionHeader, "operator")
	check.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, check)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	check = httptest.NewRequest(http.MethodPost, updatePath+"/check", strings.NewReader(`{}`)).WithContext(browserContext)
	check.Header.Set("Content-Type", "application/json")
	check.Header.Set(SessionHeader, "admin")
	check.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, check)
	if response.Code != http.StatusOK {
		t.Fatalf("admin update check = %d, body=%s", response.Code, response.Body.String())
	}

	download := httptest.NewRequest(http.MethodPost, updatePath+"/download", strings.NewReader("bundle")).WithContext(browserContext)
	download.Header.Set(SessionHeader, "viewer")
	download.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, download)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	download = httptest.NewRequest(http.MethodPost, updatePath+"/download", strings.NewReader("bundle")).WithContext(browserContext)
	download.Header.Set(SessionHeader, "admin")
	download.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, download)
	if response.Code != http.StatusOK {
		t.Fatalf("admin update download = %d, body=%s", response.Code, response.Body.String())
	}

	check = httptest.NewRequest(http.MethodGet, updatePath+"/check", nil).WithContext(browserContext)
	check.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, check)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestFirewallProvisionRouteRequiresAdminAndMapsProvisioningErrors(t *testing.T) {
	t.Parallel()

	service := &mutationStubService{}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodPost, firewallPath+"/provision", strings.NewReader(`{"plan_fingerprint":"fingerprint"}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	request = httptest.NewRequest(http.MethodPost, firewallPath+"/provision", strings.NewReader(`{"plan_fingerprint":"fingerprint"}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("admin provision = %d, body=%s", response.Code, response.Body.String())
	}

	service.provisionError = app.ErrFirewallNotProvisionable
	request = httptest.NewRequest(http.MethodPost, firewallPath+"/provision", strings.NewReader(`{"plan_fingerprint":"fingerprint"}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusConflict, "firewall_not_provisionable")

	service.provisionError = app.ErrFirewallProvisionFailed
	request = httptest.NewRequest(http.MethodPost, firewallPath+"/provision", strings.NewReader(`{"plan_fingerprint":"fingerprint"}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusServiceUnavailable, "firewall_provision_failed")
}

func TestUpdateAutoRouteRequiresAdminCSRFAndConfirmation(t *testing.T) {
	t.Parallel()

	service := updateStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodPost, updatePath+"/auto", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/auto", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/auto", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/auto", strings.NewReader(`{"confirm":false}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "confirmation_required")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/auto", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin auto update = %d, body=%s", response.Code, response.Body.String())
	}
	var payload UpdateAutoResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode auto update: %v", err)
	}
	if payload.Auto.State != "checking" {
		t.Fatalf("auto update state = %q, want checking", payload.Auto.State)
	}

	request = httptest.NewRequest(http.MethodGet, updatePath+"/auto", nil).WithContext(browserContext)
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestUpdateSourceRouteRequiresAdminCSRFAndConfirmation(t *testing.T) {
	t.Parallel()

	service := updateStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodPost, updatePath+"/source", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/source", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/source", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/source", strings.NewReader(`{"confirm":false}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "confirmation_required")

	request = httptest.NewRequest(http.MethodPost, updatePath+"/source", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin source build = %d, body=%s", response.Code, response.Body.String())
	}
	var payload UpdateSourceResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode source build: %v", err)
	}
	if payload.Source.State != "fetching" {
		t.Fatalf("source build state = %q, want fetching", payload.Source.State)
	}

	request = httptest.NewRequest(http.MethodGet, updatePath+"/source", nil).WithContext(browserContext)
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestUpdateRoutesReportDisabled(t *testing.T) {
	t.Parallel()

	service := updateStubService{mutationStubService: &mutationStubService{}, disabled: true}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	check := httptest.NewRequest(http.MethodPost, updatePath+"/check", strings.NewReader(`{}`)).WithContext(browserContext)
	check.Header.Set("Content-Type", "application/json")
	check.Header.Set(SessionHeader, "admin")
	check.Header.Set(CSRFHeader, "csrf")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, check)
	assertRecorderErrorCode(t, response, http.StatusConflict, "update_disabled")

	apply := httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	apply.Header.Set(SessionHeader, "admin")
	apply.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusConflict, "update_disabled")

	rollback := httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	rollback.Header.Set(SessionHeader, "admin")
	rollback.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusConflict, "update_disabled")
}

func TestUpdateApplyRouteRequiresAdminCSRFAndConfirmation(t *testing.T) {
	t.Parallel()

	service := updateStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	apply := httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	apply = httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	apply.Header.Set(SessionHeader, "operator")
	apply.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	apply = httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	apply.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	apply = httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":false}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	apply.Header.Set(SessionHeader, "admin")
	apply.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "confirmation_required")

	apply = httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":true,"path":"/etc/passwd"}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	apply.Header.Set(SessionHeader, "admin")
	apply.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "invalid_request")

	apply = httptest.NewRequest(http.MethodPost, updatePath+"/apply", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	apply.Header.Set("Content-Type", "application/json")
	apply.Header.Set(SessionHeader, "admin")
	apply.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	if response.Code != http.StatusOK {
		t.Fatalf("admin update apply = %d, body=%s", response.Code, response.Body.String())
	}

	apply = httptest.NewRequest(http.MethodGet, updatePath+"/apply", nil).WithContext(browserContext)
	apply.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, apply)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestUpdateRollbackRouteRequiresAdminCSRFAndConfirmation(t *testing.T) {
	t.Parallel()

	service := updateStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	rollback := httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	rollback = httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	rollback.Header.Set(SessionHeader, "operator")
	rollback.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	rollback = httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	rollback.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	rollback = httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":false}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	rollback.Header.Set(SessionHeader, "admin")
	rollback.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "confirmation_required")

	rollback = httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":true,"path":"/etc/passwd"}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	rollback.Header.Set(SessionHeader, "admin")
	rollback.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "invalid_request")

	rollback = httptest.NewRequest(http.MethodPost, updatePath+"/rollback", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	rollback.Header.Set("Content-Type", "application/json")
	rollback.Header.Set(SessionHeader, "admin")
	rollback.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	if response.Code != http.StatusOK {
		t.Fatalf("admin update rollback = %d, body=%s", response.Code, response.Body.String())
	}

	rollback = httptest.NewRequest(http.MethodGet, updatePath+"/rollback", nil).WithContext(browserContext)
	rollback.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, rollback)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
}

// TestUpdateStatusResponseExposesHistoryWithoutPaths verifies the transport
// contract for the update status view: it carries the durable history and the
// stable error code, and it never leaks a staging path or manifest URL.
func TestUpdateStatusResponseExposesHistoryWithoutPaths(t *testing.T) {
	t.Parallel()

	service := updateStubService{
		mutationStubService: &mutationStubService{},
		status: app.UpdateStatus{
			Enabled:        true,
			State:          "failed",
			CurrentVersion: "v1.0.0",
			Channel:        "stable",
			LastError:      "readiness gate failed",
			LastErrorCode:  "readiness_failed",
			History: []app.UpdateHistoryView{
				{
					ID:          "history-1",
					FromVersion: "v1.0.0",
					ToVersion:   "v1.1.0",
					State:       "failed",
					Actor:       "update-helper",
					OccurredAt:  time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
					Detail:      "readiness gate failed",
				},
			},
		},
	}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodGet, updatePath, nil).WithContext(browserContext)
	request.Header.Set(SessionHeader, "viewer")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("update status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload UpdateStatusResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode update status: %v", err)
	}
	if payload.Update.LastErrorCode != "readiness_failed" {
		t.Fatalf("last_error_code = %q, want readiness_failed", payload.Update.LastErrorCode)
	}
	if len(payload.Update.History) != 1 || payload.Update.History[0].State != "failed" {
		t.Fatalf("history = %#v, want one failed record", payload.Update.History)
	}
	body := response.Body.String()
	if strings.Contains(body, "/var/lib/nginx-guard") || strings.Contains(body, "https://") {
		t.Fatalf("update status leaked a path or URL: %s", body)
	}
}

func timePointer(value time.Time) *time.Time { return &value }

type settingsStubService struct {
	*mutationStubService
	restartRequested *bool
}

func (service settingsStubService) RuntimeSettings(context.Context) (app.RuntimeSettingsView, error) {
	return app.RuntimeSettingsView{
		NFTablesEnabled: false,
		NFTablesSource:  "sqlite",
		Ingestion:       app.IngestionSettingsView{QueueCapacity: 4096, MaxRecordBytes: 65536, PollIntervalMS: 250, RecentEvents: 512},
		Sources:         []app.SourceSettingsView{{ID: "nginx-main", Path: "/var/log/nginx/nginx-guard.json", Enabled: true, Topology: "direct"}},
		AI:              app.AISettingsView{Enabled: false, BaseURL: "", Model: "", APIKeySet: false, TimeoutSeconds: 30, MaxTokens: 512, TriggerScore: 70},
	}, nil
}

func (service settingsStubService) UpdateRuntimeSettings(_ context.Context, update app.RuntimeSettingsUpdate, actor mitigation.Actor, _ string) (app.RuntimeSettingsView, error) {
	if update.Ingestion.QueueCapacity <= 0 {
		return app.RuntimeSettingsView{}, app.ErrInvalidSettings
	}
	return app.RuntimeSettingsView{
		NFTablesEnabled: update.NFTablesEnabled,
		NFTablesSource:  "sqlite",
		Ingestion:       update.Ingestion,
		Sources:         update.Sources,
		AI: app.AISettingsView{
			Enabled:        update.AI.Enabled,
			BaseURL:        update.AI.BaseURL,
			Model:          update.AI.Model,
			APIKeySet:      update.AI.APIKey != "",
			TimeoutSeconds: update.AI.TimeoutSeconds,
			MaxTokens:      update.AI.MaxTokens,
			TriggerScore:   update.AI.TriggerScore,
		},
		UpdatedBy:       actor.ID,
		RestartRequired: true,
	}, nil
}

func (service settingsStubService) TestAIConnection(_ context.Context, actor mitigation.Actor, _ string) (app.AITestResult, error) {
	if actor.ID == "" {
		return app.AITestResult{}, app.ErrAIDisabled
	}
	return app.AITestResult{Reachable: true, Model: "gpt-4o-mini", LatencyMS: 7, ReplyPreview: "ok"}, nil
}

func (service settingsStubService) RequestRestart(_ context.Context, _ mitigation.Actor, _ string, confirm bool) error {
	if !confirm {
		return app.ErrRestartConfirmationRequired
	}
	if service.restartRequested != nil {
		*service.restartRequested = true
	}
	return nil
}

func TestSettingsRoutesRequireAuthenticationAndAdmin(t *testing.T) {
	t.Parallel()

	service := settingsStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodGet, settingsPath, nil).WithContext(browserContext)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	request = httptest.NewRequest(http.MethodGet, settingsPath, nil).WithContext(browserContext)
	request.Header.Set(SessionHeader, "viewer")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("viewer settings read = %d, body=%s", response.Code, response.Body.String())
	}
	var payload RuntimeSettingsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if payload.Settings.NFTablesSource != "sqlite" || len(payload.Settings.Sources) != 1 {
		t.Fatalf("settings payload = %#v, want stored SQLite settings", payload.Settings)
	}

	body := `{"nftables_enabled":true,"ingestion":{"queue_capacity":256,"max_record_bytes":4096,"poll_interval_ms":50,"recent_events":25},"sources":[{"id":"nginx-main","path":"/var/log/nginx/nginx-guard.json","enabled":true,"topology":"direct","default_vhost":"example.test"}]}`

	request = httptest.NewRequest(http.MethodPost, settingsPath, strings.NewReader(body)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	request = httptest.NewRequest(http.MethodPost, settingsPath, strings.NewReader(body)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	request = httptest.NewRequest(http.MethodPost, settingsPath, strings.NewReader(`{"nftables_enabled":true,"ingestion":{"queue_capacity":0,"max_record_bytes":4096,"poll_interval_ms":50,"recent_events":25},"sources":[]}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "invalid_request")

	request = httptest.NewRequest(http.MethodPost, settingsPath, strings.NewReader(body)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin settings update = %d, body=%s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode updated settings: %v", err)
	}
	if !payload.Settings.NFTablesEnabled || payload.Settings.NFTablesSource != "sqlite" || !payload.Settings.RestartRequired {
		t.Fatalf("updated settings = %#v, want stored SQLite update with restart requirement", payload.Settings)
	}
}

func TestSystemRestartRouteRequiresAdminCSRFAndConfirmation(t *testing.T) {
	t.Parallel()

	restartRequested := false
	service := settingsStubService{mutationStubService: &mutationStubService{}, restartRequested: &restartRequested}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodPost, systemPath+"/restart", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	request = httptest.NewRequest(http.MethodPost, systemPath+"/restart", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	request = httptest.NewRequest(http.MethodPost, systemPath+"/restart", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	request = httptest.NewRequest(http.MethodPost, systemPath+"/restart", strings.NewReader(`{"confirm":false}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusBadRequest, "confirmation_required")

	request = httptest.NewRequest(http.MethodPost, systemPath+"/restart", strings.NewReader(`{"confirm":true}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin restart = %d, body=%s", response.Code, response.Body.String())
	}
	if !restartRequested {
		t.Fatal("restart service was not called")
	}

	request = httptest.NewRequest(http.MethodGet, systemPath+"/restart", nil).WithContext(browserContext)
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestAITestRouteRequiresAdminAndCSRF(t *testing.T) {
	t.Parallel()

	service := settingsStubService{mutationStubService: &mutationStubService{}}
	handler := newHandler(service, PeerPolicy{ControlUIDs: []int{1000}, WebUIDs: []int{1001}})
	browserContext := context.WithValue(context.Background(), peerContextKey{}, peer{UID: 1001, PID: 7})

	request := httptest.NewRequest(http.MethodPost, aiPath+"/test", strings.NewReader(`{}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusUnauthorized, "unauthenticated")

	request = httptest.NewRequest(http.MethodPost, aiPath+"/test", strings.NewReader(`{}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "operator")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "forbidden")

	request = httptest.NewRequest(http.MethodPost, aiPath+"/test", strings.NewReader(`{}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusForbidden, "csrf_invalid")

	request = httptest.NewRequest(http.MethodGet, aiPath+"/test", nil).WithContext(browserContext)
	request.Header.Set(SessionHeader, "admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertRecorderErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")

	request = httptest.NewRequest(http.MethodPost, aiPath+"/test", strings.NewReader(`{}`)).WithContext(browserContext)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(SessionHeader, "admin")
	request.Header.Set(CSRFHeader, "csrf")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin AI test = %d, body=%s", response.Code, response.Body.String())
	}
	var payload AITestResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode AI test response: %v", err)
	}
	if !payload.Result.Reachable || payload.Result.Model != "gpt-4o-mini" || payload.Result.ReplyPreview != "ok" {
		t.Fatalf("AI test result = %#v, want bounded reachable result", payload.Result)
	}
}
