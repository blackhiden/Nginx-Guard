package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/app"
)

// Client is a typed Unix-socket client for the local control API.
type Client struct {
	httpClient *http.Client
}

// ForwardRequest is a fixed-contract request forwarded by the unprivileged WebUI process.
// Callers must use documented versioned paths and never pass browser-controlled paths directly.
type ForwardRequest struct {
	Method    string
	Path      string
	Body      json.RawMessage
	Session   string
	CSRF      string
	UserAgent string
	RequestID string
}

// ForwardResponse preserves a daemon API status and bounded JSON response for the WebUI adapter.
type ForwardResponse struct {
	Status int
	Body   json.RawMessage
}

// NewClient creates a client connected only to the given local Unix socket.
func NewClient(socketPath string) (*Client, error) {
	if !filepath.IsAbs(socketPath) {
		return nil, fmt.Errorf("control socket path must be absolute")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableCompression: true,
	}
	return &Client{httpClient: &http.Client{Transport: transport, Timeout: 10 * time.Second}}, nil
}

// Status retrieves daemon status.
func (client *Client) Status(ctx context.Context) (StatusResponse, error) {
	var response StatusResponse
	return response, client.get(ctx, statusPath, &response)
}

// Sources retrieves configured source state.
func (client *Client) Sources(ctx context.Context) (SourcesResponse, error) {
	var response SourcesResponse
	return response, client.get(ctx, sourcesPath, &response)
}

// Events retrieves a bounded snapshot of canonical recent events.
func (client *Client) Events(ctx context.Context, filter app.EventFilter) (EventsResponse, error) {
	var response EventsResponse
	values := url.Values{}
	if filter.SourceID != "" {
		values.Set("source", filter.SourceID)
	}
	if filter.Limit > 0 {
		values.Set("limit", strconv.Itoa(filter.Limit))
	}
	return response, client.get(ctx, eventsPath+"?"+values.Encode(), &response)
}

// Policy retrieves active observe-only policy status.
func (client *Client) Policy(ctx context.Context) (PolicyResponse, error) {
	var response PolicyResponse
	return response, client.get(ctx, policyPath, &response)
}

// ModePreview retrieves server-side safety checks for an operating mode.
func (client *Client) ModePreview(ctx context.Context, mode string) (ModePreviewResponse, error) {
	var response ModePreviewResponse
	values := url.Values{}
	if mode != "" {
		values.Set("mode", mode)
	}
	return response, client.get(ctx, modePath+"?"+values.Encode(), &response)
}

// SetMode requests an explicit administrator-controlled operating-mode transition.
func (client *Client) SetMode(ctx context.Context, request ModeChangeRequest) (ModePreviewResponse, error) {
	var response ModePreviewResponse
	return response, client.request(ctx, http.MethodPost, modePath, request, &response)
}

// Audit retrieves bounded immutable audit history.
func (client *Client) Audit(ctx context.Context, filter app.AuditFilter) (AuditResponse, error) {
	var response AuditResponse
	values := url.Values{}
	if filter.Operation != "" {
		values.Set("operation", filter.Operation)
	}
	if filter.TargetType != "" {
		values.Set("target_type", filter.TargetType)
	}
	if filter.Limit > 0 {
		values.Set("limit", strconv.Itoa(filter.Limit))
	}
	return response, client.get(ctx, auditPath+"?"+values.Encode(), &response)
}

// Decisions retrieves a bounded snapshot of recent policy outcomes.
func (client *Client) Decisions(ctx context.Context, filter app.DecisionFilter) (DecisionsResponse, error) {
	var response DecisionsResponse
	values := url.Values{}
	if filter.SourceID != "" {
		values.Set("source", filter.SourceID)
	}
	if filter.ClientIP != "" {
		values.Set("client_ip", filter.ClientIP)
	}
	if filter.VHost != "" {
		values.Set("vhost", filter.VHost)
	}
	if filter.Action != "" {
		values.Set("action", filter.Action)
	}
	if filter.Limit > 0 {
		values.Set("limit", strconv.Itoa(filter.Limit))
	}
	return response, client.get(ctx, decisionsPath+"?"+values.Encode(), &response)
}

// Diagnostics retrieves daemon diagnostics.
func (client *Client) Diagnostics(ctx context.Context) (DiagnosticsResponse, error) {
	var response DiagnosticsResponse
	return response, client.get(ctx, doctorPath, &response)
}

// Readiness retrieves stable daemon readiness state.
func (client *Client) Readiness(ctx context.Context) (ReadinessResponse, error) {
	var response ReadinessResponse
	return response, client.get(ctx, readinessPath, &response)
}

// FirewallStatus retrieves read-only firewall inspection results.
func (client *Client) FirewallStatus(ctx context.Context) (FirewallStatusResponse, error) {
	var response FirewallStatusResponse
	return response, client.get(ctx, firewallPath+"/status", &response)
}

// FirewallPlan retrieves the typed dry-run firewall plan and its preflight result.
func (client *Client) FirewallPlan(ctx context.Context) (FirewallPlanResponse, error) {
	var response FirewallPlanResponse
	return response, client.get(ctx, firewallPath+"/plan", &response)
}

// AutomaticPlan retrieves a bounded automatic-enforcement simulation.
func (client *Client) AutomaticPlan(ctx context.Context, limit int) (AutomaticPlanResponse, error) {
	var response AutomaticPlanResponse
	values := url.Values{}
	if limit > 0 {
		values.Set("limit", strconv.Itoa(limit))
	}
	return response, client.get(ctx, automaticPath+"?"+values.Encode(), &response)
}

// Reconciliation retrieves the last persisted owned-resource inspection.
func (client *Client) Reconciliation(ctx context.Context) (struct {
	Reconciliation app.ReconciliationStatus `json:"reconciliation"`
}, error) {
	var response struct {
		Reconciliation app.ReconciliationStatus `json:"reconciliation"`
	}
	return response, client.get(ctx, reconcilePath, &response)
}

// ReconcileNow requests a fresh administrator-authorized owned-resource inspection.
func (client *Client) ReconcileNow(ctx context.Context) (struct {
	Reconciliation app.ReconciliationStatus `json:"reconciliation"`
}, error) {
	var response struct {
		Reconciliation app.ReconciliationStatus `json:"reconciliation"`
	}
	return response, client.request(ctx, http.MethodPost, reconcilePath, struct{}{}, &response)
}

// Blocks retrieves bounded durable manual block history.
func (client *Client) Blocks(ctx context.Context, filter app.BlockFilter) (BlocksResponse, error) {
	var response BlocksResponse
	values := url.Values{}
	for _, state := range filter.States {
		values.Add("state", state)
	}
	if filter.Limit > 0 {
		values.Set("limit", strconv.Itoa(filter.Limit))
	}
	return response, client.get(ctx, blocksPath+"?"+values.Encode(), &response)
}

// AddBlock creates one temporary manual host-address block.
func (client *Client) AddBlock(ctx context.Context, request BlockAddRequest) (BlockResponse, error) {
	var response BlockResponse
	return response, client.request(ctx, http.MethodPost, blocksPath, request, &response)
}

// RemoveBlock revokes one active manual host-address block.
func (client *Client) RemoveBlock(ctx context.Context, request BlockRemoveRequest) (BlockResponse, error) {
	var response BlockResponse
	return response, client.request(ctx, http.MethodDelete, blocksPath, request, &response)
}

// Allows retrieves current persistent address/CIDR exemptions.
func (client *Client) Allows(ctx context.Context) (AllowsResponse, error) {
	var response AllowsResponse
	return response, client.get(ctx, allowsPath, &response)
}

// AddAllow creates a persistent address/CIDR exemption.
func (client *Client) AddAllow(ctx context.Context, request AllowRequest) (AllowResponse, error) {
	var response AllowResponse
	return response, client.request(ctx, http.MethodPost, allowsPath, request, &response)
}

// RemoveAllow removes a persistent address/CIDR exemption.
func (client *Client) RemoveAllow(ctx context.Context, request AllowRequest) error {
	return client.request(ctx, http.MethodDelete, allowsPath, request, nil)
}

// AuthorizeFirewallPlan records explicit authorization for the current typed firewall plan.
func (client *Client) AuthorizeFirewallPlan(ctx context.Context) (FirewallAuthorizationResponse, error) {
	var response FirewallAuthorizationResponse
	return response, client.request(ctx, http.MethodPost, firewallPath+"/authorize", struct{}{}, &response)
}

// ProvisionFirewallFoundation creates only an absent foundation that exactly matches a reviewed plan fingerprint.
func (client *Client) ProvisionFirewallFoundation(ctx context.Context, request FirewallProvisionRequest) error {
	return client.request(ctx, http.MethodPost, firewallPath+"/provision", request, nil)
}

// EmergencyDisableFirewall removes only the verified and explicitly authorized owned foundation.
func (client *Client) EmergencyDisableFirewall(ctx context.Context) error {
	return client.request(ctx, http.MethodPost, firewallPath+"/emergency-disable", struct{}{}, nil)
}

// RollbackAutomatic revokes active automatic blocks after a confirmed typed removal batch.
func (client *Client) RollbackAutomatic(ctx context.Context) (RollbackResponse, error) {
	var response RollbackResponse
	return response, client.request(ctx, http.MethodPost, automaticPath+"/rollback", struct{}{}, &response)
}

// BootstrapAdmin creates the first local administrator through an authorized direct peer.
func (client *Client) BootstrapAdmin(ctx context.Context, request UserBootstrapRequest) (UserResponse, error) {
	var response UserResponse
	return response, client.request(ctx, http.MethodPost, usersPath+"/bootstrap", request, &response)
}

// CreateUser creates one local account through an authorized direct peer.
func (client *Client) CreateUser(ctx context.Context, request UserCreateRequest) (UserResponse, error) {
	var response UserResponse
	return response, client.request(ctx, http.MethodPost, usersPath, request, &response)
}

// Users retrieves credential-safe local account summaries.
func (client *Client) Users(ctx context.Context) (UsersResponse, error) {
	var response UsersResponse
	return response, client.get(ctx, usersPath, &response)
}

// DisableUser disables one account and revokes its sessions.
func (client *Client) DisableUser(ctx context.Context, id string) error {
	return client.request(ctx, http.MethodPost, usersPath+"/"+url.PathEscape(id)+"/disable", struct{}{}, nil)
}

// ResetUserPassword stores a new password hash and invalidates the account's sessions.
func (client *Client) ResetUserPassword(ctx context.Context, id string, request PasswordResetRequest) error {
	return client.request(ctx, http.MethodPost, usersPath+"/"+url.PathEscape(id)+"/password", request, nil)
}

// UpdateStatus retrieves the durable update lifecycle state.
func (client *Client) UpdateStatus(ctx context.Context) (UpdateStatusResponse, error) {
	var response UpdateStatusResponse
	return response, client.get(ctx, updatePath, &response)
}

// CheckUpdate requests a bounded manifest check.
func (client *Client) CheckUpdate(ctx context.Context) (UpdateAvailabilityResponse, error) {
	var response UpdateAvailabilityResponse
	return response, client.request(ctx, http.MethodPost, updatePath+"/check", struct{}{}, &response)
}

// DownloadUpdate forwards a bundle for verification and staging.
func (client *Client) DownloadUpdate(ctx context.Context, bundle io.Reader) (UpdateDownloadResponse, error) {
	var response UpdateDownloadResponse
	return response, client.requestStream(ctx, http.MethodPost, updatePath+"/download", bundle, &response)
}

// ApplyUpdate requests an explicit administrator-confirmed apply of the staged bundle.
func (client *Client) ApplyUpdate(ctx context.Context, request UpdateApplyRequest) (UpdateApplyResponse, error) {
	var response UpdateApplyResponse
	return response, client.request(ctx, http.MethodPost, updatePath+"/apply", request, &response)
}

// RollbackUpdate requests an explicit administrator-confirmed rollback of the installed version.
func (client *Client) RollbackUpdate(ctx context.Context, request UpdateRollbackRequest) (UpdateRollbackResponse, error) {
	var response UpdateRollbackResponse
	return response, client.request(ctx, http.MethodPost, updatePath+"/rollback", request, &response)
}

// AutoUpdate requests an explicit administrator-confirmed automatic update.
func (client *Client) AutoUpdate(ctx context.Context, request UpdateAutoRequest) (UpdateAutoResponse, error) {
	var response UpdateAutoResponse
	return response, client.request(ctx, http.MethodPost, updatePath+"/auto", request, &response)
}

// SourceBuild requests an explicit administrator-confirmed source build update.
func (client *Client) SourceBuild(ctx context.Context, request UpdateSourceRequest) (UpdateSourceResponse, error) {
	var response UpdateSourceResponse
	return response, client.request(ctx, http.MethodPost, updatePath+"/source", request, &response)
}

// RuntimeSettings retrieves the effective operator-managed configuration.
func (client *Client) RuntimeSettings(ctx context.Context) (RuntimeSettingsResponse, error) {
	var response RuntimeSettingsResponse
	return response, client.get(ctx, settingsPath, &response)
}

// UpdateRuntimeSettings replaces the operator-managed runtime settings.
func (client *Client) UpdateRuntimeSettings(ctx context.Context, request RuntimeSettingsUpdateRequest) (RuntimeSettingsResponse, error) {
	var response RuntimeSettingsResponse
	return response, client.request(ctx, http.MethodPost, settingsPath, request, &response)
}

// RequestRestart asks the daemon to exit so the service manager restarts it.
func (client *Client) RequestRestart(ctx context.Context, request SystemRestartRequest) (SystemRestartResponse, error) {
	var response SystemRestartResponse
	return response, client.request(ctx, http.MethodPost, systemPath+"/restart", request, &response)
}

// Forward calls a fixed, versioned daemon API contract on behalf of the unprivileged WebUI process.
func (client *Client) Forward(ctx context.Context, forward ForwardRequest) (ForwardResponse, error) {
	parsedPath, err := url.Parse(forward.Path)
	if err != nil || !allowedForwardPath(parsedPath.Path) {
		return ForwardResponse{}, fmt.Errorf("invalid forwarded control path")
	}
	requestURL := (&url.URL{Scheme: "http", Host: "unix", Path: parsedPath.Path, RawQuery: parsedPath.RawQuery}).String()
	var body io.Reader
	if len(forward.Body) > 0 {
		body = bytes.NewReader(forward.Body)
	}
	request, err := http.NewRequestWithContext(ctx, forward.Method, requestURL, body)
	if err != nil {
		return ForwardResponse{}, fmt.Errorf("create forwarded control request: %w", err)
	}
	if len(forward.Body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	if forward.Session != "" {
		request.Header.Set(SessionHeader, forward.Session)
	}
	if forward.CSRF != "" {
		request.Header.Set(CSRFHeader, forward.CSRF)
	}
	if forward.UserAgent != "" {
		request.Header.Set("User-Agent", forward.UserAgent)
	}
	if forward.RequestID != "" {
		request.Header.Set(RequestIDHeader, forward.RequestID)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return ForwardResponse{}, fmt.Errorf("forward control request: %w", err)
	}
	defer response.Body.Close()
	contents, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return ForwardResponse{}, fmt.Errorf("read forwarded control response: %w", err)
	}
	if len(contents) > 1<<20 {
		return ForwardResponse{}, fmt.Errorf("forwarded control response exceeds limit")
	}
	return ForwardResponse{Status: response.StatusCode, Body: json.RawMessage(contents)}, nil
}

// ForwardStream calls a fixed, versioned daemon API contract with a streaming
// binary body on behalf of the unprivileged WebUI process. It preserves the
// same session, CSRF, and request-id headers as Forward.
func (client *Client) ForwardStream(ctx context.Context, forward ForwardRequest, body io.Reader) (ForwardResponse, error) {
	parsedPath, err := url.Parse(forward.Path)
	if err != nil || !allowedForwardPath(parsedPath.Path) {
		return ForwardResponse{}, fmt.Errorf("invalid forwarded control path")
	}
	requestURL := (&url.URL{Scheme: "http", Host: "unix", Path: parsedPath.Path, RawQuery: parsedPath.RawQuery}).String()
	request, err := http.NewRequestWithContext(ctx, forward.Method, requestURL, body)
	if err != nil {
		return ForwardResponse{}, fmt.Errorf("create forwarded control request: %w", err)
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	if forward.Session != "" {
		request.Header.Set(SessionHeader, forward.Session)
	}
	if forward.CSRF != "" {
		request.Header.Set(CSRFHeader, forward.CSRF)
	}
	if forward.UserAgent != "" {
		request.Header.Set("User-Agent", forward.UserAgent)
	}
	if forward.RequestID != "" {
		request.Header.Set(RequestIDHeader, forward.RequestID)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return ForwardResponse{}, fmt.Errorf("forward control request: %w", err)
	}
	defer response.Body.Close()
	contents, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return ForwardResponse{}, fmt.Errorf("read forwarded control response: %w", err)
	}
	if len(contents) > 1<<20 {
		return ForwardResponse{}, fmt.Errorf("forwarded control response exceeds limit")
	}
	return ForwardResponse{Status: response.StatusCode, Body: json.RawMessage(contents)}, nil
}

func allowedForwardPath(path string) bool {
	switch path {
	case statusPath, sourcesPath, eventsPath, policyPath, decisionsPath, doctorPath,
		readinessPath,
		modePath, auditPath,
		automaticPath, reconcilePath, automaticPath + "/rollback",
		firewallPath + "/status", firewallPath + "/plan", firewallPath + "/authorize", firewallPath + "/provision",
		blocksPath, allowsPath, usersPath, usersPath + "/bootstrap",
		updatePath, updatePath + "/check", updatePath + "/download", updatePath + "/apply", updatePath + "/rollback", updatePath + "/auto", updatePath + "/source",
		settingsPath, systemPath + "/restart", aiPath + "/test",
		authPath + "/login", authPath + "/session", authPath + "/logout":
		return true
	default:
		return false
	}
}

func (client *Client) get(ctx context.Context, path string, destination any) error {
	return client.request(ctx, http.MethodGet, path, nil, destination)
}

func (client *Client) request(ctx context.Context, method, path string, payload any, destination any) error {
	parsedPath, err := url.Parse(path)
	if err != nil {
		return fmt.Errorf("parse control path: %w", err)
	}
	requestURL := (&url.URL{Scheme: "http", Host: "unix", Path: parsedPath.Path, RawQuery: parsedPath.RawQuery}).String()
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode control request: %w", err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, requestURL, body)
	if err != nil {
		return fmt.Errorf("create control request: %w", err)
	}
	request.Header.Set(RequestIDHeader, uuid.NewString())
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("call control API: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var apiError ErrorResponse
		if err := json.NewDecoder(response.Body).Decode(&apiError); err == nil && apiError.Code != "" {
			return fmt.Errorf("control API %s: %s", apiError.Code, apiError.Message)
		}
		return fmt.Errorf("control API returned %s", response.Status)
	}
	if destination == nil || response.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(response.Body).Decode(destination); err != nil {
		return fmt.Errorf("decode control API response: %w", err)
	}
	return nil
}

// requestStream sends a bounded binary body to a fixed control path.
func (client *Client) requestStream(ctx context.Context, method, path string, body io.Reader, destination any) error {
	parsedPath, err := url.Parse(path)
	if err != nil {
		return fmt.Errorf("parse control path: %w", err)
	}
	requestURL := (&url.URL{Scheme: "http", Host: "unix", Path: parsedPath.Path, RawQuery: parsedPath.RawQuery}).String()
	request, err := http.NewRequestWithContext(ctx, method, requestURL, body)
	if err != nil {
		return fmt.Errorf("create control request: %w", err)
	}
	request.Header.Set(RequestIDHeader, uuid.NewString())
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("call control API: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var apiError ErrorResponse
		if err := json.NewDecoder(response.Body).Decode(&apiError); err == nil && apiError.Code != "" {
			return fmt.Errorf("control API %s: %s", apiError.Code, apiError.Message)
		}
		return fmt.Errorf("control API returned %s", response.Status)
	}
	if destination == nil || response.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(response.Body).Decode(destination); err != nil {
		return fmt.Errorf("decode control API response: %w", err)
	}
	return nil
}
