package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
)

// Client is a typed Unix-socket client for the local control API.
type Client struct {
	httpClient *http.Client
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

func (client *Client) get(ctx context.Context, path string, destination any) error {
	parsedPath, err := url.Parse(path)
	if err != nil {
		return fmt.Errorf("parse control path: %w", err)
	}
	requestURL := (&url.URL{Scheme: "http", Host: "unix", Path: parsedPath.Path, RawQuery: parsedPath.RawQuery}).String()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return fmt.Errorf("create control request: %w", err)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("call control API: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		var apiError ErrorResponse
		if err := json.NewDecoder(response.Body).Decode(&apiError); err == nil && apiError.Code != "" {
			return fmt.Errorf("control API %s: %s", apiError.Code, apiError.Message)
		}
		return fmt.Errorf("control API returned %s", response.Status)
	}
	if err := json.NewDecoder(response.Body).Decode(destination); err != nil {
		return fmt.Errorf("decode control API response: %w", err)
	}
	return nil
}
