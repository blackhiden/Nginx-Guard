// Package control defines the versioned daemon control API transport boundary.
package control

import "github.com/nginx-guard/nginx-guard/internal/app"

import "github.com/nginx-guard/nginx-guard/internal/firewall"

const (
	// APIVersion identifies the local control API contract.
	APIVersion    = "v1"
	statusPath    = "/v1/status"
	sourcesPath   = "/v1/sources"
	eventsPath    = "/v1/events"
	policyPath    = "/v1/policy"
	decisionsPath = "/v1/decisions"
	doctorPath    = "/v1/diagnostics"
	firewallPath  = "/v1/firewall"
)

// ErrorResponse is a stable, non-sensitive local API error payload.
type ErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// StatusResponse returns daemon status through the local API.
type StatusResponse struct {
	Status app.Status `json:"status"`
}

// SourcesResponse returns configured source status through the local API.
type SourcesResponse struct {
	Sources []app.SourceStatus `json:"sources"`
}

// EventsResponse returns a bounded snapshot of canonical recent events.
type EventsResponse struct {
	Events []app.EventSummary `json:"events"`
}

// PolicyResponse returns active observe-only policy status.
type PolicyResponse struct {
	Policy app.PolicyStatus `json:"policy"`
}

// DecisionsResponse returns a bounded snapshot of recent policy outcomes.
type DecisionsResponse struct {
	Decisions []app.DecisionSummary `json:"decisions"`
}

// DiagnosticsResponse returns daemon diagnostics through the local API.
type DiagnosticsResponse struct {
	Diagnostics app.Diagnostics `json:"diagnostics"`
}

// FirewallStatusResponse returns read-only nftables inspection through the local API.
type FirewallStatusResponse struct {
	Firewall firewall.Status `json:"firewall"`
}

// FirewallPlanResponse returns the typed dry-run firewall plan and its preflight result.
type FirewallPlanResponse struct {
	Result firewall.PlanResult `json:"result"`
}
