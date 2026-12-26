// Package control defines the versioned daemon control API transport boundary.
package control

import "github.com/nginx-guard/nginx-guard/internal/app"

import "github.com/nginx-guard/nginx-guard/internal/auth"

import "github.com/nginx-guard/nginx-guard/internal/firewall"

import "github.com/nginx-guard/nginx-guard/internal/metrics"

const (
	// APIVersion identifies the local control API contract.
	APIVersion    = "v1"
	statusPath    = "/v1/status"
	sourcesPath   = "/v1/sources"
	eventsPath    = "/v1/events"
	policyPath    = "/v1/policy"
	decisionsPath = "/v1/decisions"
	doctorPath    = "/v1/diagnostics"
	readinessPath = "/v1/readiness"
	modePath      = "/v1/policy/mode"
	auditPath     = "/v1/audit"
	automaticPath = "/v1/automatic"
	reconcilePath = "/v1/firewall/reconcile"
	firewallPath  = "/v1/firewall"
	blocksPath    = "/v1/blocks"
	allowsPath    = "/v1/allows"
	usersPath     = "/v1/users"
	authPath      = "/v1/auth"
	updatePath    = "/v1/update"
	settingsPath  = "/v1/settings"
	systemPath    = "/v1/system"
	aiPath        = "/v1/ai"
)

const (
	// SessionHeader carries an opaque browser session only from the configured WebUI peer.
	SessionHeader = "X-Nginx-Guard-Session"
	// CSRFHeader carries an opaque CSRF value for state-changing browser requests.
	CSRFHeader = "X-Nginx-Guard-CSRF"
	// RequestIDHeader carries a bounded client-generated correlation identifier without credential material.
	RequestIDHeader = "X-Nginx-Guard-Request-ID"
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

// AutomaticPlanResponse returns a server-side automatic enforcement dry run.
type AutomaticPlanResponse struct {
	Plan app.AutomaticPlan `json:"plan"`
}

// RollbackResponse returns automatic blocks revoked by a confirmed rollback.
type RollbackResponse struct {
	Blocks []app.Block `json:"blocks"`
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

// ModePreviewResponse returns server-side operating-mode safety checks.
type ModePreviewResponse struct {
	Preview app.ModePreview `json:"preview"`
}

// ModeChangeRequest requests an explicit administrator-controlled mode transition.
type ModeChangeRequest struct {
	Mode string `json:"mode"`
}

// AuditResponse returns bounded immutable audit history.
type AuditResponse struct {
	Records []app.AuditRecord `json:"records"`
}

// DecisionsResponse returns a bounded snapshot of recent policy outcomes.
type DecisionsResponse struct {
	Decisions []app.DecisionSummary `json:"decisions"`
}

// DiagnosticsResponse returns daemon diagnostics through the local API.
type DiagnosticsResponse struct {
	Diagnostics app.Diagnostics `json:"diagnostics"`
}

// ReadinessResponse returns stable daemon readiness state.
type ReadinessResponse struct {
	Readiness metrics.Readiness `json:"readiness"`
}

// FirewallStatusResponse returns read-only nftables inspection through the local API.
type FirewallStatusResponse struct {
	Firewall firewall.Status `json:"firewall"`
}

// FirewallPlanResponse returns the typed dry-run firewall plan and its preflight result.
type FirewallPlanResponse struct {
	Result          firewall.PlanResult `json:"result"`
	PlanFingerprint string              `json:"plan_fingerprint"`
}

// BlockAddRequest creates one bounded temporary host-address block.
type BlockAddRequest struct {
	Target     string `json:"target"`
	DurationMS int64  `json:"duration_ms"`
	Reason     string `json:"reason"`
}

// BlockRemoveRequest revokes one active host-address block.
type BlockRemoveRequest struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// BlocksResponse returns bounded manual block history.
type BlocksResponse struct {
	Blocks []app.Block `json:"blocks"`
}

// BlockResponse returns one manual block result.
type BlockResponse struct {
	Block app.Block `json:"block"`
}

// AllowRequest creates or removes a persistent address/CIDR exemption.
type AllowRequest struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// AllowsResponse returns current operator-managed exemptions.
type AllowsResponse struct {
	Allows []app.AllowEntry `json:"allows"`
}

// AllowResponse returns one allowlist entry.
type AllowResponse struct {
	Allow app.AllowEntry `json:"allow"`
}

// FirewallAuthorizationResponse confirms explicit approval for one typed plan fingerprint.
type FirewallAuthorizationResponse struct {
	PlanFingerprint string `json:"plan_fingerprint"`
}

// FirewallProvisionRequest confirms the exact typed plan an administrator reviewed before creation.
type FirewallProvisionRequest struct {
	PlanFingerprint string `json:"plan_fingerprint"`
}

// UserCreateRequest creates a fixed-role local account.
type UserCreateRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// UserBootstrapRequest creates the one initial administrator.
type UserBootstrapRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// PasswordResetRequest changes an account password and invalidates its sessions.
type PasswordResetRequest struct {
	Password string `json:"password"`
}

// UsersResponse returns credential-safe account summaries.
type UsersResponse struct {
	Users []app.User `json:"users"`
}

// UserResponse returns one credential-safe account summary.
type UserResponse struct {
	User app.User `json:"user"`
}

// LoginRequest contains browser credentials forwarded only by the authorized WebUI peer.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// PrincipalResponse describes an authenticated account without exposing credential hashes.
type PrincipalResponse struct {
	UserID    string `json:"user_id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	SessionID string `json:"session_id"`
}

// LoginResponse carries opaque browser values only to the configured local WebUI process.
type LoginResponse struct {
	Token     string            `json:"token"`
	CSRFToken string            `json:"csrf_token"`
	ExpiresAt string            `json:"expires_at"`
	Principal PrincipalResponse `json:"principal"`
}

// SessionResponse returns the current authenticated browser identity.
type SessionResponse struct {
	Principal PrincipalResponse `json:"principal"`
}

// UpdateStatusResponse returns the durable update lifecycle state.
type UpdateStatusResponse struct {
	Update app.UpdateStatus `json:"update"`
}

// UpdateAvailabilityResponse returns the bounded result of an update check.
type UpdateAvailabilityResponse struct {
	Availability app.UpdateAvailability `json:"availability"`
}

// UpdateDownloadResponse returns the bounded result of a verified staging.
type UpdateDownloadResponse struct {
	Download app.UpdateDownloadResult `json:"download"`
}

// UpdateApplyRequest requests an explicit administrator-confirmed apply.
type UpdateApplyRequest struct {
	Confirm bool `json:"confirm"`
}

// UpdateApplyResponse returns the bounded result of an authorized apply request.
type UpdateApplyResponse struct {
	Apply app.UpdateApplyResult `json:"apply"`
}

// UpdateRollbackRequest requests an explicit administrator-confirmed rollback.
type UpdateRollbackRequest struct {
	Confirm bool `json:"confirm"`
}

// UpdateRollbackResponse returns the bounded result of an authorized rollback request.
type UpdateRollbackResponse struct {
	Rollback app.UpdateRollbackResult `json:"rollback"`
}

// UpdateAutoRequest requests an explicit administrator-confirmed automatic update.
type UpdateAutoRequest struct {
	Confirm bool `json:"confirm"`
}

// UpdateAutoResponse returns the bounded result of an automatic update request.
type UpdateAutoResponse struct {
	Auto app.UpdateAutoResult `json:"auto"`
}

// UpdateSourceRequest requests an explicit administrator-confirmed source build update.
type UpdateSourceRequest struct {
	Confirm bool `json:"confirm"`
}

// UpdateSourceResponse returns the bounded result of a source build update request.
type UpdateSourceResponse struct {
	Source app.UpdateAutoResult `json:"source"`
}

// RuntimeSettingsResponse returns the effective operator-managed configuration.
type RuntimeSettingsResponse struct {
	Settings app.RuntimeSettingsView `json:"settings"`
}

// IngestionSettingsRequest carries bounded ingestion configuration values.
type IngestionSettingsRequest struct {
	QueueCapacity  int   `json:"queue_capacity"`
	MaxRecordBytes int   `json:"max_record_bytes"`
	PollIntervalMS int64 `json:"poll_interval_ms"`
	RecentEvents   int   `json:"recent_events"`
}

// SourceSettingsRequest carries one operator-managed source entry.
type SourceSettingsRequest struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	Enabled      bool   `json:"enabled"`
	Topology     string `json:"topology"`
	DefaultVHost string `json:"default_vhost"`
}

// AISettingsRequest carries operator-managed OpenAI-compatible AI settings. The
// API key is write-only: an empty value keeps the stored key and ClearAPIKey
// removes it.
type AISettingsRequest struct {
	Enabled        bool   `json:"enabled"`
	BaseURL        string `json:"base_url"`
	Model          string `json:"model"`
	APIKey         string `json:"api_key"`
	ClearAPIKey    bool   `json:"clear_api_key"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
	MaxTokens      int    `json:"max_tokens"`
	TriggerScore   int    `json:"trigger_score"`
}

// PolicySignalRequest carries one bounded count threshold and weight.
type PolicySignalRequest struct {
	Threshold int `json:"threshold"`
	Weight    int `json:"weight"`
}

// PolicyStatusRatioRequest carries one status-code ratio threshold and weight.
type PolicyStatusRatioRequest struct {
	Status    int     `json:"status"`
	Threshold float64 `json:"threshold"`
	Weight    int     `json:"weight"`
}

// PolicyMethodBurstRequest carries one HTTP method burst threshold and weight.
type PolicyMethodBurstRequest struct {
	Method    string `json:"method"`
	Threshold int    `json:"threshold"`
	Weight    int    `json:"weight"`
}

// PolicySettingsRequest replaces the operator-managed detection policy and
// mitigation bounds. A nil count signal disables that signal.
type PolicySettingsRequest struct {
	Scope                     string                      `json:"scope"`
	WindowSeconds             int64                       `json:"window_seconds"`
	RequestRate               *PolicySignalRequest        `json:"request_rate,omitempty"`
	PathDiversity             *PolicySignalRequest        `json:"path_diversity,omitempty"`
	ConnectionBurst           *PolicySignalRequest        `json:"connection_burst,omitempty"`
	StatusRatios              []PolicyStatusRatioRequest  `json:"status_ratios"`
	MethodBursts              []PolicyMethodBurstRequest  `json:"method_bursts"`
	ObserveScore              int                         `json:"observe_score"`
	RecommendationScore       int                         `json:"recommendation_score"`
	RequireMultipleSignals    bool                        `json:"require_multiple_signals"`
	MinimumBanDurationSeconds int64                       `json:"minimum_ban_duration_seconds"`
	DefaultBanDurationSeconds int64                       `json:"default_ban_duration_seconds"`
	MaximumBanDurationSeconds int64                       `json:"maximum_ban_duration_seconds"`
	CooldownSeconds           int64                       `json:"cooldown_seconds"`
	MaximumActiveBans         int                         `json:"maximum_active_bans"`
}

// RuntimeSettingsUpdateRequest replaces the operator-managed runtime settings.
type RuntimeSettingsUpdateRequest struct {
	NFTablesEnabled bool                     `json:"nftables_enabled"`
	Ingestion       IngestionSettingsRequest `json:"ingestion"`
	Sources         []SourceSettingsRequest  `json:"sources"`
	AI              AISettingsRequest        `json:"ai"`
	Policy          *PolicySettingsRequest   `json:"policy,omitempty"`
}

// AITestResponse returns the bounded result of an operator-requested AI connectivity check.
type AITestResponse struct {
	Result app.AITestResult `json:"result"`
}

// SystemRestartRequest requests an explicit administrator-confirmed daemon restart.
type SystemRestartRequest struct {
	Confirm bool `json:"confirm"`
}

// SystemRestartResponse confirms that a restart request was accepted.
type SystemRestartResponse struct {
	Restarting bool `json:"restarting"`
}

func principalResponse(principal auth.Principal) PrincipalResponse {
	return PrincipalResponse{UserID: principal.UserID, Username: principal.Username, Role: principal.Role, SessionID: principal.SessionID}
}
