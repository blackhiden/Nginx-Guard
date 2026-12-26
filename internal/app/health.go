package app

import "time"

// Block is the transport-safe mitigation record returned to adapters.
type Block struct {
	ID         string     `json:"id"`
	Family     int        `json:"family"`
	Target     string     `json:"target"`
	State      string     `json:"state"`
	Origin     string     `json:"origin"`
	ReasonCode string     `json:"reason_code"`
	Reason     string     `json:"reason"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	AppliedAt  *time.Time `json:"applied_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	SyncError  string     `json:"sync_error,omitempty"`
}

// BlockFilter constrains durable block history.
type BlockFilter struct {
	States []string
	Origin string
	Limit  int
}

// AllowEntry is the transport-safe representation of one address exemption.
type AllowEntry struct {
	ID        string    `json:"id"`
	Family    int       `json:"family"`
	Target    string    `json:"target"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// User is a transport-safe local account summary that never contains a password hash.
type User struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	Enabled     bool       `json:"enabled"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

// Status summarizes daemon state without exposing implementation internals.
type Status struct {
	Version        string                   `json:"version"`
	StartedAt      time.Time                `json:"started_at"`
	Mode           string                   `json:"mode"`
	Health         Health                   `json:"health"`
	Queue          QueueStatus              `json:"queue"`
	Enforcement    EnforcementStatus        `json:"enforcement"`
	Reconciliation ReconciliationStatus     `json:"reconciliation"`
	ThreatIntel    ThreatIntelligenceStatus `json:"threat_intelligence"`
}

// ThreatIntelligenceStatus reports optional informational feed health.
type ThreatIntelligenceStatus struct {
	Enabled        bool       `json:"enabled"`
	State          string     `json:"state"`
	IndicatorCount int        `json:"indicator_count"`
	LoadedAt       *time.Time `json:"loaded_at,omitempty"`
	Detail         string     `json:"detail"`
}

// ModePreview reports the server-side checks required before an enforce transition.
type ModePreview struct {
	CurrentMode           string `json:"current_mode"`
	RequestedMode         string `json:"requested_mode"`
	EligibleDirectSources int    `json:"eligible_direct_sources"`
	FirewallReady         bool   `json:"firewall_ready"`
	PlanAuthorized        bool   `json:"plan_authorized"`
	Safe                  bool   `json:"safe"`
	Reason                string `json:"reason"`
}

// AuditRecord is a transport-safe immutable audit entry.
type AuditRecord struct {
	ID          string    `json:"id"`
	OccurredAt  time.Time `json:"occurred_at"`
	Actor       string    `json:"actor"`
	ActorUID    *int      `json:"actor_uid,omitempty"`
	ActorUserID string    `json:"actor_user_id,omitempty"`
	Operation   string    `json:"operation"`
	TargetType  string    `json:"target_type"`
	TargetID    string    `json:"target_id,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	RequestID   string    `json:"request_id,omitempty"`
}

// AuditFilter constrains bounded audit history.
type AuditFilter struct {
	Operation  string
	TargetType string
	Limit      int
}

// Health reports daemon readiness and component-level health.
type Health struct {
	State     string `json:"state"`
	Database  string `json:"database"`
	Ingestion string `json:"ingestion"`
	Firewall  string `json:"firewall"`
}

// EnforcementStatus describes the current safe enforcement posture.
type EnforcementStatus struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// ReconciliationStatus reports the last bounded inspection of owned firewall resources.
type ReconciliationStatus struct {
	State            string     `json:"state"`
	Detail           string     `json:"detail"`
	CheckedAt        *time.Time `json:"checked_at,omitempty"`
	DesiredElements  int        `json:"desired_elements"`
	ObservedElements int        `json:"observed_elements"`
	MissingElements  int        `json:"missing_elements"`
	UnknownElements  int        `json:"unknown_elements"`
}

// AutomaticPlan is a dry-run view of recent recommendations and server-side eligibility.
type AutomaticPlan struct {
	Mode           string               `json:"mode"`
	FirewallReady  bool                 `json:"firewall_ready"`
	PlanAuthorized bool                 `json:"plan_authorized"`
	Reconciliation ReconciliationStatus `json:"reconciliation"`
	Candidates     []AutomaticCandidate `json:"candidates"`
}

// AutomaticCandidate describes one recommendation without claiming a firewall mutation.
type AutomaticCandidate struct {
	DecisionID  string `json:"decision_id"`
	Target      string `json:"target"`
	SourceID    string `json:"source_id"`
	VHost       string `json:"vhost,omitempty"`
	ReasonCode  string `json:"reason_code"`
	Reason      string `json:"reason"`
	Eligibility string `json:"eligibility"`
	Detail      string `json:"detail,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
}

// QueueStatus reports bounded ingestion queue behavior.
type QueueStatus struct {
	Depth    int    `json:"depth"`
	Capacity int    `json:"capacity"`
	Dropped  uint64 `json:"dropped"`
}

// SourceStatus summarizes configured source health and in-memory ingestion counters.
type SourceStatus struct {
	ID               string            `json:"id"`
	Topology         string            `json:"topology"`
	Enabled          bool              `json:"enabled"`
	DefaultVHost     string            `json:"default_vhost,omitempty"`
	State            string            `json:"state"`
	Offset           int64             `json:"offset"`
	FileIdentity     string            `json:"file_identity,omitempty"`
	EventsTotal      uint64            `json:"events_total"`
	DecisionsTotal   uint64            `json:"decisions_total"`
	Recommendations  uint64            `json:"recommendations_total"`
	InvalidTotal     uint64            `json:"invalid_total"`
	InvalidByCode    map[string]uint64 `json:"invalid_by_code,omitempty"`
	DroppedTotal     uint64            `json:"dropped_total"`
	ReadErrorsTotal  uint64            `json:"read_errors_total"`
	OversizedTotal   uint64            `json:"oversized_total"`
	RotationsTotal   uint64            `json:"rotations_total"`
	TruncationsTotal uint64            `json:"truncations_total"`
	LastEventAt      *time.Time        `json:"last_event_at,omitempty"`
	LastErrorCode    string            `json:"last_error_code,omitempty"`
	LastErrorDetail  string            `json:"last_error_detail,omitempty"`
	LastErrorAt      *time.Time        `json:"last_error_at,omitempty"`
}

// EventFilter constrains a bounded recent-event snapshot.
type EventFilter struct {
	SourceID string
	Limit    int
}

// DecisionFilter constrains a bounded recent decision snapshot.
type DecisionFilter struct {
	SourceID string
	ClientIP string
	VHost    string
	Action   string
	Limit    int
}

// PolicyStatus describes the active bounded policy runtime.
type PolicyStatus struct {
	ID               string `json:"id"`
	Version          int    `json:"version"`
	Mode             string `json:"mode"`
	DefaultScope     string `json:"default_scope"`
	WindowMS         int64  `json:"window_ms"`
	VHostOverrides   int    `json:"vhost_overrides"`
	TrackedKeys      int    `json:"tracked_keys"`
	EvictedKeysTotal uint64 `json:"evicted_keys_total"`
	DroppedEvents    uint64 `json:"dropped_events_total"`
	DecisionCapacity int    `json:"decision_capacity"`
}

// DecisionSummary is a privacy-preserving, transport-safe policy outcome.
type DecisionSummary struct {
	ID                string          `json:"id,omitempty"`
	OccurredAt        time.Time       `json:"occurred_at"`
	PolicyID          string          `json:"policy_id"`
	PolicyVersion     int             `json:"policy_version"`
	SourceID          string          `json:"source_id"`
	VHost             string          `json:"vhost,omitempty"`
	Scope             string          `json:"scope"`
	ClientIP          string          `json:"client_ip"`
	PeerIP            string          `json:"peer_ip,omitempty"`
	Action            string          `json:"action"`
	Score             int             `json:"score"`
	ReasonCode        string          `json:"reason_code"`
	Explanation       string          `json:"explanation"`
	Signals           []SignalSummary `json:"signals"`
	ThreatMatches     []ThreatMatch   `json:"threat_matches,omitempty"`
	AIAdviceStatus    string          `json:"ai_advice_status,omitempty"`
	AIAdvice          string          `json:"ai_advice,omitempty"`
	AIAdviceErrorCode string          `json:"ai_advice_error_code,omitempty"`
}

// ThreatMatch is a transport-safe informational feed match.
type ThreatMatch struct {
	Source    string    `json:"source"`
	Indicator string    `json:"indicator"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SignalSummary describes one weighted detection threshold observation.
type SignalSummary struct {
	Code        string  `json:"code"`
	Description string  `json:"description"`
	Observed    float64 `json:"observed"`
	Threshold   float64 `json:"threshold"`
	WindowMS    int64   `json:"window_ms"`
	Weight      int     `json:"weight"`
}

// EventSummary is a privacy-preserving, canonical event view for operators.
type EventSummary struct {
	OccurredAt     time.Time `json:"occurred_at"`
	ReceivedAt     time.Time `json:"received_at"`
	SourceID       string    `json:"source_id"`
	ClientIP       string    `json:"client_ip"`
	PeerIP         string    `json:"peer_ip,omitempty"`
	VHost          string    `json:"vhost,omitempty"`
	Method         string    `json:"method"`
	URIPath        string    `json:"uri_path"`
	Status         int       `json:"status"`
	IngestionLagMS int64     `json:"ingestion_lag_ms"`
}

// Check is one doctor diagnostic result.
type Check struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Diagnostics contains bounded startup and runtime diagnostic checks.
type Diagnostics struct {
	Overall string  `json:"overall"`
	Checks  []Check `json:"checks"`
}
