// Package store defines durable control-plane repository contracts.
package store

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNotFound indicates that a requested durable record does not exist.
	ErrNotFound = errors.New("durable record not found")
	// ErrConflict indicates that a durable uniqueness or state transition constraint rejected a write.
	ErrConflict = errors.New("durable record conflict")
	// ErrCapacity indicates that a bounded durable collection reached its configured maximum.
	ErrCapacity = errors.New("durable record capacity reached")
)

const (
	BanStatePending = "pending"
	BanStateActive  = "active"
	BanStateExpired = "expired"
	BanStateRevoked = "revoked"
	BanStateFailed  = "failed"

	BanOriginManual    = "manual"
	BanOriginAutomatic = "automatic"

	ModeObserve = "observe"
	ModeManual  = "manual"
	ModeEnforce = "enforce"

	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"

	UpdateStateDisabled    = "disabled"
	UpdateStateIdle        = "idle"
	UpdateStateChecking    = "checking"
	UpdateStateAvailable   = "available"
	UpdateStateFetching    = "fetching"
	UpdateStateBuilding    = "building"
	UpdateStateDownloading = "downloading"
	UpdateStateStaged      = "staged"
	UpdateStateApplying    = "applying"
	UpdateStateApplied     = "applied"
	UpdateStateFailed      = "failed"
	UpdateStateRolledBack  = "rolled_back"
)

// Ban records one desired manual or automatic firewall element and its enforcement state.
type Ban struct {
	ID              string
	Family          int
	CIDR            string
	State           string
	Origin          string
	ReasonCode      string
	ReasonText      string
	SourceID        string
	VHostScope      string
	PolicyVersionID string
	CreatedBy       string
	CreatedAt       time.Time
	AppliedAt       time.Time
	ExpiresAt       time.Time
	RevokedAt       time.Time
	UpdatedAt       time.Time
	NFTSyncError    string
}

// BanFilter bounds durable ban listing.
type BanFilter struct {
	States []string
	Origin string
	Target string
	Limit  int
}

// AllowEntry is an operator-managed exemption evaluated before a manual block is created.
type AllowEntry struct {
	ID        string
	Family    int
	CIDR      string
	Reason    string
	CreatedBy string
	CreatedAt time.Time
}

// PolicySnapshot stores the immutable document used for one policy version.
type PolicySnapshot struct {
	ID           string
	Version      int
	ContentHash  string
	DocumentJSON string
	LoadedAt     time.Time
	Active       bool
}

// DecisionEvent is a durable, privacy-preserving policy evaluation result.
type DecisionEvent struct {
	ID                string
	OccurredAt        time.Time
	Mode              string
	SourceID          string
	VHost             string
	ClientIP          string
	PeerIP            string
	Family            int
	Action            string
	Score             float64
	ReasonCode        string
	ExplanationJSON   string
	PolicyVersionID   string
	BanEntryID        string
	EnforcementResult string
	EligibilityResult string
	EnforcementReason string
	Duration          time.Duration
}

// OperatingMode stores the daemon's durable effective operating mode.
type OperatingMode struct {
	Mode      string
	ChangedAt time.Time
	ChangedBy string
}

// ReconciliationState records the last safe inspection of the owned firewall resources.
type ReconciliationState struct {
	State            string
	Detail           string
	CheckedAt        time.Time
	DesiredElements  int
	ObservedElements int
	MissingElements  int
	UnknownElements  int
}

// AuditFilter bounds immutable audit history queries.
type AuditFilter struct {
	Operation  string
	TargetType string
	Limit      int
}

// AuditRecord records an auditable state-changing outcome without storing credentials or tokens.
type AuditRecord struct {
	ID          string
	OccurredAt  time.Time
	Actor       string
	ActorUID    *int
	ActorUserID string
	Operation   string
	TargetType  string
	TargetID    string
	Reason      string
	BeforeJSON  string
	AfterJSON   string
	RequestID   string
}

// FirewallAuthorization records explicit approval of one exact typed firewall plan.
type FirewallAuthorization struct {
	PlanFingerprint string
	TableFamily     string
	TableName       string
	AuthorizedBy    string
	AuthorizedAt    time.Time
}

// User is a local WebUI account. PasswordHash is never returned by presentation APIs.
type User struct {
	ID           string
	Username     string
	PasswordHash string
	Role         string
	Enabled      bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
	LastLoginAt  time.Time
}

// Session stores only the hash of an opaque browser token.
type Session struct {
	ID         string
	UserID     string
	TokenHash  string
	CSRFHash   string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	RevokedAt  time.Time
	UserAgent  string
	RemoteAddr string
}

// SessionIdentity is the active account resolved from a hashed opaque session token.
type SessionIdentity struct {
	Session Session
	User    User
}

// BanRepository owns atomic ban/audit state transitions.
type BanRepository interface {
	CreatePending(context.Context, Ban, AuditRecord) error
	CreatePendingWithinLimit(context.Context, Ban, int, AuditRecord) error
	MarkActive(context.Context, string, time.Time, AuditRecord) error
	MarkFailed(context.Context, string, string, time.Time, AuditRecord) error
	MarkRevoked(context.Context, string, time.Time, AuditRecord) error
	MarkExpiredBefore(context.Context, time.Time) error
	RecordSyncError(context.Context, string, string, time.Time, AuditRecord) error
	FindCurrent(context.Context, int, string) (Ban, error)
	List(context.Context, BanFilter) ([]Ban, error)
	ListDesiredActive(context.Context, time.Time) ([]Ban, error)
	CountDesiredActive(context.Context, time.Time) (int, error)
}

// AllowRepository owns operator-managed address exemptions and their audit records.
type AllowRepository interface {
	Create(context.Context, AllowEntry, AuditRecord) error
	Remove(context.Context, int, string, AuditRecord) error
	List(context.Context) ([]AllowEntry, error)
}

// PolicyRepository owns immutable policy snapshots.
type PolicyRepository interface {
	Activate(context.Context, PolicySnapshot) (PolicySnapshot, error)
}

// DecisionRepository owns durable decision explanation records.
type DecisionRepository interface {
	Create(context.Context, DecisionEvent) error
}

// AuditWriter appends immutable audit events.
type AuditWriter interface {
	Record(context.Context, AuditRecord) error
}

// AuditRepository appends and reads immutable audit events.
type AuditRepository interface {
	AuditWriter
	List(context.Context, AuditFilter) ([]AuditRecord, error)
}

// OperatingModeRepository owns the durable effective operating mode.
type OperatingModeRepository interface {
	Get(context.Context) (OperatingMode, error)
	Set(context.Context, OperatingMode, AuditRecord) error
}

// ReconciliationRepository owns the durable firewall drift state.
type ReconciliationRepository interface {
	Get(context.Context) (ReconciliationState, error)
	Set(context.Context, ReconciliationState) error
}

// DecisionUpdateRepository updates the confirmed automatic enforcement result for a decision.
type DecisionUpdateRepository interface {
	UpdateEnforcement(context.Context, string, string, string, string, string, time.Duration) error
}

// FirewallAuthorizationRepository owns explicit M4 approval records for typed plans.
type FirewallAuthorizationRepository interface {
	Authorize(context.Context, FirewallAuthorization, AuditRecord) error
	IsAuthorized(context.Context, string) (bool, error)
}

// UserRepository owns local account lifecycle operations and their audit events.
type UserRepository interface {
	Count(context.Context) (int, error)
	CreateInitialAdmin(context.Context, User, AuditRecord) error
	Create(context.Context, User, AuditRecord) error
	FindByUsername(context.Context, string) (User, error)
	Get(context.Context, string) (User, error)
	List(context.Context) ([]User, error)
	DisableAndRevoke(context.Context, string, time.Time, AuditRecord) error
	SetPasswordAndRevoke(context.Context, string, string, time.Time, AuditRecord) error
}

// SessionRepository owns hashed browser session lifecycle operations.
type SessionRepository interface {
	Create(context.Context, Session, AuditRecord) error
	FindActiveByTokenHash(context.Context, string, time.Time) (SessionIdentity, error)
	FindActiveByID(context.Context, string, time.Time) (SessionIdentity, error)
	Touch(context.Context, string, time.Time) error
	Revoke(context.Context, string, time.Time, AuditRecord) error
}

// UpdateState is the single durable row describing the current update lifecycle.
type UpdateState struct {
	CurrentVersion string
	StagedVersion  string
	StagedPath     string
	StagedSHA256   string
	State          string
	LastCheckAt    time.Time
	LastError      string
	UpdatedAt      time.Time
}

// UpdateHistory is one append-only update lifecycle record.
type UpdateHistory struct {
	ID          string
	FromVersion string
	ToVersion   string
	State       string
	Actor       string
	OccurredAt  time.Time
	Detail      string
}

// SourceOverride is one operator-managed source entry stored in durable runtime settings.
type SourceOverride struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	Topology     string `json:"topology"`
	Enabled      bool   `json:"enabled"`
	DefaultVHost string `json:"default_vhost,omitempty"`
}

// RuntimeConfiguration stores the complete effective daemon configuration.
// YAML is only an import/bootstrap input; this durable row is authoritative.
type RuntimeConfiguration struct {
	SchemaVersion    int
	ConfigJSON       string
	UpdatedAt        time.Time
	UpdatedBy        string
	ImportedFromYAML bool
}

// RuntimeConfigurationRepository owns the single authoritative configuration row.
type RuntimeConfigurationRepository interface {
	Get(context.Context) (RuntimeConfiguration, error)
	Set(context.Context, RuntimeConfiguration, AuditRecord) error
}

// RuntimeSettings stores operator-managed overrides applied on top of the YAML
// configuration. A nil field keeps the YAML value effective; a nil Sources
// slice keeps the YAML source list effective.
type RuntimeSettings struct {
	NFTablesEnabled *bool
	QueueCapacity   *int
	MaxRecordBytes  *int
	PollInterval    *time.Duration
	RecentEvents    *int
	Sources         []SourceOverride
	UpdatedAt       time.Time
	UpdatedBy       string
}

// RuntimeSettingsRepository owns durable operator-managed runtime overrides.
type RuntimeSettingsRepository interface {
	Get(context.Context) (RuntimeSettings, error)
	Set(context.Context, RuntimeSettings, AuditRecord) error
}

// UpdateRepository owns the durable update state and append-only history.
type UpdateRepository interface {
	GetState(context.Context) (UpdateState, error)
	SetState(context.Context, UpdateState) error
	AppendHistory(context.Context, UpdateHistory) error
	ListHistory(context.Context, int) ([]UpdateHistory, error)
	// RecordResult atomically records one completed helper result: a single
	// history row, a single audit record, and the updated state. It is
	// idempotent: when a history row with the same ID already exists it records
	// nothing and returns ErrConflict.
	RecordResult(context.Context, UpdateHistory, AuditRecord, UpdateState) error
}
