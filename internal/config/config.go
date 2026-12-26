// Package config loads and validates nginx-guard YAML configuration.
package config

import (
	"time"

	"github.com/nginx-guard/nginx-guard/internal/policy"
)

const (
	// CurrentVersion is the supported configuration schema version.
	CurrentVersion = 1
	// ModeObserve records decisions without automatic firewall mutation.
	ModeObserve = "observe"
	// ModeManual permits operator-controlled mitigation in a later milestone.
	ModeManual = "manual"
	// ModeEnforce permits automatic mitigation in a later milestone.
	ModeEnforce = "enforce"
)

// Config is the operator-managed configuration. YAML is the legacy bootstrap/import format;
// the durable effective configuration is stored in SQLite.
type Config struct {
	Version     int                      `yaml:"version" json:"version"`
	Runtime     RuntimeConfig            `yaml:"runtime" json:"runtime"`
	Sources     []SourceConfig           `yaml:"sources" json:"sources"`
	Ingestion   IngestionConfig          `yaml:"ingestion" json:"ingestion"`
	Network     NetworkConfig            `yaml:"network" json:"network"`
	Aggregation AggregationConfig        `yaml:"aggregation" json:"aggregation"`
	Policy      PolicyConfig             `yaml:"policy" json:"policy"`
	NFTables    NFTablesConfig           `yaml:"nftables" json:"nftables"`
	Metrics     MetricsConfig            `yaml:"metrics" json:"metrics"`
	ThreatIntel ThreatIntelligenceConfig `yaml:"threat_intelligence" json:"threat_intelligence"`
	Update      UpdateConfig             `yaml:"update" json:"update"`
	AI          AIConfig                 `yaml:"ai" json:"ai"`
}

// RuntimeConfig contains daemon-local paths and safe operating mode.
type RuntimeConfig struct {
	Socket      string `yaml:"socket" json:"socket"`
	Database    string `yaml:"database" json:"database"`
	LogLevel    string `yaml:"log_level" json:"log_level"`
	Mode        string `yaml:"mode" json:"mode"`
	ControlUIDs []int  `yaml:"control_uids" json:"control_uids"`
	WebUIDs     []int  `yaml:"web_uids" json:"web_uids"`
}

// SourceConfig describes a structured Nginx input source.
type SourceConfig struct {
	ID           string `yaml:"id" json:"id"`
	Type         string `yaml:"type" json:"type"`
	Path         string `yaml:"path" json:"path"`
	Format       string `yaml:"format" json:"format"`
	Topology     string `yaml:"topology" json:"topology"`
	Enabled      bool   `yaml:"enabled" json:"enabled"`
	DefaultVHost string `yaml:"default_vhost" json:"default_vhost"`
}

// IngestionConfig bounds source reads, in-memory queueing, and recent event retention.
type IngestionConfig struct {
	QueueCapacity  int           `yaml:"queue_capacity" json:"queue_capacity"`
	MaxRecordBytes int           `yaml:"max_record_bytes" json:"max_record_bytes"`
	PollInterval   time.Duration `yaml:"poll_interval" json:"poll_interval"`
	RecentEvents   int           `yaml:"recent_events" json:"recent_events"`
}

// NetworkConfig contains trusted and protected address ranges.
type NetworkConfig struct {
	ProtectedCIDRs                     []string `yaml:"protected_cidrs" json:"protected_cidrs"`
	TrustedProxies                     []string `yaml:"trusted_proxies" json:"trusted_proxies"`
	EnforceClientIPOnlyWhenPeerMatches bool     `yaml:"enforce_client_ip_only_when_peer_matches" json:"enforce_client_ip_only_when_peer_matches"`
}

// AggregationConfig bounds future in-memory detection state.
type AggregationConfig struct {
	Window                   time.Duration `yaml:"window" json:"window"`
	CleanupInterval          time.Duration `yaml:"cleanup_interval" json:"cleanup_interval"`
	MaxTrackedSources        int           `yaml:"max_tracked_sources" json:"max_tracked_sources"`
	MaxEventsPerSourceWindow int           `yaml:"max_events_per_source_window" json:"max_events_per_source_window"`
}

// PolicyConfig bounds future manual and automatic mitigation policy.
type PolicyConfig struct {
	DefaultAction          string        `yaml:"default_action" json:"default_action"`
	MinimumBanDuration     time.Duration `yaml:"minimum_ban_duration" json:"minimum_ban_duration"`
	DefaultBanDuration     time.Duration `yaml:"default_ban_duration" json:"default_ban_duration"`
	MaximumBanDuration     time.Duration `yaml:"maximum_ban_duration" json:"maximum_ban_duration"`
	MaximumActiveBans      int           `yaml:"maximum_active_bans" json:"maximum_active_bans"`
	Cooldown               time.Duration `yaml:"cooldown" json:"cooldown"`
	AutomaticQueueCapacity int           `yaml:"automatic_queue_capacity" json:"automatic_queue_capacity"`
	AutomaticBatchSize     int           `yaml:"automatic_batch_size" json:"automatic_batch_size"`
	RulesFile              string        `yaml:"rules_file" json:"rules_file"`
	// Rules optionally stores the detection policy document durably in the
	// authoritative configuration. When set it takes precedence over RulesFile.
	Rules           *policy.Document `yaml:"rules,omitempty" json:"rules,omitempty"`
	RecentDecisions int              `yaml:"recent_decisions" json:"recent_decisions"`
}

// NFTablesConfig describes owned resources for a future adapter.
type NFTablesConfig struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Family      string `yaml:"family" json:"family"`
	Table       string `yaml:"table" json:"table"`
	Chain       string `yaml:"chain" json:"chain"`
	Hook        string `yaml:"hook" json:"hook"`
	Priority    int    `yaml:"priority" json:"priority"`
	Integration string `yaml:"integration" json:"integration"`
	IPv4Set     string `yaml:"ipv4_set" json:"ipv4_set"`
	IPv6Set     string `yaml:"ipv6_set" json:"ipv6_set"`
}

// MetricsConfig describes the optional local metrics and health endpoint.
type MetricsConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Listen  string `yaml:"listen" json:"listen"`
}

// ThreatIntelligenceConfig describes the optional bounded local feed.
type ThreatIntelligenceConfig struct {
	Enabled        bool          `yaml:"enabled" json:"enabled"`
	Path           string        `yaml:"path" json:"path"`
	ReloadInterval time.Duration `yaml:"reload_interval" json:"reload_interval"`
	MaxIndicators  int           `yaml:"max_indicators" json:"max_indicators"`
	MaxRecordBytes int           `yaml:"max_record_bytes" json:"max_record_bytes"`
}

// UpdateConfig describes the optional signed self-update lifecycle.
type UpdateConfig struct {
	Enabled          bool              `yaml:"enabled" json:"enabled"`
	ManifestURL      string            `yaml:"manifest_url" json:"manifest_url"`
	Channel          string            `yaml:"channel" json:"channel"`
	PinnedVersion    string            `yaml:"pinned_version" json:"pinned_version"`
	StagingDir       string            `yaml:"staging_dir" json:"staging_dir"`
	MaxBundleBytes   int64             `yaml:"max_bundle_bytes" json:"max_bundle_bytes"`
	MaxManifestBytes int64             `yaml:"max_manifest_bytes" json:"max_manifest_bytes"`
	CheckInterval    time.Duration     `yaml:"check_interval" json:"check_interval"`
	PublicKey        string            `yaml:"public_key" json:"public_key"`
	AllowPrerelease  bool              `yaml:"allow_prerelease" json:"allow_prerelease"`
	SourceBuild      SourceBuildConfig `yaml:"source_build" json:"source_build"`
}

// DefaultAITimeout bounds one AI chat completion request when ai.timeout is unset.
const DefaultAITimeout = 30 * time.Second

// DefaultAIMaxTokens bounds one AI completion when ai.max_tokens is unset.
const DefaultAIMaxTokens = 512

// DefaultAITriggerScore is the decision score at which advisory AI advice is
// requested when ai.trigger_score is unset. It matches the default policy
// recommendation score so advice starts when a block would be recommended.
const DefaultAITriggerScore = 70

// AIConfig describes the optional OpenAI-compatible AI integration. BaseURL is
// the API root including the version prefix (for example
// https://api.openai.com/v1). APIKey is a secret: it is stored durably but is
// never returned by the control API, logged, or written to audit records.
// TriggerScore is the minimum weighted decision score that requests advisory
// AI guidance for a decision. The section is disabled by default and grants no
// firewall or policy authority; AI advice is informational only.
type AIConfig struct {
	Enabled      bool          `yaml:"enabled" json:"enabled"`
	BaseURL      string        `yaml:"base_url" json:"base_url"`
	APIKey       string        `yaml:"api_key" json:"api_key"`
	Model        string        `yaml:"model" json:"model"`
	Timeout      time.Duration `yaml:"timeout" json:"timeout"`
	MaxTokens    int           `yaml:"max_tokens" json:"max_tokens"`
	TriggerScore int           `yaml:"trigger_score" json:"trigger_score"`
}

// SourceBuildConfig describes the optional fetch-and-build update mode.
//
// It is disabled by default and is a separate, opt-in trust path from the
// signed release manifest: the daemon fetches the configured repository and
// branch, builds the release locally, and stages the result for the privileged
// helper. Enabling it means trusting the configured repository, branch, and
// host build toolchain instead of the release signing key.
type SourceBuildConfig struct {
	Enabled       bool          `yaml:"enabled" json:"enabled"`
	RepositoryURL string        `yaml:"repository_url" json:"repository_url"`
	Branch        string        `yaml:"branch" json:"branch"`
	BuildTimeout  time.Duration `yaml:"build_timeout" json:"build_timeout"`
}
