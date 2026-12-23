// Package config loads and validates nginx-guard YAML configuration.
package config

import "time"

const (
	// CurrentVersion is the supported YAML configuration schema version.
	CurrentVersion = 1
	// ModeObserve records decisions without automatic firewall mutation.
	ModeObserve = "observe"
	// ModeManual permits operator-controlled mitigation in a later milestone.
	ModeManual = "manual"
	// ModeEnforce permits automatic mitigation in a later milestone.
	ModeEnforce = "enforce"
)

// Config is the operator-managed YAML configuration.
type Config struct {
	Version     int                      `yaml:"version"`
	Runtime     RuntimeConfig            `yaml:"runtime"`
	Sources     []SourceConfig           `yaml:"sources"`
	Ingestion   IngestionConfig          `yaml:"ingestion"`
	Network     NetworkConfig            `yaml:"network"`
	Aggregation AggregationConfig        `yaml:"aggregation"`
	Policy      PolicyConfig             `yaml:"policy"`
	NFTables    NFTablesConfig           `yaml:"nftables"`
	Metrics     MetricsConfig            `yaml:"metrics"`
	ThreatIntel ThreatIntelligenceConfig `yaml:"threat_intelligence"`
	Update      UpdateConfig             `yaml:"update"`
}

// RuntimeConfig contains daemon-local paths and safe operating mode.
type RuntimeConfig struct {
	Socket      string `yaml:"socket"`
	Database    string `yaml:"database"`
	LogLevel    string `yaml:"log_level"`
	Mode        string `yaml:"mode"`
	ControlUIDs []int  `yaml:"control_uids"`
	WebUIDs     []int  `yaml:"web_uids"`
}

// SourceConfig describes a structured Nginx input source.
type SourceConfig struct {
	ID           string `yaml:"id"`
	Type         string `yaml:"type"`
	Path         string `yaml:"path"`
	Format       string `yaml:"format"`
	Topology     string `yaml:"topology"`
	Enabled      bool   `yaml:"enabled"`
	DefaultVHost string `yaml:"default_vhost"`
}

// IngestionConfig bounds source reads, in-memory queueing, and recent event retention.
type IngestionConfig struct {
	QueueCapacity  int           `yaml:"queue_capacity"`
	MaxRecordBytes int           `yaml:"max_record_bytes"`
	PollInterval   time.Duration `yaml:"poll_interval"`
	RecentEvents   int           `yaml:"recent_events"`
}

// NetworkConfig contains trusted and protected address ranges.
type NetworkConfig struct {
	ProtectedCIDRs                     []string `yaml:"protected_cidrs"`
	TrustedProxies                     []string `yaml:"trusted_proxies"`
	EnforceClientIPOnlyWhenPeerMatches bool     `yaml:"enforce_client_ip_only_when_peer_matches"`
}

// AggregationConfig bounds future in-memory detection state.
type AggregationConfig struct {
	Window                   time.Duration `yaml:"window"`
	CleanupInterval          time.Duration `yaml:"cleanup_interval"`
	MaxTrackedSources        int           `yaml:"max_tracked_sources"`
	MaxEventsPerSourceWindow int           `yaml:"max_events_per_source_window"`
}

// PolicyConfig bounds future manual and automatic mitigation policy.
type PolicyConfig struct {
	DefaultAction          string        `yaml:"default_action"`
	MinimumBanDuration     time.Duration `yaml:"minimum_ban_duration"`
	DefaultBanDuration     time.Duration `yaml:"default_ban_duration"`
	MaximumBanDuration     time.Duration `yaml:"maximum_ban_duration"`
	MaximumActiveBans      int           `yaml:"maximum_active_bans"`
	Cooldown               time.Duration `yaml:"cooldown"`
	AutomaticQueueCapacity int           `yaml:"automatic_queue_capacity"`
	AutomaticBatchSize     int           `yaml:"automatic_batch_size"`
	RulesFile              string        `yaml:"rules_file"`
	RecentDecisions        int           `yaml:"recent_decisions"`
}

// NFTablesConfig describes owned resources for a future adapter.
type NFTablesConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Family      string `yaml:"family"`
	Table       string `yaml:"table"`
	Chain       string `yaml:"chain"`
	Hook        string `yaml:"hook"`
	Priority    int    `yaml:"priority"`
	Integration string `yaml:"integration"`
	IPv4Set     string `yaml:"ipv4_set"`
	IPv6Set     string `yaml:"ipv6_set"`
}

// MetricsConfig describes the optional local metrics and health endpoint.
type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

// ThreatIntelligenceConfig describes the optional bounded local feed.
type ThreatIntelligenceConfig struct {
	Enabled        bool          `yaml:"enabled"`
	Path           string        `yaml:"path"`
	ReloadInterval time.Duration `yaml:"reload_interval"`
	MaxIndicators  int           `yaml:"max_indicators"`
	MaxRecordBytes int           `yaml:"max_record_bytes"`
}

// UpdateConfig describes the optional signed self-update lifecycle.
type UpdateConfig struct {
	Enabled          bool              `yaml:"enabled"`
	ManifestURL      string            `yaml:"manifest_url"`
	Channel          string            `yaml:"channel"`
	PinnedVersion    string            `yaml:"pinned_version"`
	StagingDir       string            `yaml:"staging_dir"`
	MaxBundleBytes   int64             `yaml:"max_bundle_bytes"`
	MaxManifestBytes int64             `yaml:"max_manifest_bytes"`
	CheckInterval    time.Duration     `yaml:"check_interval"`
	PublicKey        string            `yaml:"public_key"`
	AllowPrerelease  bool              `yaml:"allow_prerelease"`
	SourceBuild      SourceBuildConfig `yaml:"source_build"`
}

// SourceBuildConfig describes the optional fetch-and-build update mode.
//
// It is disabled by default and is a separate, opt-in trust path from the
// signed release manifest: the daemon fetches the configured repository and
// branch, builds the release locally, and stages the result for the privileged
// helper. Enabling it means trusting the configured repository, branch, and
// host build toolchain instead of the release signing key.
type SourceBuildConfig struct {
	Enabled       bool          `yaml:"enabled"`
	RepositoryURL string        `yaml:"repository_url"`
	Branch        string        `yaml:"branch"`
	BuildTimeout  time.Duration `yaml:"build_timeout"`
}
