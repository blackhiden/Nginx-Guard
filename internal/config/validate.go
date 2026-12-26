package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/policy"
)

const (
	maxTrackedSources        = 1_000_000
	maxEventsPerSourceWindow = 100_000
	maxActiveBans            = 1_000_000
	maxBanDuration           = 30 * 24 * time.Hour
	maxQueueCapacity         = 65_536
	maxRecordBytes           = 1 << 20
	maxRecentEvents          = 5_000
	maxRecentDecisions       = 5_000
	maxAutomaticQueue        = 4_096
	maxAutomaticBatch        = 256
	maxThreatIndicators      = 100_000
	maxThreatRecordBytes     = 1 << 20
	maxUpdateBundleBytes     = 1 << 30
	maxUpdateManifestBytes   = 16 << 20
	maxAITokens              = 8192
	maxAITriggerScore        = 1000
)

// Validate checks semantic and safety constraints after YAML decoding.
func (configuration Config) Validate() error {
	var validationErrors []error
	add := func(err error) {
		if err != nil {
			validationErrors = append(validationErrors, err)
		}
	}

	if configuration.Version != CurrentVersion {
		add(fmt.Errorf("version must be %d", CurrentVersion))
	}
	add(validateRuntime(configuration.Runtime))
	add(validateSources(configuration.Sources))
	add(validateIngestion(configuration.Ingestion))
	add(validateNetwork(configuration.Network))
	add(validateAggregation(configuration.Aggregation))
	add(validatePolicy(configuration.Policy))
	add(validateNFTables(configuration.NFTables))
	add(validateMetrics(configuration.Metrics))
	add(validateThreatIntelligence(configuration.ThreatIntel))
	add(validateUpdate(configuration.Update))
	add(validateAI(configuration.AI))

	return errors.Join(validationErrors...)
}

func validateAI(ai AIConfig) error {
	var validationErrors []error
	if ai.Enabled {
		if ai.BaseURL == "" {
			validationErrors = append(validationErrors, errors.New("ai.base_url is required when ai.enabled is true"))
		} else if !validAIBaseURL(ai.BaseURL) {
			validationErrors = append(validationErrors, errors.New("ai.base_url must be an https URL, or an http URL on a loopback host"))
		}
		if strings.TrimSpace(ai.Model) == "" {
			validationErrors = append(validationErrors, errors.New("ai.model is required when ai.enabled is true"))
		}
	} else if ai.BaseURL != "" && !validAIBaseURL(ai.BaseURL) {
		validationErrors = append(validationErrors, errors.New("ai.base_url must be an https URL, or an http URL on a loopback host"))
	}
	if ai.Model != "" && !validAIModel(ai.Model) {
		validationErrors = append(validationErrors, errors.New("ai.model must be a single-line value of at most 128 characters"))
	}
	if len(ai.APIKey) > 4096 || strings.ContainsAny(ai.APIKey, "\r\n") {
		validationErrors = append(validationErrors, errors.New("ai.api_key must be a single-line value of at most 4096 characters"))
	}
	if ai.Timeout < time.Second || ai.Timeout > 2*time.Minute {
		validationErrors = append(validationErrors, errors.New("ai.timeout must be between 1s and 2m"))
	}
	if ai.MaxTokens < 1 || ai.MaxTokens > maxAITokens {
		validationErrors = append(validationErrors, fmt.Errorf("ai.max_tokens must be between 1 and %d", maxAITokens))
	}
	if ai.TriggerScore < 0 || ai.TriggerScore > maxAITriggerScore {
		validationErrors = append(validationErrors, fmt.Errorf("ai.trigger_score must be between 1 and %d", maxAITriggerScore))
	}
	return errors.Join(validationErrors...)
}

func validAIModel(value string) bool {
	return len(value) <= 128 && !strings.ContainsAny(value, "\r\n\x00")
}

// validAIBaseURL accepts an https URL or an http URL on a loopback host so a
// local OpenAI-compatible runtime can be used without an external TLS terminator.
// The URL may be the API root or the complete /chat/completions endpoint.
func validAIBaseURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	switch parsed.Scheme {
	case "https":
		return true
	case "http":
		host := parsed.Hostname()
		if strings.EqualFold(host, "localhost") {
			return true
		}
		address, err := netip.ParseAddr(host)
		return err == nil && address.IsLoopback()
	default:
		return false
	}
}

func validateIngestion(ingestion IngestionConfig) error {
	var validationErrors []error
	if ingestion.QueueCapacity <= 0 || ingestion.QueueCapacity > maxQueueCapacity {
		validationErrors = append(validationErrors, fmt.Errorf("ingestion.queue_capacity must be between 1 and %d", maxQueueCapacity))
	}
	if ingestion.MaxRecordBytes < 1024 || ingestion.MaxRecordBytes > maxRecordBytes {
		validationErrors = append(validationErrors, fmt.Errorf("ingestion.max_record_bytes must be between 1024 and %d", maxRecordBytes))
	}
	if ingestion.PollInterval < 10*time.Millisecond || ingestion.PollInterval > 10*time.Second {
		validationErrors = append(validationErrors, errors.New("ingestion.poll_interval must be between 10ms and 10s"))
	}
	if ingestion.RecentEvents <= 0 || ingestion.RecentEvents > maxRecentEvents {
		validationErrors = append(validationErrors, fmt.Errorf("ingestion.recent_events must be between 1 and %d", maxRecentEvents))
	}
	return errors.Join(validationErrors...)
}

func validateRuntime(runtime RuntimeConfig) error {
	var validationErrors []error
	if !filepath.IsAbs(runtime.Socket) {
		validationErrors = append(validationErrors, errors.New("runtime.socket must be an absolute path"))
	}
	if !filepath.IsAbs(runtime.Database) {
		validationErrors = append(validationErrors, errors.New("runtime.database must be an absolute path"))
	}
	if !oneOf(runtime.LogLevel, "debug", "info", "warn", "warning", "error") {
		validationErrors = append(validationErrors, fmt.Errorf("runtime.log_level %q is unsupported", runtime.LogLevel))
	}
	if !oneOf(runtime.Mode, ModeObserve, ModeManual, ModeEnforce) {
		validationErrors = append(validationErrors, fmt.Errorf("runtime.mode %q is unsupported", runtime.Mode))
	}
	validationErrors = append(validationErrors, validateUIDs("runtime.control_uids", runtime.ControlUIDs)...)
	validationErrors = append(validationErrors, validateUIDs("runtime.web_uids", runtime.WebUIDs)...)
	controlUIDs := make(map[int]struct{}, len(runtime.ControlUIDs))
	for _, uid := range runtime.ControlUIDs {
		controlUIDs[uid] = struct{}{}
	}
	for _, uid := range runtime.WebUIDs {
		if _, exists := controlUIDs[uid]; exists {
			validationErrors = append(validationErrors, fmt.Errorf("runtime.web_uids contains control UID %d; WebUI and direct-control peers must use distinct UIDs", uid))
		}
	}
	return errors.Join(validationErrors...)
}

func validateUIDs(name string, values []int) []error {
	errors := make([]error, 0)
	seen := make(map[int]struct{}, len(values))
	for index, value := range values {
		if value < 0 {
			errors = append(errors, fmt.Errorf("%s[%d] must not be negative", name, index))
			continue
		}
		if _, exists := seen[value]; exists {
			errors = append(errors, fmt.Errorf("%s[%d] %d is duplicated", name, index, value))
		}
		seen[value] = struct{}{}
	}
	return errors
}

func validateSources(sources []SourceConfig) error {
	if len(sources) == 0 {
		return errors.New("at least one source is required")
	}
	if len(sources) > 256 {
		return errors.New("at most 256 sources are supported")
	}

	identifiers := make(map[string]struct{}, len(sources))
	var validationErrors []error
	for index, source := range sources {
		prefix := fmt.Sprintf("sources[%d]", index)
		if source.ID == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.id is required", prefix))
		} else if len(source.ID) > 64 || strings.ContainsAny(source.ID, "\r\n\x00{}\"") {
			validationErrors = append(validationErrors, fmt.Errorf("%s.id must be at most 64 characters and contain no control or label-delimiter characters", prefix))
		} else if _, exists := identifiers[source.ID]; exists {
			validationErrors = append(validationErrors, fmt.Errorf("%s.id %q is duplicated", prefix, source.ID))
		} else {
			identifiers[source.ID] = struct{}{}
		}
		if source.Type != "file" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.type must be file", prefix))
		}
		if !filepath.IsAbs(source.Path) {
			validationErrors = append(validationErrors, fmt.Errorf("%s.path must be an absolute path", prefix))
		}
		if source.Format != "nginx_guard_json" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.format must be nginx_guard_json", prefix))
		}
		if !oneOf(source.Topology, "direct", "proxied", "observe_only") {
			validationErrors = append(validationErrors, fmt.Errorf("%s.topology %q is unsupported", prefix, source.Topology))
		}
	}

	return errors.Join(validationErrors...)
}

func validateNetwork(network NetworkConfig) error {
	var validationErrors []error
	validationErrors = append(validationErrors, validatePrefixes("network.protected_cidrs", network.ProtectedCIDRs)...)
	validationErrors = append(validationErrors, validatePrefixes("network.trusted_proxies", network.TrustedProxies)...)
	return errors.Join(validationErrors...)
}

func validatePrefixes(name string, values []string) []error {
	validationErrors := make([]error, 0)
	seen := make(map[netip.Prefix]struct{}, len(values))
	for index, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s[%d]: %w", name, index, err))
			continue
		}
		if prefix != prefix.Masked() {
			validationErrors = append(validationErrors, fmt.Errorf("%s[%d] %q is not canonical", name, index, value))
			continue
		}
		if _, duplicate := seen[prefix]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("%s[%d] %q is duplicated", name, index, value))
		}
		seen[prefix] = struct{}{}
	}
	return validationErrors
}

func validateAggregation(aggregation AggregationConfig) error {
	var validationErrors []error
	if aggregation.Window <= 0 {
		validationErrors = append(validationErrors, errors.New("aggregation.window must be positive"))
	}
	if aggregation.CleanupInterval <= 0 || aggregation.CleanupInterval > aggregation.Window {
		validationErrors = append(validationErrors, errors.New("aggregation.cleanup_interval must be positive and no greater than aggregation.window"))
	}
	if aggregation.MaxTrackedSources <= 0 || aggregation.MaxTrackedSources > maxTrackedSources {
		validationErrors = append(validationErrors, fmt.Errorf("aggregation.max_tracked_sources must be between 1 and %d", maxTrackedSources))
	}
	if aggregation.MaxEventsPerSourceWindow <= 0 || aggregation.MaxEventsPerSourceWindow > maxEventsPerSourceWindow {
		validationErrors = append(validationErrors, fmt.Errorf("aggregation.max_events_per_source_window must be between 1 and %d", maxEventsPerSourceWindow))
	}
	return errors.Join(validationErrors...)
}

func validatePolicy(policyConfiguration PolicyConfig) error {
	var validationErrors []error
	if policyConfiguration.DefaultAction != ModeObserve {
		validationErrors = append(validationErrors, errors.New("policy.default_action must be observe"))
	}
	if policyConfiguration.MinimumBanDuration <= 0 {
		validationErrors = append(validationErrors, errors.New("policy.minimum_ban_duration must be positive"))
	}
	if policyConfiguration.DefaultBanDuration < policyConfiguration.MinimumBanDuration {
		validationErrors = append(validationErrors, errors.New("policy.default_ban_duration must not be less than policy.minimum_ban_duration"))
	}
	if policyConfiguration.MaximumBanDuration < policyConfiguration.DefaultBanDuration || policyConfiguration.MaximumBanDuration > maxBanDuration {
		validationErrors = append(validationErrors, fmt.Errorf("policy.maximum_ban_duration must be at least policy.default_ban_duration and at most %s", maxBanDuration))
	}
	if policyConfiguration.MaximumActiveBans <= 0 || policyConfiguration.MaximumActiveBans > maxActiveBans {
		validationErrors = append(validationErrors, fmt.Errorf("policy.maximum_active_bans must be between 1 and %d", maxActiveBans))
	}
	if policyConfiguration.Cooldown < 0 {
		validationErrors = append(validationErrors, errors.New("policy.cooldown must not be negative"))
	}
	if policyConfiguration.AutomaticQueueCapacity <= 0 || policyConfiguration.AutomaticQueueCapacity > maxAutomaticQueue {
		validationErrors = append(validationErrors, fmt.Errorf("policy.automatic_queue_capacity must be between 1 and %d", maxAutomaticQueue))
	}
	if policyConfiguration.AutomaticBatchSize <= 0 || policyConfiguration.AutomaticBatchSize > maxAutomaticBatch || policyConfiguration.AutomaticBatchSize > policyConfiguration.AutomaticQueueCapacity {
		validationErrors = append(validationErrors, fmt.Errorf("policy.automatic_batch_size must be between 1 and %d and no greater than automatic_queue_capacity", maxAutomaticBatch))
	}
	if !filepath.IsAbs(policyConfiguration.RulesFile) {
		validationErrors = append(validationErrors, errors.New("policy.rules_file must be an absolute path"))
	}
	if policyConfiguration.Rules != nil {
		if err := policyConfiguration.Rules.Validate(); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("policy.rules: %w", err))
		}
	}
	if policyConfiguration.RecentDecisions <= 0 || policyConfiguration.RecentDecisions > maxRecentDecisions {
		validationErrors = append(validationErrors, fmt.Errorf("policy.recent_decisions must be between 1 and %d", maxRecentDecisions))
	}
	return errors.Join(validationErrors...)
}

func validateNFTables(nftables NFTablesConfig) error {
	var validationErrors []error
	if !oneOf(nftables.Family, "inet") {
		validationErrors = append(validationErrors, errors.New("nftables.family must be inet"))
	}
	if nftables.Table == "" || nftables.Chain == "" || nftables.Hook == "" || nftables.IPv4Set == "" || nftables.IPv6Set == "" {
		validationErrors = append(validationErrors, errors.New("nftables table, chain, hook, ipv4_set, and ipv6_set are required"))
	}
	if nftables.Table != firewall.DedicatedTableName {
		validationErrors = append(validationErrors, fmt.Errorf("nftables.table must be %q", firewall.DedicatedTableName))
	}
	if nftables.IPv4Set == nftables.IPv6Set {
		validationErrors = append(validationErrors, errors.New("nftables.ipv4_set and nftables.ipv6_set must differ"))
	}
	if !oneOf(nftables.Integration, "managed_base_chain", "manual_jump") {
		validationErrors = append(validationErrors, fmt.Errorf("nftables.integration %q is unsupported", nftables.Integration))
	}
	if nftables.Integration == string(firewall.IntegrationManagedBaseChain) && nftables.Hook != string(firewall.HookInput) {
		validationErrors = append(validationErrors, errors.New("managed_base_chain integration requires nftables.hook input"))
	}
	if nftables.Priority < -1000 || nftables.Priority > 1000 {
		validationErrors = append(validationErrors, errors.New("nftables.priority must be between -1000 and 1000"))
	}
	return errors.Join(validationErrors...)
}

func validateMetrics(metrics MetricsConfig) error {
	if !metrics.Enabled {
		return nil
	}

	host, _, err := net.SplitHostPort(metrics.Listen)
	if err != nil {
		return fmt.Errorf("metrics.listen: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.IsLoopback() {
		return errors.New("metrics.listen must bind to a loopback address")
	}
	return nil
}

func validateThreatIntelligence(configuration ThreatIntelligenceConfig) error {
	if !configuration.Enabled {
		return nil
	}
	var validationErrors []error
	if !filepath.IsAbs(configuration.Path) {
		validationErrors = append(validationErrors, errors.New("threat_intelligence.path must be an absolute path"))
	}
	if configuration.ReloadInterval < time.Second || configuration.ReloadInterval > 24*time.Hour {
		validationErrors = append(validationErrors, errors.New("threat_intelligence.reload_interval must be between 1s and 24h"))
	}
	if configuration.MaxIndicators <= 0 || configuration.MaxIndicators > maxThreatIndicators {
		validationErrors = append(validationErrors, fmt.Errorf("threat_intelligence.max_indicators must be between 1 and %d", maxThreatIndicators))
	}
	if configuration.MaxRecordBytes < 256 || configuration.MaxRecordBytes > maxThreatRecordBytes {
		validationErrors = append(validationErrors, fmt.Errorf("threat_intelligence.max_record_bytes must be between 256 and %d", maxThreatRecordBytes))
	}
	return errors.Join(validationErrors...)
}

func validateUpdate(update UpdateConfig) error {
	if !update.Enabled {
		return nil
	}
	var validationErrors []error
	onlineConfigured := update.ManifestURL != "" || update.PublicKey != ""
	if update.SourceBuild.Enabled {
		validationErrors = append(validationErrors, validateSourceBuild(update.SourceBuild)...)
	}
	if !update.SourceBuild.Enabled || onlineConfigured {
		if update.ManifestURL == "" {
			validationErrors = append(validationErrors, errors.New("update.manifest_url is required when update.enabled is true"))
		} else if !validManifestSource(update.ManifestURL) {
			validationErrors = append(validationErrors, errors.New("update.manifest_url must be an https URL or an absolute file path"))
		}
		if update.PublicKey == "" {
			validationErrors = append(validationErrors, errors.New("update.public_key is required when update.enabled is true"))
		} else if !validEd25519PublicKey(update.PublicKey) {
			validationErrors = append(validationErrors, errors.New("update.public_key must be a base64 Ed25519 public key"))
		}
	}
	if !oneOf(update.Channel, "stable", "prerelease") {
		validationErrors = append(validationErrors, errors.New("update.channel must be stable or prerelease"))
	}
	if update.PinnedVersion != "" && !validSemanticVersion(update.PinnedVersion) {
		validationErrors = append(validationErrors, errors.New("update.pinned_version must be a semantic version"))
	}
	if !filepath.IsAbs(update.StagingDir) {
		validationErrors = append(validationErrors, errors.New("update.staging_dir must be an absolute path"))
	}
	if update.MaxBundleBytes <= 0 || update.MaxBundleBytes > maxUpdateBundleBytes {
		validationErrors = append(validationErrors, fmt.Errorf("update.max_bundle_bytes must be between 1 and %d", maxUpdateBundleBytes))
	}
	if update.MaxManifestBytes <= 0 || update.MaxManifestBytes > maxUpdateManifestBytes {
		validationErrors = append(validationErrors, fmt.Errorf("update.max_manifest_bytes must be between 1 and %d", maxUpdateManifestBytes))
	}
	if update.CheckInterval < time.Minute || update.CheckInterval > 24*time.Hour {
		validationErrors = append(validationErrors, errors.New("update.check_interval must be between 1m and 24h"))
	}
	return errors.Join(validationErrors...)
}

func validateSourceBuild(source SourceBuildConfig) []error {
	var validationErrors []error
	if source.RepositoryURL == "" {
		validationErrors = append(validationErrors, errors.New("update.source_build.repository_url is required when source build is enabled"))
	} else if !validHTTPSURL(source.RepositoryURL) {
		validationErrors = append(validationErrors, errors.New("update.source_build.repository_url must be an https URL"))
	}
	if !validGitBranch(source.Branch) {
		validationErrors = append(validationErrors, errors.New("update.source_build.branch must be a safe branch name"))
	}
	if source.BuildTimeout < time.Minute || source.BuildTimeout > 2*time.Hour {
		validationErrors = append(validationErrors, errors.New("update.source_build.build_timeout must be between 1m and 2h"))
	}
	return validationErrors
}

func validHTTPSURL(value string) bool {
	if !strings.HasPrefix(value, "https://") {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Host != "" && parsed.User == nil
}

func validGitBranch(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	if strings.HasPrefix(value, "-") || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") {
		return false
	}
	if strings.Contains(value, "..") || strings.Contains(value, "//") {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.' || character == '_' || character == '-' || character == '/':
		default:
			return false
		}
	}
	return true
}

func validManifestSource(value string) bool {
	if strings.HasPrefix(value, "https://") {
		parsed, err := url.Parse(value)
		return err == nil && parsed.Host != ""
	}
	if strings.HasPrefix(value, "file://") {
		parsed, err := url.Parse(value)
		return err == nil && filepath.IsAbs(parsed.Path)
	}
	return filepath.IsAbs(value)
}

func validSemanticVersion(value string) bool {
	value = strings.TrimPrefix(value, "v")
	if value == "" {
		return false
	}
	core := strings.SplitN(strings.SplitN(value, "+", 2)[0], "-", 2)[0]
	segments := strings.Split(core, ".")
	if len(segments) != 3 {
		return false
	}
	for _, segment := range segments {
		if segment == "" {
			return false
		}
		for _, character := range segment {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func validEd25519PublicKey(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	return err == nil && len(decoded) == ed25519.PublicKeySize
}

func hasIneligibleSource(sources []SourceConfig) bool {
	for _, source := range sources {
		if source.Enabled && source.Topology != "direct" {
			return true
		}
	}
	return false
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}
