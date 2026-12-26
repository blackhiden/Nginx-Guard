package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validConfiguration = `
version: 1
runtime:
  socket: /tmp/nginx-guard/daemon.sock
  database: /tmp/nginx-guard/guard.db
  log_level: info
  mode: observe
sources:
  - id: nginx-main
    type: file
    path: /tmp/nginx-guard/access.json
    format: nginx_guard_json
    topology: direct
    enabled: true
    default_vhost: example.invalid
ingestion:
  queue_capacity: 128
  max_record_bytes: 65536
  poll_interval: 100ms
  recent_events: 50
network:
  protected_cidrs:
    - 127.0.0.0/8
    - ::1/128
  trusted_proxies: []
  enforce_client_ip_only_when_peer_matches: true
aggregation:
  window: 60s
  cleanup_interval: 10s
  max_tracked_sources: 100
  max_events_per_source_window: 1000
policy:
  default_action: observe
  minimum_ban_duration: 1m
  default_ban_duration: 10m
  maximum_ban_duration: 24h
  maximum_active_bans: 500
  cooldown: 5m
  rules_file: /tmp/nginx-guard/policies.d
nftables:
  enabled: false
  family: inet
  table: nginx_guard
  chain: input
  hook: input
  priority: -10
  integration: managed_base_chain
  ipv4_set: blocked_v4
  ipv6_set: blocked_v6
metrics:
  enabled: false
  listen: 127.0.0.1:9817
`

func TestParseValidConfiguration(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.Runtime.Mode != ModeObserve {
		t.Fatalf("Runtime.Mode = %q, want %q", configuration.Runtime.Mode, ModeObserve)
	}
}

func TestParseDefaultsModeToObserve(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(strings.Replace(validConfiguration, "  mode: observe\n", "", 1)))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.Runtime.Mode != ModeObserve {
		t.Fatalf("Runtime.Mode = %q, want %q", configuration.Runtime.Mode, ModeObserve)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	_, err := Parse([]byte(validConfiguration + "unexpected: value\n"))
	if err == nil || !strings.Contains(err.Error(), "field unexpected not found") {
		t.Fatalf("Parse() error = %v, want unknown field error", err)
	}
}

func TestParseAppliesIngestionDefaults(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, `ingestion:
  queue_capacity: 128
  max_record_bytes: 65536
  poll_interval: 100ms
  recent_events: 50
`, "", 1)
	configuration, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.Ingestion.QueueCapacity != 4096 || configuration.Ingestion.MaxRecordBytes != 64<<10 || configuration.Ingestion.RecentEvents != 512 {
		t.Fatalf("unexpected ingestion defaults: %#v", configuration.Ingestion)
	}
	if configuration.Policy.RecentDecisions != 512 {
		t.Fatalf("Policy.RecentDecisions = %d, want 512", configuration.Policy.RecentDecisions)
	}
}

func TestParseRejectsUnsafeRecentDecisionBound(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, "  cooldown: 5m", "  cooldown: 5m\n  recent_decisions: 5001", 1)
	_, err := Parse([]byte(input))
	if err == nil || !strings.Contains(err.Error(), "policy.recent_decisions") {
		t.Fatalf("Parse() error = %v, want recent decision bound error", err)
	}
}

func TestParseAcceptsInlineDetectionPolicyDocument(t *testing.T) {
	t.Parallel()

	inlineRules := `  rules:
    id: inline-test
    version: 1
    limits:
      max_tracked_keys: 100
      max_events_per_key: 1000
      max_paths: 128
    rules:
      scope: host
      window: 60s
      signals:
        request_rate:
          threshold: 60
          weight: 30
        status_ratios:
          - status: 404
            threshold: 0.5
            weight: 25
      decision:
        observe_score: 25
        recommendation_score: 70
        require_multiple_signals: true
`
	input := strings.Replace(validConfiguration, "  rules_file: /tmp/nginx-guard/policies.d\n", "  rules_file: /tmp/nginx-guard/policies.d\n"+inlineRules, 1)
	configuration, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.Policy.Rules == nil || configuration.Policy.Rules.ID != "inline-test" || configuration.Policy.Rules.Rules.Signals.RequestRate == nil {
		t.Fatalf("Policy.Rules = %#v, want inline policy document", configuration.Policy.Rules)
	}
}

func TestParseRejectsInvalidInlineDetectionPolicyDocument(t *testing.T) {
	t.Parallel()

	inlineRules := `  rules:
    id: inline-test
    version: 1
    limits:
      max_tracked_keys: 100
      max_events_per_key: 1000
      max_paths: 128
    rules:
      scope: host
      window: 60s
      signals:
        request_rate:
          threshold: 0
          weight: 30
      decision:
        observe_score: 25
        recommendation_score: 70
        require_multiple_signals: true
`
	input := strings.Replace(validConfiguration, "  rules_file: /tmp/nginx-guard/policies.d\n", "  rules_file: /tmp/nginx-guard/policies.d\n"+inlineRules, 1)
	if _, err := Parse([]byte(input)); err == nil || !strings.Contains(err.Error(), "policy.rules") {
		t.Fatalf("Parse() error = %v, want policy.rules validation error", err)
	}
}

func TestParseAcceptsBoundedThreatIntelligenceConfiguration(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, "metrics:\n", "threat_intelligence:\n  enabled: true\n  path: /tmp/nginx-guard/threat.jsonl\n  reload_interval: 1m\n  max_indicators: 20\n  max_record_bytes: 4096\nmetrics:\n", 1)
	configuration, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if !configuration.ThreatIntel.Enabled || configuration.ThreatIntel.MaxIndicators != 20 {
		t.Fatalf("ThreatIntel = %#v", configuration.ThreatIntel)
	}
}

func TestParseRejectsUnsafeThreatIntelligenceBounds(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, "metrics:\n", "threat_intelligence:\n  enabled: true\n  path: relative.jsonl\n  reload_interval: 500ms\n  max_indicators: 0\n  max_record_bytes: 128\nmetrics:\n", 1)
	if _, err := Parse([]byte(input)); err == nil || !strings.Contains(err.Error(), "threat_intelligence") {
		t.Fatalf("Parse() error = %v, want threat-intelligence bounds error", err)
	}
}

func TestParseRejectsUnsafeIngestionBounds(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, "  queue_capacity: 128", "  queue_capacity: -1", 1)
	_, err := Parse([]byte(input))
	if err == nil || !strings.Contains(err.Error(), "ingestion.queue_capacity") {
		t.Fatalf("Parse() error = %v, want queue capacity validation error", err)
	}
}

func TestParseAcceptsAdvisoryEnforceModeForProxiedSource(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, "  mode: observe", "  mode: enforce", 1)
	input = strings.Replace(input, "    topology: direct", "    topology: proxied", 1)

	configuration, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.Runtime.Mode != ModeEnforce || configuration.Sources[0].Topology != "proxied" {
		t.Fatalf("configuration = %#v, want advisory enforce request with proxied source", configuration)
	}
}

func TestParseRejectsNonLoopbackMetricsListener(t *testing.T) {
	t.Parallel()

	input := strings.Replace(validConfiguration, "  enabled: false\n  listen: 127.0.0.1:9817", "  enabled: true\n  listen: 0.0.0.0:9817", 1)
	_, err := Parse([]byte(input))
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("Parse() error = %v, want loopback error", err)
	}
}

func TestParseRestrictsM3FoundationTableAndIntegration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "unowned table",
			input: strings.Replace(validConfiguration, "  table: nginx_guard", "  table: filter", 1),
			want:  "nftables.table",
		},
		{
			name:  "manual jump duplicate sets",
			input: strings.Replace(strings.Replace(validConfiguration, "  integration: managed_base_chain", "  integration: manual_jump", 1), "  ipv6_set: blocked_v6", "  ipv6_set: blocked_v4", 1),
			want:  "must differ",
		},
		{
			name:  "managed base wrong hook",
			input: strings.Replace(validConfiguration, "  hook: input", "  hook: forward", 1),
			want:  "requires nftables.hook input",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(test.input))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Parse() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestParseRejectsUnsafeOrDuplicateControlUIDs(t *testing.T) {
	t.Parallel()

	for _, replacement := range []string{"  control_uids: [-1]", "  web_uids: [1000, 1000]", "  control_uids: [1000]\n  web_uids: [1000]"} {
		input := strings.Replace(validConfiguration, "  mode: observe", "  mode: observe\n"+replacement, 1)
		if _, err := Parse([]byte(input)); err == nil {
			t.Fatalf("Parse() accepted unsafe runtime UID configuration %q", replacement)
		}
	}
}

func TestLoadDaemonRejectsWorldReadableOrGroupWritableConfiguration(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(validConfiguration), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDaemon(path); err == nil {
		t.Fatal("LoadDaemon() accepted world-readable configuration")
	}
	if err := os.Chmod(path, 0o662); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDaemon(path); err == nil {
		t.Fatal("LoadDaemon() accepted group-writable configuration")
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDaemon(path); err != nil {
		t.Fatalf("LoadDaemon() rejected mode 0640: %v", err)
	}
}

func TestValidateUpdate(t *testing.T) {
	t.Parallel()

	const publicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	base := validConfiguration + `
update:
  enabled: true
  manifest_url: https://releases.example.test/nginx-guard/release.json
  channel: stable
  pinned_version: ""
  staging_dir: /var/lib/nginx-guard/updates
  max_bundle_bytes: 268435456
  max_manifest_bytes: 1048576
  check_interval: 6h
  public_key: ` + publicKey + `
  allow_prerelease: false
`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("Parse() rejected valid update configuration: %v", err)
	}

	cases := map[string][2]string{
		"missing manifest url":    {"  manifest_url: https://releases.example.test/nginx-guard/release.json", "  manifest_url: \"\""},
		"insecure manifest url":   {"  manifest_url: https://releases.example.test/nginx-guard/release.json", "  manifest_url: http://releases.example.test/release.json"},
		"bad channel":             {"  channel: stable", "  channel: nightly"},
		"bad pinned version":      {"  pinned_version: \"\"", "  pinned_version: latest"},
		"relative staging dir":    {"  staging_dir: /var/lib/nginx-guard/updates", "  staging_dir: updates"},
		"zero bundle bytes":       {"  max_bundle_bytes: 268435456", "  max_bundle_bytes: 0"},
		"negative manifest bytes": {"  max_manifest_bytes: 1048576", "  max_manifest_bytes: -1"},
		"oversized manifest":      {"  max_manifest_bytes: 1048576", "  max_manifest_bytes: 33554432"},
		"short check interval":    {"  check_interval: 6h", "  check_interval: 1s"},
		"missing public key":      {"  public_key: " + publicKey, "  public_key: \"\""},
		"bad public key":          {"  public_key: " + publicKey, "  public_key: not-base64"},
	}
	for name, replacement := range cases {
		input := strings.Replace(base, replacement[0], replacement[1], 1)
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("%s: Parse() accepted invalid update configuration", name)
		}
	}
}

func TestValidateUpdateSourceBuild(t *testing.T) {
	t.Parallel()

	base := validConfiguration + `
update:
  enabled: true
  channel: stable
  staging_dir: /var/lib/nginx-guard/updates
  max_bundle_bytes: 268435456
  max_manifest_bytes: 1048576
  check_interval: 6h
  source_build:
    enabled: true
    repository_url: https://github.com/blackhiden/Nginx-Guard.git
    branch: main
    build_timeout: 30m
`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("Parse() rejected valid source build configuration: %v", err)
	}

	cases := map[string][2]string{
		"missing repository":  {"    repository_url: https://github.com/blackhiden/Nginx-Guard.git", "    repository_url: \"\""},
		"insecure repository": {"    repository_url: https://github.com/blackhiden/Nginx-Guard.git", "    repository_url: http://github.com/blackhiden/Nginx-Guard.git"},
		"unsafe branch":       {"    branch: main", "    branch: -main"},
		"short timeout":       {"    build_timeout: 30m", "    build_timeout: 1s"},
	}
	for name, replacement := range cases {
		input := strings.Replace(base, replacement[0], replacement[1], 1)
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("%s: Parse() accepted invalid source build configuration", name)
		}
	}
}

func TestExampleConfigurationValidates(t *testing.T) {
	t.Parallel()

	contents, err := os.ReadFile(filepath.Join("..", "..", "configs", "config.example.yaml"))
	if err != nil {
		t.Fatalf("read example configuration: %v", err)
	}
	if _, err := Parse(contents); err != nil {
		t.Fatalf("example configuration is invalid: %v", err)
	}
}

func TestLoadDaemonBootstrapAcceptsStoredConfigurationWithStaleSemanticFields(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(validConfiguration), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDaemonBootstrap(path); err != nil {
		t.Fatalf("LoadDaemonBootstrap() rejected valid bootstrap: %v", err)
	}
	unusable := strings.Replace(validConfiguration, "  table: nginx_guard", "  table: filter", 1)
	if err := os.WriteFile(path, []byte(unusable), 0o640); err != nil {
		t.Fatal(err)
	}
	bootstrap, err := LoadDaemonBootstrap(path)
	if err != nil {
		t.Fatalf("LoadDaemonBootstrap() validated ignored YAML fields: %v", err)
	}
	if bootstrap.Runtime.Database != "/tmp/nginx-guard/guard.db" {
		t.Fatalf("bootstrap database = %q, want configured database path", bootstrap.Runtime.Database)
	}
	if _, err := Parse([]byte(unusable)); err == nil {
		t.Fatal("Parse() accepted invalid configuration")
	}
}
