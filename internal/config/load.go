package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Load reads, strictly decodes, and validates a YAML configuration file.
func Load(path string) (Config, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration %q: %w", path, err)
	}

	return Parse(contents)
}

// LoadDaemon reads a configuration file and rejects permissions that could
// expose or allow replacement of daemon settings by unrelated users.
func LoadDaemon(path string) (Config, error) {
	if err := checkDaemonFile(path); err != nil {
		return Config{}, err
	}
	return Load(path)
}

// LoadDaemonBootstrap reads the legacy YAML file far enough to locate the
// SQLite database. Once a stored configuration exists, the remaining YAML
// fields are ignored and only the database path remains a bootstrap input.
func LoadDaemonBootstrap(path string) (Config, error) {
	if err := checkDaemonFile(path); err != nil {
		return Config{}, err
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration %q: %w", path, err)
	}
	loaded, err := decode(contents)
	if err != nil {
		return Config{}, err
	}
	if !filepath.IsAbs(loaded.Runtime.Database) {
		return Config{}, fmt.Errorf("bootstrap configuration %q must set runtime.database to an absolute path", filepath.Clean(path))
	}
	return loaded, nil
}

func checkDaemonFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect configuration %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration %q is not a regular file", path)
	}
	if info.Mode().Perm()&0o037 != 0 || info.Mode().Perm()&0o111 != 0 {
		return fmt.Errorf("configuration %q must be readable by the daemon and not writable by group/other users", filepath.Clean(path))
	}
	return nil
}

// Parse strictly decodes and validates YAML configuration bytes.
func Parse(contents []byte) (Config, error) {
	loaded, err := decode(contents)
	if err != nil {
		return Config{}, err
	}
	if err := loaded.Validate(); err != nil {
		return Config{}, err
	}
	return loaded, nil
}

func decode(contents []byte) (Config, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(contents))
	decoder.KnownFields(true)

	var loaded Config
	if err := decoder.Decode(&loaded); err != nil {
		return Config{}, fmt.Errorf("decode configuration: %w", err)
	}
	if err := rejectAdditionalDocuments(decoder); err != nil {
		return Config{}, err
	}
	loaded.applyDefaults()
	return loaded, nil
}

func rejectAdditionalDocuments(decoder *yaml.Decoder) error {
	var additional any
	err := decoder.Decode(&additional)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return fmt.Errorf("decode additional configuration document: %w", err)
	}
	return fmt.Errorf("configuration must contain exactly one YAML document")
}

func (configuration *Config) applyDefaults() {
	if strings.TrimSpace(configuration.Runtime.Mode) == "" {
		configuration.Runtime.Mode = ModeObserve
	}
	if strings.TrimSpace(configuration.Runtime.LogLevel) == "" {
		configuration.Runtime.LogLevel = "info"
	}
	if configuration.Ingestion.QueueCapacity == 0 {
		configuration.Ingestion.QueueCapacity = 4096
	}
	if configuration.Ingestion.MaxRecordBytes == 0 {
		configuration.Ingestion.MaxRecordBytes = 64 << 10
	}
	if configuration.Ingestion.PollInterval == 0 {
		configuration.Ingestion.PollInterval = 250 * time.Millisecond
	}
	if configuration.Ingestion.RecentEvents == 0 {
		configuration.Ingestion.RecentEvents = 512
	}
	if configuration.Policy.RecentDecisions == 0 {
		configuration.Policy.RecentDecisions = 512
	}
	if configuration.Policy.AutomaticQueueCapacity == 0 {
		configuration.Policy.AutomaticQueueCapacity = 256
	}
	if configuration.Policy.AutomaticBatchSize == 0 {
		configuration.Policy.AutomaticBatchSize = 32
	}
	if configuration.ThreatIntel.ReloadInterval == 0 {
		configuration.ThreatIntel.ReloadInterval = 5 * time.Minute
	}
	if configuration.ThreatIntel.MaxIndicators == 0 {
		configuration.ThreatIntel.MaxIndicators = 10_000
	}
	if configuration.ThreatIntel.MaxRecordBytes == 0 {
		configuration.ThreatIntel.MaxRecordBytes = 8 << 10
	}
	if configuration.Update.MaxManifestBytes == 0 {
		configuration.Update.MaxManifestBytes = 1 << 20
	}
	if configuration.AI.Timeout == 0 {
		configuration.AI.Timeout = DefaultAITimeout
	}
	if configuration.AI.MaxTokens == 0 {
		configuration.AI.MaxTokens = DefaultAIMaxTokens
	}
	if configuration.AI.TriggerScore == 0 {
		configuration.AI.TriggerScore = DefaultAITriggerScore
	}
}
