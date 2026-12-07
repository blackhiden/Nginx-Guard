package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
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

// Parse strictly decodes and validates YAML configuration bytes.
func Parse(contents []byte) (Config, error) {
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
	if err := loaded.Validate(); err != nil {
		return Config{}, err
	}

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
}
