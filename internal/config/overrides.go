// Package config loads and validates nginx-guard YAML configuration.
package config

import (
	"fmt"
	"time"
)

// Overrides are operator-managed runtime overrides applied on top of the YAML
// configuration. A nil field keeps the YAML value effective; a nil Sources
// slice keeps the YAML source list effective.
type Overrides struct {
	NFTablesEnabled *bool
	QueueCapacity   *int
	MaxRecordBytes  *int
	PollInterval    *time.Duration
	RecentEvents    *int
	Sources         []SourceConfig
}

// ApplyOverrides returns a validated configuration with the supplied overrides
// applied. It never mutates the receiver. When no override is set the
// configuration is returned unchanged so startup does not re-validate a
// configuration that was already validated by LoadDaemon.
func (configuration Config) ApplyOverrides(overrides Overrides) (Config, error) {
	if overrides.NFTablesEnabled == nil && overrides.QueueCapacity == nil && overrides.MaxRecordBytes == nil && overrides.PollInterval == nil && overrides.RecentEvents == nil && overrides.Sources == nil {
		return configuration, nil
	}
	updated := configuration
	if overrides.NFTablesEnabled != nil {
		updated.NFTables.Enabled = *overrides.NFTablesEnabled
	}
	if overrides.QueueCapacity != nil {
		updated.Ingestion.QueueCapacity = *overrides.QueueCapacity
	}
	if overrides.MaxRecordBytes != nil {
		updated.Ingestion.MaxRecordBytes = *overrides.MaxRecordBytes
	}
	if overrides.PollInterval != nil {
		updated.Ingestion.PollInterval = *overrides.PollInterval
	}
	if overrides.RecentEvents != nil {
		updated.Ingestion.RecentEvents = *overrides.RecentEvents
	}
	if overrides.Sources != nil {
		updated.Sources = append([]SourceConfig(nil), overrides.Sources...)
	}
	if err := updated.Validate(); err != nil {
		return Config{}, fmt.Errorf("apply runtime settings: %w", err)
	}
	return updated, nil
}
