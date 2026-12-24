package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// MaxStoredConfigurationBytes bounds one durable configuration document.
const MaxStoredConfigurationBytes = 1 << 20

// MarshalStorage encodes a validated configuration for durable SQLite storage.
func MarshalStorage(configuration Config) ([]byte, error) {
	encoded, err := json.Marshal(configuration)
	if err != nil {
		return nil, fmt.Errorf("encode configuration: %w", err)
	}
	return encoded, nil
}

// UnmarshalStorage strictly decodes, defaults, and validates a stored configuration.
func UnmarshalStorage(contents []byte) (Config, error) {
	if len(contents) == 0 || len(contents) > MaxStoredConfigurationBytes {
		return Config{}, fmt.Errorf("stored configuration size %d is outside 1..%d bytes", len(contents), MaxStoredConfigurationBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var configuration Config
	if err := decoder.Decode(&configuration); err != nil {
		return Config{}, fmt.Errorf("decode stored configuration: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("stored configuration contains trailing data")
		}
		return Config{}, fmt.Errorf("decode stored configuration trailing data: %w", err)
	}
	configuration.applyDefaults()
	if err := configuration.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate stored configuration: %w", err)
	}
	return configuration, nil
}
