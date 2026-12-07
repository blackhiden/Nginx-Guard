// Package threatintel loads bounded local threat-intelligence indicators.
package threatintel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	maxSourceLength = 128
	maxMatches      = 8
)

// Config bounds one local JSONL feed.
type Config struct {
	Enabled        bool
	Path           string
	MaxIndicators  int
	MaxRecordBytes int
}

// Indicator is one validated, expiring threat-intelligence record.
type Indicator struct {
	Prefix    netip.Prefix
	Source    string
	ExpiresAt time.Time
}

// Match is the bounded enrichment attached to a policy decision.
type Match struct {
	Source    string    `json:"source"`
	Indicator string    `json:"indicator"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Status describes feed health without exposing the configured filesystem path.
type Status struct {
	Enabled        bool
	State          string
	IndicatorCount int
	LoadedAt       *time.Time
	Detail         string
}

// Store owns the last successfully loaded feed snapshot.
type Store struct {
	config Config
	now    func() time.Time

	mu         sync.RWMutex
	indicators []Indicator
	status     Status
}

type feedRecord struct {
	Indicator string    `json:"indicator"`
	Source    string    `json:"source"`
	ExpiresAt time.Time `json:"expires_at"`
}

// New creates a feed store. It does not read the configured file.
func New(configuration Config, now func() time.Time) (*Store, error) {
	if !configuration.Enabled {
		return &Store{
			config: configuration,
			now:    defaultClock(now),
			status: Status{State: "disabled", Detail: "optional local threat-intelligence feed is disabled"},
		}, nil
	}
	if strings.TrimSpace(configuration.Path) == "" {
		return nil, errors.New("threat-intelligence feed path is required")
	}
	if configuration.MaxIndicators <= 0 {
		return nil, errors.New("threat-intelligence maximum indicators must be positive")
	}
	if configuration.MaxRecordBytes < 256 {
		return nil, errors.New("threat-intelligence maximum record size must be at least 256 bytes")
	}
	return &Store{
		config: configuration,
		now:    defaultClock(now),
		status: Status{Enabled: true, State: "degraded", Detail: "threat-intelligence feed has not loaded"},
	}, nil
}

// Reload replaces the snapshot only after the whole feed has loaded successfully.
func (store *Store) Reload() error {
	if !store.config.Enabled {
		return nil
	}
	now := store.now().UTC()
	indicators, err := loadFile(store.config.Path, store.config.MaxIndicators, store.config.MaxRecordBytes, now)
	if err != nil {
		store.mu.Lock()
		store.status.State = "degraded"
		if len(store.indicators) == 0 {
			store.status.Detail = "threat-intelligence feed could not be loaded; no enrichment is available"
		} else {
			store.status.Detail = "threat-intelligence feed reload failed; previous snapshot retained"
		}
		store.mu.Unlock()
		return fmt.Errorf("load threat-intelligence feed: %w", err)
	}

	loadedAt := now
	store.mu.Lock()
	store.indicators = indicators
	store.status = Status{
		Enabled:        true,
		State:          "ready",
		IndicatorCount: len(indicators),
		LoadedAt:       &loadedAt,
		Detail:         "bounded local threat-intelligence feed is loaded; matches are informational only",
	}
	store.mu.Unlock()
	return nil
}

// Status returns the current bounded feed health.
func (store *Store) Status() Status {
	store.mu.RLock()
	defer store.mu.RUnlock()
	status := store.status
	if status.Enabled && status.LoadedAt != nil {
		now := store.now().UTC()
		active := 0
		for _, indicator := range store.indicators {
			if indicator.ExpiresAt.After(now) {
				active++
			}
		}
		status.IndicatorCount = active
		if active == 0 {
			status.State = "degraded"
			status.Detail = "threat-intelligence feed snapshot has no active indicators; reload is required"
		}
	}
	if status.LoadedAt != nil {
		loadedAt := *status.LoadedAt
		status.LoadedAt = &loadedAt
	}
	return status
}

// Match returns at most eight active indicators containing the address.
func (store *Store) Match(address netip.Addr, now time.Time) []Match {
	if !address.IsValid() {
		return nil
	}
	address = address.Unmap()
	now = now.UTC()
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]Match, 0, maxMatches)
	for _, indicator := range store.indicators {
		if len(result) == maxMatches {
			break
		}
		if !indicator.ExpiresAt.After(now) || !indicator.Prefix.Contains(address) {
			continue
		}
		result = append(result, Match{
			Source:    indicator.Source,
			Indicator: indicator.Prefix.String(),
			ExpiresAt: indicator.ExpiresAt,
		})
	}
	return result
}

func loadFile(path string, maxIndicators, maxRecordBytes int, now time.Time) ([]Indicator, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("feed path is not a regular file")
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, min(maxRecordBytes, 64<<10)), maxRecordBytes+1)
	indicators := make([]Indicator, 0, maxIndicators)
	seen := make(map[string]int, maxIndicators)
	lineCount := 0
	recordCount := 0
	for scanner.Scan() {
		lineCount++
		if lineCount > maxIndicators {
			return nil, fmt.Errorf("feed exceeds the maximum of %d records", maxIndicators)
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		record, err := decodeRecord(line)
		if err != nil {
			return nil, fmt.Errorf("invalid feed record at line %d: %w", lineCount, err)
		}
		recordCount++
		prefix, err := parsePrefix(record.Indicator)
		if err != nil {
			return nil, fmt.Errorf("invalid feed indicator at line %d: %w", lineCount, err)
		}
		source := strings.TrimSpace(record.Source)
		if err := validateSource(source); err != nil {
			return nil, fmt.Errorf("invalid feed source at line %d: %w", lineCount, err)
		}
		if record.ExpiresAt.IsZero() {
			return nil, fmt.Errorf("feed expiry is required at line %d", lineCount)
		}
		expiresAt := record.ExpiresAt.UTC()
		if !expiresAt.After(now) {
			continue
		}
		key := source + "\x00" + prefix.String()
		if index, exists := seen[key]; exists {
			if expiresAt.After(indicators[index].ExpiresAt) {
				indicators[index].ExpiresAt = expiresAt
			}
			continue
		}
		if len(indicators) >= maxIndicators {
			return nil, fmt.Errorf("feed exceeds the maximum of %d active indicators", maxIndicators)
		}
		seen[key] = len(indicators)
		indicators = append(indicators, Indicator{Prefix: prefix, Source: source, ExpiresAt: expiresAt})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if recordCount > 0 && len(indicators) == 0 {
		return nil, errors.New("feed contains no active indicators")
	}
	return indicators, nil
}

func decodeRecord(contents []byte) (feedRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var record feedRecord
	if err := decoder.Decode(&record); err != nil {
		return feedRecord{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return feedRecord{}, errors.New("record must contain one JSON object")
		}
		return feedRecord{}, err
	}
	return record, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, errors.New("indicator must be an IP address or CIDR")
	}
	address = address.Unmap()
	if address.Is4() {
		return netip.PrefixFrom(address, 32), nil
	}
	return netip.PrefixFrom(address, 128), nil
}

func validateSource(source string) error {
	if source == "" || len(source) > maxSourceLength || strings.ContainsAny(source, "\r\n\x00") {
		return errors.New("source must be between 1 and 128 characters without control characters")
	}
	return nil
}

func defaultClock(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}

func min(left, right int) int {
	if left < right {
		return left
	}
	return right
}
