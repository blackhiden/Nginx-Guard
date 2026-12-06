// Package aggregate maintains bounded, deterministic in-memory event windows.
package aggregate

import (
	"cmp"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/event"
)

const (
	// ScopeHost aggregates an address across vhosts in one configured source.
	ScopeHost = "host"
	// ScopeVHost aggregates an address separately for each vhost.
	ScopeVHost = "vhost"
)

// Config sets fixed memory limits for rolling aggregation.
type Config struct {
	MaxTrackedKeys      int
	MaxEventsPerKey     int
	MaxPathsPerSnapshot int
}

// Snapshot is a privacy-preserving view of one address in a scope and window.
type Snapshot struct {
	SourceID             string
	Scope                string
	VHost                string
	ClientIP             string
	Window               time.Duration
	OccurredAt           time.Time
	RequestCount         int
	StatusCounts         map[int]int
	MethodCounts         map[string]int
	UniquePaths          int
	PathLimitReached     bool
	ConnectionRequestMax int
}

// Stats exposes bounded aggregation pressure without address-cardinality labels.
type Stats struct {
	TrackedKeys        int
	EvictedKeysTotal   uint64
	DroppedEventsTotal uint64
}

// Aggregator groups canonical events while enforcing configured limits.
type Aggregator struct {
	mu     sync.Mutex
	config Config
	keys   map[key]*state
	stats  Stats
}

type key struct {
	scope    string
	vhost    string
	clientIP string
}

type state struct {
	events   []event.Event
	lastSeen time.Time
}

// New validates aggregation bounds and creates an empty aggregator.
func New(config Config) (*Aggregator, error) {
	if config.MaxTrackedKeys <= 0 {
		return nil, fmt.Errorf("maximum tracked keys must be positive")
	}
	if config.MaxEventsPerKey <= 0 {
		return nil, fmt.Errorf("maximum events per key must be positive")
	}
	if config.MaxPathsPerSnapshot <= 0 {
		return nil, fmt.Errorf("maximum paths per snapshot must be positive")
	}
	return &Aggregator{config: config, keys: make(map[key]*state)}, nil
}

// Add updates the selected scope and returns its snapshot at the event timestamp.
func (aggregator *Aggregator) Add(value event.Event, scope string, window time.Duration) (Snapshot, error) {
	if scope != ScopeHost && scope != ScopeVHost {
		return Snapshot{}, fmt.Errorf("unsupported aggregation scope %q", scope)
	}
	if window <= 0 {
		return Snapshot{}, fmt.Errorf("aggregation window must be positive")
	}
	if !value.ClientIP.IsValid() {
		return Snapshot{}, fmt.Errorf("event client address is required")
	}
	if value.OccurredAt.IsZero() {
		return Snapshot{}, fmt.Errorf("event timestamp is required")
	}

	key := aggregationKey(value, scope)
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()

	current, exists := aggregator.keys[key]
	if !exists {
		if len(aggregator.keys) >= aggregator.config.MaxTrackedKeys {
			aggregator.evictOne()
		}
		current = &state{}
		aggregator.keys[key] = current
	}
	current.events = append(current.events, value)
	slices.SortFunc(current.events, func(left, right event.Event) int {
		return left.OccurredAt.Compare(right.OccurredAt)
	})
	if len(current.events) > aggregator.config.MaxEventsPerKey {
		dropped := len(current.events) - aggregator.config.MaxEventsPerKey
		current.events = append([]event.Event(nil), current.events[dropped:]...)
		aggregator.stats.DroppedEventsTotal += uint64(dropped)
	}
	if value.OccurredAt.After(current.lastSeen) {
		current.lastSeen = value.OccurredAt
	}
	aggregator.stats.TrackedKeys = len(aggregator.keys)
	return aggregator.snapshot(key, current, value, window), nil
}

// Expire removes keys inactive at or before now-window.
func (aggregator *Aggregator) Expire(now time.Time, window time.Duration) int {
	if window <= 0 {
		return 0
	}
	cutoff := now.Add(-window)
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	removed := 0
	for key, current := range aggregator.keys {
		if !current.lastSeen.After(cutoff) {
			delete(aggregator.keys, key)
			removed++
		}
	}
	aggregator.stats.TrackedKeys = len(aggregator.keys)
	return removed
}

// Stats returns current bounded aggregation pressure.
func (aggregator *Aggregator) Stats() Stats {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	return aggregator.stats
}

func (aggregator *Aggregator) snapshot(key key, current *state, currentEvent event.Event, window time.Duration) Snapshot {
	at := currentEvent.OccurredAt
	snapshot := Snapshot{
		SourceID:     currentEvent.SourceID,
		Scope:        key.scope,
		VHost:        key.vhost,
		ClientIP:     key.clientIP,
		Window:       window,
		OccurredAt:   at,
		StatusCounts: make(map[int]int),
		MethodCounts: make(map[string]int),
	}
	pathSet := make(map[string]struct{}, aggregator.config.MaxPathsPerSnapshot)
	start := at.Add(-window)
	for _, value := range current.events {
		if !value.OccurredAt.After(start) || value.OccurredAt.After(at) {
			continue
		}
		snapshot.RequestCount++
		snapshot.StatusCounts[value.Status]++
		snapshot.MethodCounts[value.Method]++
		if value.ConnectionRequests > snapshot.ConnectionRequestMax {
			snapshot.ConnectionRequestMax = value.ConnectionRequests
		}
		if _, exists := pathSet[value.URIPath]; exists {
			continue
		}
		if len(pathSet) >= aggregator.config.MaxPathsPerSnapshot {
			snapshot.PathLimitReached = true
			continue
		}
		pathSet[value.URIPath] = struct{}{}
	}
	snapshot.UniquePaths = len(pathSet)
	return snapshot
}

func (aggregator *Aggregator) evictOne() {
	var candidate key
	var candidateState *state
	for currentKey, currentState := range aggregator.keys {
		if candidateState == nil || currentState.lastSeen.Before(candidateState.lastSeen) || (currentState.lastSeen.Equal(candidateState.lastSeen) && compareKeys(currentKey, candidate) < 0) {
			candidate = currentKey
			candidateState = currentState
		}
	}
	delete(aggregator.keys, candidate)
	aggregator.stats.EvictedKeysTotal++
}

func aggregationKey(value event.Event, scope string) key {
	vhost := ""
	if scope == ScopeVHost {
		vhost = value.VHost
	}
	return key{scope: scope, vhost: vhost, clientIP: value.ClientIP.String()}
}

func compareKeys(left, right key) int {
	for _, result := range []int{
		cmp.Compare(left.scope, right.scope),
		cmp.Compare(left.vhost, right.vhost),
		cmp.Compare(left.clientIP, right.clientIP),
	} {
		if result != 0 {
			return result
		}
	}
	return 0
}
