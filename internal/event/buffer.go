package event

import "sync"

// Buffer retains a bounded ordered snapshot of canonical events.
type Buffer struct {
	mu       sync.RWMutex
	events   []Event
	next     int
	full     bool
	capacity int
}

// NewBuffer creates a fixed-capacity event buffer.
func NewBuffer(capacity int) *Buffer {
	return &Buffer{events: make([]Event, capacity), capacity: capacity}
}

// Add stores an event, overwriting the oldest event after reaching capacity.
func (buffer *Buffer) Add(value Event) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()

	buffer.events[buffer.next] = value
	buffer.next = (buffer.next + 1) % buffer.capacity
	if buffer.next == 0 {
		buffer.full = true
	}
}

// Snapshot returns the newest matching events first and applies a caller-supplied bound.
func (buffer *Buffer) Snapshot(sourceID string, limit int) []Event {
	buffer.mu.RLock()
	defer buffer.mu.RUnlock()

	count := buffer.next
	if buffer.full {
		count = buffer.capacity
	}
	result := make([]Event, 0, min(limit, count))
	for offset := 0; offset < count && len(result) < limit; offset++ {
		index := buffer.next - 1 - offset
		if index < 0 {
			index += buffer.capacity
		}
		value := buffer.events[index]
		if sourceID == "" || value.SourceID == sourceID {
			result = append(result, value)
		}
	}
	return result
}
