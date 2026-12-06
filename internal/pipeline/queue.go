// Package pipeline provides bounded nonblocking ingestion queues.
package pipeline

import (
	"sync/atomic"

	"github.com/nginx-guard/nginx-guard/internal/source"
)

// Queue is a bounded nonblocking record queue.
type Queue struct {
	records chan source.Record
	dropped atomic.Uint64
}

// NewQueue creates a queue with a validated positive capacity.
func NewQueue(capacity int) *Queue {
	return &Queue{records: make(chan source.Record, capacity)}
}

// Offer enqueues a record without blocking. It returns false when the queue is full.
func (queue *Queue) Offer(record source.Record) bool {
	select {
	case queue.records <- record:
		return true
	default:
		queue.dropped.Add(1)
		return false
	}
}

// Records returns the receive-only record channel.
func (queue *Queue) Records() <-chan source.Record {
	return queue.records
}

// Depth returns the current bounded queue depth.
func (queue *Queue) Depth() int {
	return len(queue.records)
}

// Capacity returns the fixed queue capacity.
func (queue *Queue) Capacity() int {
	return cap(queue.records)
}

// Dropped returns the total number of records rejected because the queue was full.
func (queue *Queue) Dropped() uint64 {
	return queue.dropped.Load()
}
