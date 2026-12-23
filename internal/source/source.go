// Package source defines bounded raw-record contracts for source adapters.
package source

import "time"

// Record is an ephemeral complete source line awaiting parsing. It must not be persisted raw.
type Record struct {
	SourceID   string
	Line       []byte
	ReceivedAt time.Time
}

// Health is a source adapter health snapshot with bounded counters.
type Health struct {
	SourceID         string
	State            string
	Offset           int64
	FileIdentity     string
	RotationsTotal   uint64
	TruncationsTotal uint64
	ReadErrorsTotal  uint64
	OversizedTotal   uint64
	DroppedTotal     uint64
	LastErrorCode    string
	LastErrorDetail  string
	LastErrorAt      time.Time
}

// Emit accepts a source record. A false result means the bounded consumer dropped it.
type Emit func(Record) bool

// Report receives source-health snapshots. It must return promptly.
type Report func(Health)
