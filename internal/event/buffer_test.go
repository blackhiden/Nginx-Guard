package event

import (
	"testing"
	"time"
)

func TestBufferRetainsBoundedNewestEvents(t *testing.T) {
	t.Parallel()

	buffer := NewBuffer(2)
	buffer.Add(Event{SourceID: "one", OccurredAt: time.Unix(1, 0)})
	buffer.Add(Event{SourceID: "two", OccurredAt: time.Unix(2, 0)})
	buffer.Add(Event{SourceID: "one", OccurredAt: time.Unix(3, 0)})

	snapshot := buffer.Snapshot("", 10)
	if len(snapshot) != 2 || snapshot[0].OccurredAt.Unix() != 3 || snapshot[1].OccurredAt.Unix() != 2 {
		t.Fatalf("Snapshot() = %#v, want newest two events", snapshot)
	}
	filtered := buffer.Snapshot("one", 10)
	if len(filtered) != 1 || filtered[0].OccurredAt.Unix() != 3 {
		t.Fatalf("filtered Snapshot() = %#v, want newest one event", filtered)
	}
}
