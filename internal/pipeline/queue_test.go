package pipeline

import (
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/source"
)

func TestQueueDropsWithoutBlockingWhenFull(t *testing.T) {
	t.Parallel()

	queue := NewQueue(1)
	if !queue.Offer(source.Record{SourceID: "one"}) {
		t.Fatal("first Offer() returned false")
	}
	if queue.Offer(source.Record{SourceID: "two"}) {
		t.Fatal("second Offer() returned true for full queue")
	}
	if queue.Depth() != 1 || queue.Dropped() != 1 {
		t.Fatalf("queue depth=%d dropped=%d, want 1/1", queue.Depth(), queue.Dropped())
	}
}
