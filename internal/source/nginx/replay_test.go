package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/event"
)

func TestReplayUsesParserAndContinuesAfterInvalidRecords(t *testing.T) {
	t.Parallel()

	contents, err := os.ReadFile(filepath.Join("testdata", "mixed.jsonl"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	parser, err := NewParser("replay", "")
	if err != nil {
		t.Fatalf("NewParser() returned an error: %v", err)
	}
	var events []event.Event
	result, err := Replay(context.Background(), strings.NewReader(string(contents)), parser, 1024, func(value event.Event) error {
		events = append(events, value)
		return nil
	})
	if err != nil {
		t.Fatalf("Replay() returned an error: %v", err)
	}
	if result.ReadRecords != 4 || result.AcceptedEvents != 2 || len(events) != 2 {
		t.Fatalf("unexpected replay result: %#v, events=%d", result, len(events))
	}
	if result.InvalidByCode[ErrorInvalidJSON] != 1 || result.InvalidByCode[ErrorInvalidStatus] != 1 {
		t.Fatalf("unexpected invalid counts: %#v", result.InvalidByCode)
	}
	if events[0].IngestionLag != 0 || !events[0].ReceivedAt.Equal(events[0].OccurredAt) {
		t.Fatalf("replay event has live-ingestion timestamps: %#v", events[0])
	}
}

func TestReplayDiscardsOversizedRecordAndContinues(t *testing.T) {
	t.Parallel()

	parser, err := NewParser("replay", "")
	if err != nil {
		t.Fatalf("NewParser() returned an error: %v", err)
	}
	valid := `{"time":"2026-12-06T06:00:00Z","client_ip":"203.0.113.10","peer_ip":"-","method":"GET","uri":"/","status":200}`
	input := strings.Repeat("x", 1025) + "\n" + valid + "\n"
	result, err := Replay(context.Background(), strings.NewReader(input), parser, 1024, func(event.Event) error { return nil })
	if err != nil {
		t.Fatalf("Replay() returned an error: %v", err)
	}
	if result.OversizedRecords != 1 || result.AcceptedEvents != 1 {
		t.Fatalf("unexpected replay result: %#v", result)
	}
}
