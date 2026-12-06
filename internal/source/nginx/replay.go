package nginx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/event"
	"github.com/nginx-guard/nginx-guard/internal/source"
)

// ReplayResult summarizes bounded offline parsing of a JSONL stream.
type ReplayResult struct {
	ReadRecords      uint64            `json:"read_records"`
	AcceptedEvents   uint64            `json:"accepted_events"`
	OversizedRecords uint64            `json:"oversized_records"`
	InvalidByCode    map[string]uint64 `json:"invalid_by_code"`
}

// Replay reads JSONL records through the same parser used by live sources.
func Replay(ctx context.Context, reader io.Reader, parser *Parser, maxRecordBytes int, emit func(event.Event) error) (ReplayResult, error) {
	if maxRecordBytes <= 0 {
		return ReplayResult{}, errors.New("maximum record size must be positive")
	}
	result := ReplayResult{InvalidByCode: make(map[string]uint64)}
	bufferedReader := bufio.NewReaderSize(reader, min(maxRecordBytes+1, 64<<10))
	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		line, oversized, err := readReplayLine(bufferedReader, maxRecordBytes)
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			return result, fmt.Errorf("read replay input: %w", err)
		}
		result.ReadRecords++
		if oversized {
			result.OversizedRecords++
			continue
		}
		parsed, err := parser.Parse(source.Record{Line: line, ReceivedAt: time.Now().UTC()})
		if err != nil {
			result.InvalidByCode[ErrorCode(err)]++
			continue
		}
		parsed.ReceivedAt = parsed.OccurredAt
		parsed.IngestionLag = 0
		if err := emit(parsed); err != nil {
			return result, fmt.Errorf("emit replay event: %w", err)
		}
		result.AcceptedEvents++
	}
}

func readReplayLine(reader *bufio.Reader, maximum int) ([]byte, bool, error) {
	line := make([]byte, 0, min(maximum, 64<<10))
	oversized := false
	for {
		fragment, err := reader.ReadSlice('\n')
		if !oversized && len(line)+len(fragment) <= maximum+1 {
			line = append(line, fragment...)
		} else {
			oversized = true
		}
		if err == nil {
			return bytes.TrimSuffix(line, []byte{'\n'}), oversized, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(fragment) == 0 && len(line) == 0 && !oversized {
				return nil, false, io.EOF
			}
			return line, oversized, nil
		}
		return nil, false, err
	}
}
