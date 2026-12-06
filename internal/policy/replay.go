package policy

import (
	"context"
	"fmt"
	"io"

	"github.com/nginx-guard/nginx-guard/internal/event"
	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
)

// ReplayResult contains parser accounting and bounded decision output.
type ReplayResult struct {
	Parse     nginxsource.ReplayResult `json:"parse"`
	Decisions []Decision               `json:"decisions"`
}

// Replay parses JSONL with the live parser and evaluates each accepted event.
func Replay(ctx context.Context, reader io.Reader, parser *nginxsource.Parser, maxRecordBytes, decisionLimit int, evaluator *Evaluator) (ReplayResult, error) {
	if decisionLimit <= 0 {
		return ReplayResult{}, fmt.Errorf("decision limit must be positive")
	}
	result := ReplayResult{Decisions: make([]Decision, 0, decisionLimit)}
	parseResult, err := nginxsource.Replay(ctx, reader, parser, maxRecordBytes, func(value event.Event) error {
		decision, evaluateErr := evaluator.Evaluate(value)
		if evaluateErr != nil {
			return evaluateErr
		}
		if len(result.Decisions) < decisionLimit {
			result.Decisions = append(result.Decisions, decision)
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	result.Parse = parseResult
	return result, nil
}
