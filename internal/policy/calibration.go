package policy

import (
	"context"
	"fmt"
	"io"

	"github.com/nginx-guard/nginx-guard/internal/event"
	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
)

// CalibrationResult summarizes every decision from an offline policy replay.
// It retains only aggregate counts, never raw input records or decisions.
type CalibrationResult struct {
	Parse          nginxsource.ReplayResult `json:"parse"`
	DecisionsTotal uint64                   `json:"decisions_total"`
	Actions        map[string]uint64        `json:"actions"`
	Reasons        map[string]uint64        `json:"reasons"`
}

// Recommendations returns the number of observe-only block recommendations.
func (result CalibrationResult) Recommendations() uint64 {
	return result.Actions[ActionRecommendBlock]
}

// RecommendationRate returns recommendations as a fraction of evaluated events.
func (result CalibrationResult) RecommendationRate() float64 {
	if result.DecisionsTotal == 0 {
		return 0
	}
	return float64(result.Recommendations()) / float64(result.DecisionsTotal)
}

// Calibrate parses JSONL with the live parser and aggregates all policy outcomes.
func Calibrate(ctx context.Context, reader io.Reader, parser *nginxsource.Parser, maxRecordBytes int, evaluator *Evaluator) (CalibrationResult, error) {
	if evaluator == nil {
		return CalibrationResult{}, fmt.Errorf("policy evaluator is required")
	}
	result := CalibrationResult{
		Actions: make(map[string]uint64),
		Reasons: make(map[string]uint64),
	}
	parseResult, err := nginxsource.Replay(ctx, reader, parser, maxRecordBytes, func(value event.Event) error {
		decision, evaluateErr := evaluator.Evaluate(value)
		if evaluateErr != nil {
			return evaluateErr
		}
		result.DecisionsTotal++
		result.Actions[decision.Action]++
		result.Reasons[decision.ReasonCode]++
		return nil
	})
	if err != nil {
		return result, err
	}
	result.Parse = parseResult
	return result, nil
}
