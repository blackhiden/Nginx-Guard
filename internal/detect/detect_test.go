package detect

import (
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/aggregate"
)

func TestEvaluateThresholdEdgesForEveryM2Signal(t *testing.T) {
	t.Parallel()
	snapshot := aggregate.Snapshot{
		Window:               time.Minute,
		RequestCount:         10,
		StatusCounts:         map[int]int{401: 5, 403: 5, 404: 5, 429: 2},
		MethodCounts:         map[string]int{"POST": 3},
		UniquePaths:          4,
		ConnectionRequestMax: 6,
	}
	signals := Evaluate(snapshot, Config{
		RequestRate:     CountRule{Enabled: true, Threshold: 10, Weight: 1},
		StatusRatios:    []RatioRule{{Status: 401, Threshold: 0.5, Weight: 1}, {Status: 403, Threshold: 0.5, Weight: 1}, {Status: 404, Threshold: 0.5, Weight: 1}, {Status: 429, Threshold: 0.2, Weight: 1}},
		PathDiversity:   CountRule{Enabled: true, Threshold: 4, Weight: 1},
		MethodBursts:    []MethodRule{{Method: "POST", Threshold: 3, Weight: 1}},
		ConnectionBurst: CountRule{Enabled: true, Threshold: 6, Weight: 1},
	})
	if len(signals) != 8 {
		t.Fatalf("Evaluate() returned %d signals, want 8: %#v", len(signals), signals)
	}
	for index := 1; index < len(signals); index++ {
		if signals[index-1].Code >= signals[index].Code {
			t.Fatalf("signals are not stably sorted: %#v", signals)
		}
	}
	below := snapshot
	below.RequestCount = 9
	below.StatusCounts = map[int]int{401: 4}
	below.UniquePaths = 3
	below.MethodCounts = map[string]int{"POST": 2}
	below.ConnectionRequestMax = 5
	if got := Evaluate(below, Config{RequestRate: CountRule{Enabled: true, Threshold: 10}, StatusRatios: []RatioRule{{Status: 401, Threshold: 0.5}}, PathDiversity: CountRule{Enabled: true, Threshold: 4}, MethodBursts: []MethodRule{{Method: "POST", Threshold: 3}}, ConnectionBurst: CountRule{Enabled: true, Threshold: 6}}); len(got) != 0 {
		t.Fatalf("below-threshold signals = %#v, want none", got)
	}
}
