package policy

import (
	"context"
	"strings"
	"testing"

	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
)

func TestCalibrateCountsAllDecisionsWithoutRetainingRecords(t *testing.T) {
	t.Parallel()

	document := testDocument()
	document.Rules.Signals.RequestRate.Threshold = 2
	document.Rules.Decision = Thresholds{ObserveScore: 20, RecommendationScore: 20}
	evaluator, err := NewEvaluator(document)
	if err != nil {
		t.Fatal(err)
	}
	parser, err := nginxsource.NewParser("calibration", "")
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"time":"2026-12-06T10:00:00Z","client_ip":"203.0.113.9","peer_ip":"-","server_name":"api.example","method":"GET","uri":"/one","status":200}`,
		`{"time":"2026-12-06T10:00:01Z","client_ip":"203.0.113.9","peer_ip":"-","server_name":"api.example","method":"GET","uri":"/two","status":200}`,
		`invalid`,
	}, "\n") + "\n"

	result, err := Calibrate(context.Background(), strings.NewReader(input), parser, 1024, evaluator)
	if err != nil {
		t.Fatal(err)
	}
	if result.Parse.AcceptedEvents != 2 || result.Parse.InvalidByCode[nginxsource.ErrorInvalidJSON] != 1 {
		t.Fatalf("parse result = %#v", result.Parse)
	}
	if result.DecisionsTotal != 2 || result.Actions[ActionAllow] != 1 || result.Actions[ActionRecommendBlock] != 1 {
		t.Fatalf("calibration result = %#v", result)
	}
	if result.Reasons[ReasonNoThreshold] != 1 || result.Reasons[ReasonRecommendationThreshold] != 1 {
		t.Fatalf("reason counts = %#v", result.Reasons)
	}
	if result.Recommendations() != 1 || result.RecommendationRate() != 0.5 {
		t.Fatalf("recommendations=%d rate=%f, want 1 and 0.5", result.Recommendations(), result.RecommendationRate())
	}
}

func TestCalibrateRejectsNilEvaluator(t *testing.T) {
	t.Parallel()

	parser, err := nginxsource.NewParser("calibration", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Calibrate(context.Background(), strings.NewReader(""), parser, 1024, nil); err == nil {
		t.Fatal("Calibrate() succeeded without an evaluator")
	}
}
