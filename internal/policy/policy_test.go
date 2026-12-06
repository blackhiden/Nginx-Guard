package policy

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/event"
	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
)

func TestEvaluatorAppliesVHostOverrideAndRecommendationThreshold(t *testing.T) {
	t.Parallel()
	document := testDocument()
	document.VHosts = map[string]Rules{"api.example": {
		Scope: "vhost", Window: time.Minute,
		Signals:  Signals{RequestRate: &CountSignal{Threshold: 2, Weight: 40}},
		Decision: Thresholds{ObserveScore: 40, RecommendationScore: 40},
	}}
	evaluator, err := NewEvaluator(document)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	first, err := evaluator.Evaluate(policyEvent(base, "api.example", "/a"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := evaluator.Evaluate(policyEvent(base.Add(time.Second), "api.example", "/b"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Action != ActionAllow || second.Action != ActionRecommendBlock || second.Scope != "vhost" || second.Score != 40 {
		t.Fatalf("decisions = %#v, %#v", first, second)
	}
}

func TestEvaluatorRequiresMultipleSignalsForRecommendation(t *testing.T) {
	t.Parallel()
	document := testDocument()
	document.Rules.Decision = Thresholds{ObserveScore: 20, RecommendationScore: 20, RequireMultipleSignals: true}
	evaluator, err := NewEvaluator(document)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := evaluator.Evaluate(policyEvent(time.Now().UTC(), "", "/one"))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != ActionObserve || decision.ReasonCode != ReasonObserveThreshold {
		t.Fatalf("decision = %#v, want observe", decision)
	}
}

func TestEvaluatorHostScopeCombinesVHostsAndDecisionBufferEvictsOldest(t *testing.T) {
	t.Parallel()
	document := testDocument()
	document.Rules.Signals.RequestRate.Threshold = 2
	document.Rules.Decision = Thresholds{ObserveScore: 20, RecommendationScore: 40}
	evaluator, err := NewEvaluator(document)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	first, err := evaluator.Evaluate(policyEvent(base, "first.example", "/one"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := evaluator.Evaluate(policyEvent(base.Add(time.Second), "second.example", "/two"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Action != ActionAllow || second.Action != ActionObserve || second.Scope != "host" {
		t.Fatalf("host-scope decisions = %#v, %#v", first, second)
	}
	buffer := NewBuffer(2)
	buffer.Add(first)
	buffer.Add(second)
	third, err := evaluator.Evaluate(policyEvent(base.Add(2*time.Second), "third.example", "/three"))
	if err != nil {
		t.Fatal(err)
	}
	buffer.Add(third)
	values := buffer.Snapshot(Filter{Limit: 10})
	if len(values) != 2 || !values[0].OccurredAt.Equal(third.OccurredAt) || !values[1].OccurredAt.Equal(second.OccurredAt) {
		t.Fatalf("buffer snapshot = %#v, want newest bounded decisions", values)
	}
}

func TestReplayIsDeterministicAndContinuesAfterParserFailures(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		`{"time":"2026-12-06T10:00:00Z","client_ip":"203.0.113.9","peer_ip":"-","server_name":"api.example","method":"GET","uri":"/one","status":404}`,
		`{"time":"2026-12-06T10:00:01Z","client_ip":"203.0.113.9","peer_ip":"-","server_name":"api.example","method":"GET","uri":"/two","status":404}`,
		`invalid`,
	}, "\n") + "\n"
	parser, err := nginxsource.NewParser("replay", "")
	if err != nil {
		t.Fatal(err)
	}
	run := func() ReplayResult {
		evaluator, newErr := NewEvaluator(testDocument())
		if newErr != nil {
			t.Fatal(newErr)
		}
		result, replayErr := Replay(context.Background(), strings.NewReader(input), parser, 1024, 10, evaluator)
		if replayErr != nil {
			t.Fatal(replayErr)
		}
		return result
	}
	first, second := run(), run()
	if first.Parse.AcceptedEvents != 2 || first.Parse.InvalidByCode[nginxsource.ErrorInvalidJSON] != 1 || len(first.Decisions) != 2 {
		t.Fatalf("first replay = %#v", first)
	}
	if !reflect.DeepEqual(first.Decisions[1], second.Decisions[1]) {
		t.Fatalf("replay decisions differ: %#v != %#v", first.Decisions[1], second.Decisions[1])
	}
}

func TestParseRejectsUnknownAndUnsafePolicyFields(t *testing.T) {
	t.Parallel()
	valid := `id: test
version: 1
limits:
  max_tracked_keys: 10
  max_events_per_key: 10
  max_paths: 10
rules:
  scope: host
  window: 1m
  signals:
    request_rate: {threshold: 2, weight: 20}
  decision: {observe_score: 20, recommendation_score: 40, require_multiple_signals: false}
`
	if _, err := Parse([]byte(valid)); err != nil {
		t.Fatalf("Parse(valid) returned %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(valid, "  scope: host", "  scope: invalid", 1))); err == nil {
		t.Fatal("Parse() accepted invalid scope")
	}
	if _, err := Parse([]byte(valid + "unknown: true\n")); err == nil {
		t.Fatal("Parse() accepted unknown field")
	}
}

func testDocument() Document {
	return Document{
		ID: "test", Version: 1,
		Limits: Limits{MaxTrackedKeys: 10, MaxEventsPerKey: 10, MaxPaths: 10},
		Rules: Rules{
			Scope: "host", Window: time.Minute,
			Signals:  Signals{RequestRate: &CountSignal{Threshold: 1, Weight: 20}},
			Decision: Thresholds{ObserveScore: 20, RecommendationScore: 40},
		},
	}
}

func policyEvent(at time.Time, vhost, path string) event.Event {
	return event.Event{OccurredAt: at, SourceID: "nginx-main", VHost: vhost, ClientIP: netip.MustParseAddr("203.0.113.20"), URIPath: path, Method: "GET", Status: 200}
}
