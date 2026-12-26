package policy

import (
	"fmt"
	"sync"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/aggregate"
	"github.com/nginx-guard/nginx-guard/internal/detect"
	"github.com/nginx-guard/nginx-guard/internal/event"
)

// Decision contains an explainable observe-only policy outcome.
type Decision struct {
	ID                string          `json:"id,omitempty"`
	Mode              string          `json:"mode,omitempty"`
	OccurredAt        time.Time       `json:"occurred_at"`
	PolicyID          string          `json:"policy_id"`
	PolicyVersion     int             `json:"policy_version"`
	SourceID          string          `json:"source_id"`
	VHost             string          `json:"vhost,omitempty"`
	Scope             string          `json:"scope"`
	ClientIP          string          `json:"client_ip"`
	PeerIP            string          `json:"peer_ip,omitempty"`
	Action            string          `json:"action"`
	Score             int             `json:"score"`
	ReasonCode        string          `json:"reason_code"`
	Explanation       string          `json:"explanation"`
	Signals           []detect.Signal `json:"signals"`
	ThreatMatches     []ThreatMatch   `json:"threat_matches,omitempty"`
	AIAdviceStatus    string          `json:"ai_advice_status,omitempty"`
	AIAdvice          string          `json:"ai_advice,omitempty"`
	AIAdviceErrorCode string          `json:"ai_advice_error_code,omitempty"`
}

// ThreatMatch is informational enrichment and never changes policy scoring.
type ThreatMatch struct {
	Source    string    `json:"source"`
	Indicator string    `json:"indicator"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Evaluator owns bounded aggregation state and evaluates one immutable policy document.
type Evaluator struct {
	document   Document
	aggregator *aggregate.Aggregator
}

// NewEvaluator creates an evaluator for a validated policy document.
func NewEvaluator(document Document) (*Evaluator, error) {
	if err := document.Validate(); err != nil {
		return nil, err
	}
	aggregator, err := aggregate.New(aggregate.Config{
		MaxTrackedKeys:      document.Limits.MaxTrackedKeys,
		MaxEventsPerKey:     document.Limits.MaxEventsPerKey,
		MaxPathsPerSnapshot: document.Limits.MaxPaths,
	})
	if err != nil {
		return nil, fmt.Errorf("create policy aggregator: %w", err)
	}
	return &Evaluator{document: document, aggregator: aggregator}, nil
}

// Evaluate updates the selected policy scope and returns a deterministic decision.
func (evaluator *Evaluator) Evaluate(value event.Event) (Decision, error) {
	rules := evaluator.rulesFor(value.VHost)
	snapshot, err := evaluator.aggregator.Add(value, rules.Scope, rules.Window)
	if err != nil {
		return Decision{}, err
	}
	signals := detect.Evaluate(snapshot, detectorConfig(rules))
	decision := Decision{
		OccurredAt:    value.OccurredAt,
		PolicyID:      evaluator.document.ID,
		PolicyVersion: evaluator.document.Version,
		SourceID:      value.SourceID,
		VHost:         value.VHost,
		Scope:         rules.Scope,
		ClientIP:      value.ClientIP.String(),
		Action:        ActionAllow,
		ReasonCode:    ReasonNoThreshold,
		Explanation:   "No configured policy threshold was met.",
		Signals:       signals,
	}
	if value.PeerIP.IsValid() {
		decision.PeerIP = value.PeerIP.String()
	}
	for _, signal := range signals {
		decision.Score += signal.Weight
	}
	if decision.Score >= rules.Decision.RecommendationScore && (!rules.Decision.RequireMultipleSignals || len(signals) >= 2) {
		decision.Action = ActionRecommendBlock
		decision.ReasonCode = ReasonRecommendationThreshold
		decision.Explanation = "Signals reached the recommendation threshold; observe mode records a recommendation only."
		return decision, nil
	}
	if decision.Score >= rules.Decision.ObserveScore {
		decision.Action = ActionObserve
		decision.ReasonCode = ReasonObserveThreshold
		decision.Explanation = "Signals reached the observe threshold; no enforcement is available in this milestone."
	}
	return decision, nil
}

// Expire releases inactive aggregation keys using the largest configured window.
func (evaluator *Evaluator) Expire(now time.Time) int {
	maxWindow := evaluator.document.Rules.Window
	for _, rules := range evaluator.document.VHosts {
		if rules.Window > maxWindow {
			maxWindow = rules.Window
		}
	}
	return evaluator.aggregator.Expire(now, maxWindow)
}

// Stats exposes bounded aggregation pressure.
func (evaluator *Evaluator) Stats() aggregate.Stats {
	return evaluator.aggregator.Stats()
}

// Document returns the active immutable policy document.
func (evaluator *Evaluator) Document() Document {
	return evaluator.document
}

func (evaluator *Evaluator) rulesFor(vhost string) Rules {
	if rules, exists := evaluator.document.VHosts[vhost]; exists {
		return rules
	}
	return evaluator.document.Rules
}

func detectorConfig(rules Rules) detect.Config {
	configuration := detect.Config{}
	if rules.Signals.RequestRate != nil {
		configuration.RequestRate = detect.CountRule{Enabled: true, Threshold: rules.Signals.RequestRate.Threshold, Weight: rules.Signals.RequestRate.Weight}
	}
	if rules.Signals.PathDiversity != nil {
		configuration.PathDiversity = detect.CountRule{Enabled: true, Threshold: rules.Signals.PathDiversity.Threshold, Weight: rules.Signals.PathDiversity.Weight}
	}
	if rules.Signals.ConnectionBurst != nil {
		configuration.ConnectionBurst = detect.CountRule{Enabled: true, Threshold: rules.Signals.ConnectionBurst.Threshold, Weight: rules.Signals.ConnectionBurst.Weight}
	}
	for _, signal := range rules.Signals.StatusRatios {
		configuration.StatusRatios = append(configuration.StatusRatios, detect.RatioRule{Status: signal.Status, Threshold: signal.Threshold, Weight: signal.Weight})
	}
	for _, signal := range rules.Signals.MethodBursts {
		configuration.MethodBursts = append(configuration.MethodBursts, detect.MethodRule{Method: signal.Method, Threshold: signal.Threshold, Weight: signal.Weight})
	}
	return configuration
}

// Buffer retains a fixed number of newest decisions.
type Buffer struct {
	mu       sync.RWMutex
	values   []Decision
	next     int
	full     bool
	capacity int
}

// NewBuffer creates a fixed-capacity decision buffer.
func NewBuffer(capacity int) *Buffer {
	return &Buffer{values: make([]Decision, capacity), capacity: capacity}
}

// Add stores a decision, evicting the oldest after capacity is reached.
func (buffer *Buffer) Add(value Decision) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	buffer.values[buffer.next] = value
	buffer.next = (buffer.next + 1) % buffer.capacity
	if buffer.next == 0 {
		buffer.full = true
	}
}

// Snapshot returns newest matching decisions first with a caller-supplied bound.
func (buffer *Buffer) Snapshot(filter Filter) []Decision {
	buffer.mu.RLock()
	defer buffer.mu.RUnlock()
	count := buffer.next
	if buffer.full {
		count = buffer.capacity
	}
	result := make([]Decision, 0, min(filter.Limit, count))
	for offset := 0; offset < count && len(result) < filter.Limit; offset++ {
		index := buffer.next - 1 - offset
		if index < 0 {
			index += buffer.capacity
		}
		value := buffer.values[index]
		if filter.SourceID != "" && value.SourceID != filter.SourceID {
			continue
		}
		if filter.ClientIP != "" && value.ClientIP != filter.ClientIP {
			continue
		}
		if filter.VHost != "" && value.VHost != filter.VHost {
			continue
		}
		if filter.Action != "" && value.Action != filter.Action {
			continue
		}
		result = append(result, value)
	}
	return result
}

// UpdateAIAdvice replaces the advisory AI fields for one retained decision.
// It reports false when the decision has already been evicted.
func (buffer *Buffer) UpdateAIAdvice(id, status, advice, errorCode string) bool {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	count := buffer.next
	if buffer.full {
		count = buffer.capacity
	}
	for offset := 0; offset < count; offset++ {
		index := buffer.next - 1 - offset
		if index < 0 {
			index += buffer.capacity
		}
		if buffer.values[index].ID == id {
			buffer.values[index].AIAdviceStatus = status
			buffer.values[index].AIAdvice = advice
			buffer.values[index].AIAdviceErrorCode = errorCode
			return true
		}
	}
	return false
}

// Filter constrains a bounded recent decision snapshot.
type Filter struct {
	SourceID string
	ClientIP string
	VHost    string
	Action   string
	Limit    int
}
