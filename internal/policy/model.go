// Package policy loads and evaluates bounded observe-only detection policies.
package policy

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	ActionAllow          = "allow"
	ActionObserve        = "observe"
	ActionRecommendBlock = "recommend_block"

	ReasonNoThreshold             = "no_policy_threshold_met"
	ReasonObserveThreshold        = "observe_threshold_met"
	ReasonRecommendationThreshold = "recommendation_threshold_met"
)

// Document is one operator-managed policy document.
type Document struct {
	ID      string           `yaml:"id" json:"id"`
	Version int              `yaml:"version" json:"version"`
	Limits  Limits           `yaml:"limits" json:"limits"`
	Rules   Rules            `yaml:"rules" json:"rules"`
	VHosts  map[string]Rules `yaml:"vhosts" json:"vhosts,omitempty"`
}

// Limits bounds per-policy in-memory aggregation.
type Limits struct {
	MaxTrackedKeys  int `yaml:"max_tracked_keys" json:"max_tracked_keys"`
	MaxEventsPerKey int `yaml:"max_events_per_key" json:"max_events_per_key"`
	MaxPaths        int `yaml:"max_paths" json:"max_paths"`
}

// Rules configures signals and thresholds for one host or vhost scope.
type Rules struct {
	Scope    string        `yaml:"scope" json:"scope"`
	Window   time.Duration `yaml:"window" json:"window"`
	Signals  Signals       `yaml:"signals" json:"signals"`
	Decision Thresholds    `yaml:"decision" json:"decision"`
}

// Signals configures the supported M2 detector inputs.
type Signals struct {
	RequestRate     *CountSignal   `yaml:"request_rate" json:"request_rate,omitempty"`
	StatusRatios    []StatusSignal `yaml:"status_ratios" json:"status_ratios,omitempty"`
	PathDiversity   *CountSignal   `yaml:"path_diversity" json:"path_diversity,omitempty"`
	MethodBursts    []MethodSignal `yaml:"method_bursts" json:"method_bursts,omitempty"`
	ConnectionBurst *CountSignal   `yaml:"connection_burst" json:"connection_burst,omitempty"`
}

// CountSignal defines an integer threshold and its weighted contribution.
type CountSignal struct {
	Threshold int `yaml:"threshold" json:"threshold"`
	Weight    int `yaml:"weight" json:"weight"`
}

// StatusSignal defines one selected status-code ratio threshold.
type StatusSignal struct {
	Status    int     `yaml:"status" json:"status"`
	Threshold float64 `yaml:"threshold" json:"threshold"`
	Weight    int     `yaml:"weight" json:"weight"`
}

// MethodSignal defines a method-specific request-count threshold.
type MethodSignal struct {
	Method    string `yaml:"method" json:"method"`
	Threshold int    `yaml:"threshold" json:"threshold"`
	Weight    int    `yaml:"weight" json:"weight"`
}

// Thresholds converts weighted signals into observe-only actions.
type Thresholds struct {
	ObserveScore           int  `yaml:"observe_score" json:"observe_score"`
	RecommendationScore    int  `yaml:"recommendation_score" json:"recommendation_score"`
	RequireMultipleSignals bool `yaml:"require_multiple_signals" json:"require_multiple_signals"`
}

// DefaultDocument provides conservative M2 observe/recommendation behavior.
func DefaultDocument() Document {
	return Document{
		ID:      "m2-observe-default",
		Version: 1,
		Limits:  Limits{MaxTrackedKeys: 10_000, MaxEventsPerKey: 10_000, MaxPaths: 256},
		Rules: Rules{
			Scope:  "host",
			Window: time.Minute,
			Signals: Signals{
				RequestRate:   &CountSignal{Threshold: 180, Weight: 30},
				StatusRatios:  []StatusSignal{{Status: 401, Threshold: 0.5, Weight: 25}, {Status: 403, Threshold: 0.5, Weight: 25}, {Status: 404, Threshold: 0.5, Weight: 25}, {Status: 429, Threshold: 0.25, Weight: 10}},
				PathDiversity: &CountSignal{Threshold: 25, Weight: 25},
			},
			Decision: Thresholds{ObserveScore: 25, RecommendationScore: 70, RequireMultipleSignals: true},
		},
	}
}

// Validate rejects unsafe or ambiguous policy definitions before activation.
func (document Document) Validate() error {
	var problems []error
	if strings.TrimSpace(document.ID) == "" || len(document.ID) > 128 {
		problems = append(problems, errors.New("policy id must be between 1 and 128 characters"))
	}
	if document.Version <= 0 {
		problems = append(problems, errors.New("policy version must be positive"))
	}
	if document.Limits.MaxTrackedKeys <= 0 || document.Limits.MaxTrackedKeys > 1_000_000 {
		problems = append(problems, errors.New("policy limits.max_tracked_keys must be between 1 and 1000000"))
	}
	if document.Limits.MaxEventsPerKey <= 0 || document.Limits.MaxEventsPerKey > 100_000 {
		problems = append(problems, errors.New("policy limits.max_events_per_key must be between 1 and 100000"))
	}
	if document.Limits.MaxPaths <= 0 || document.Limits.MaxPaths > 10_000 {
		problems = append(problems, errors.New("policy limits.max_paths must be between 1 and 10000"))
	}
	problems = append(problems, validateRules("rules", document.Rules))
	for vhost, rules := range document.VHosts {
		if normalized := strings.ToLower(strings.TrimSpace(vhost)); normalized == "" || normalized != vhost || len(vhost) > 253 || strings.ContainsAny(vhost, "\r\n\x00") {
			problems = append(problems, fmt.Errorf("vhosts key %q must be a lowercase safe hostname", vhost))
			continue
		}
		problems = append(problems, validateRules("vhosts."+vhost, rules))
	}
	return errors.Join(problems...)
}

func validateRules(name string, rules Rules) error {
	var problems []error
	if rules.Scope != "host" && rules.Scope != "vhost" {
		problems = append(problems, fmt.Errorf("%s.scope must be host or vhost", name))
	}
	if rules.Window < time.Second || rules.Window > time.Hour {
		problems = append(problems, fmt.Errorf("%s.window must be between 1s and 1h", name))
	}
	configuredSignals := 0
	if rules.Signals.RequestRate != nil {
		configuredSignals++
		problems = append(problems, validateCountSignal(name+".signals.request_rate", *rules.Signals.RequestRate))
	}
	if rules.Signals.PathDiversity != nil {
		configuredSignals++
		problems = append(problems, validateCountSignal(name+".signals.path_diversity", *rules.Signals.PathDiversity))
	}
	if rules.Signals.ConnectionBurst != nil {
		configuredSignals++
		problems = append(problems, validateCountSignal(name+".signals.connection_burst", *rules.Signals.ConnectionBurst))
	}
	seenStatuses := make(map[int]struct{}, len(rules.Signals.StatusRatios))
	for index, signal := range rules.Signals.StatusRatios {
		configuredSignals++
		if signal.Status != 401 && signal.Status != 403 && signal.Status != 404 && signal.Status != 429 {
			problems = append(problems, fmt.Errorf("%s.signals.status_ratios[%d].status must be 401, 403, 404, or 429", name, index))
		}
		if _, exists := seenStatuses[signal.Status]; exists {
			problems = append(problems, fmt.Errorf("%s.signals.status_ratios[%d].status is duplicated", name, index))
		}
		seenStatuses[signal.Status] = struct{}{}
		if signal.Threshold <= 0 || signal.Threshold > 1 || signal.Weight <= 0 || signal.Weight > 100 {
			problems = append(problems, fmt.Errorf("%s.signals.status_ratios[%d] has invalid threshold or weight", name, index))
		}
	}
	seenMethods := make(map[string]struct{}, len(rules.Signals.MethodBursts))
	for index, signal := range rules.Signals.MethodBursts {
		configuredSignals++
		if strings.TrimSpace(signal.Method) == "" || signal.Method != strings.ToUpper(signal.Method) || len(signal.Method) > 32 {
			problems = append(problems, fmt.Errorf("%s.signals.method_bursts[%d].method must be an uppercase HTTP method", name, index))
		}
		if _, exists := seenMethods[signal.Method]; exists {
			problems = append(problems, fmt.Errorf("%s.signals.method_bursts[%d].method is duplicated", name, index))
		}
		seenMethods[signal.Method] = struct{}{}
		problems = append(problems, validateCountSignal(fmt.Sprintf("%s.signals.method_bursts[%d]", name, index), CountSignal{Threshold: signal.Threshold, Weight: signal.Weight}))
	}
	if configuredSignals == 0 {
		problems = append(problems, fmt.Errorf("%s must configure at least one signal", name))
	}
	if rules.Decision.ObserveScore <= 0 || rules.Decision.RecommendationScore < rules.Decision.ObserveScore {
		problems = append(problems, fmt.Errorf("%s.decision recommendation_score must be at least observe_score and both must be positive", name))
	}
	return errors.Join(problems...)
}

func validateCountSignal(name string, signal CountSignal) error {
	if signal.Threshold <= 0 || signal.Weight <= 0 || signal.Weight > 100 {
		return fmt.Errorf("%s threshold must be positive and weight must be between 1 and 100", name)
	}
	return nil
}
