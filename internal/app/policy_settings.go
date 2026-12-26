package app

import (
	"reflect"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/policy"
)

// PolicySignalSettingsView is one bounded count threshold and weight.
type PolicySignalSettingsView struct {
	Threshold int `json:"threshold"`
	Weight    int `json:"weight"`
}

// PolicyStatusRatioSettingsView is one status-code ratio threshold and weight.
type PolicyStatusRatioSettingsView struct {
	Status    int     `json:"status"`
	Threshold float64 `json:"threshold"`
	Weight    int     `json:"weight"`
}

// PolicyMethodBurstSettingsView is one HTTP method burst threshold and weight.
type PolicyMethodBurstSettingsView struct {
	Method    string `json:"method"`
	Threshold int    `json:"threshold"`
	Weight    int    `json:"weight"`
}

// PolicySettingsView is the transport-safe detection policy and mitigation
// bounds view. Per-vhost overrides and policy limits are preserved from the
// stored document and reported only as a count.
type PolicySettingsView struct {
	ID                        string                          `json:"id"`
	Version                   int                             `json:"version"`
	Source                    string                          `json:"source"`
	Scope                     string                          `json:"scope"`
	WindowSeconds             int64                           `json:"window_seconds"`
	RequestRate               *PolicySignalSettingsView       `json:"request_rate,omitempty"`
	PathDiversity             *PolicySignalSettingsView       `json:"path_diversity,omitempty"`
	ConnectionBurst           *PolicySignalSettingsView       `json:"connection_burst,omitempty"`
	StatusRatios              []PolicyStatusRatioSettingsView `json:"status_ratios"`
	MethodBursts              []PolicyMethodBurstSettingsView `json:"method_bursts"`
	ObserveScore              int                             `json:"observe_score"`
	RecommendationScore       int                             `json:"recommendation_score"`
	RequireMultipleSignals    bool                            `json:"require_multiple_signals"`
	VHostOverrides            int                             `json:"vhost_overrides"`
	MinimumBanDurationSeconds int64                           `json:"minimum_ban_duration_seconds"`
	DefaultBanDurationSeconds int64                           `json:"default_ban_duration_seconds"`
	MaximumBanDurationSeconds int64                           `json:"maximum_ban_duration_seconds"`
	CooldownSeconds           int64                           `json:"cooldown_seconds"`
	MaximumActiveBans         int                             `json:"maximum_active_bans"`
}

// PolicySettingsUpdate replaces the operator-managed detection policy and
// mitigation bounds. A nil count signal disables that signal.
type PolicySettingsUpdate struct {
	Scope                     string
	WindowSeconds             int64
	RequestRate               *PolicySignalSettingsView
	PathDiversity             *PolicySignalSettingsView
	ConnectionBurst           *PolicySignalSettingsView
	StatusRatios              []PolicyStatusRatioSettingsView
	MethodBursts              []PolicyMethodBurstSettingsView
	ObserveScore              int
	RecommendationScore       int
	RequireMultipleSignals    bool
	MinimumBanDurationSeconds int64
	DefaultBanDurationSeconds int64
	MaximumBanDurationSeconds int64
	CooldownSeconds           int64
	MaximumActiveBans         int
}

func (daemon *Daemon) policyDocumentForSettings(configuration config.Config) (policy.Document, string) {
	if configuration.Policy.Rules != nil {
		return *configuration.Policy.Rules, "sqlite"
	}
	source := daemon.policySource
	if source == "" {
		source = "builtin"
	}
	return daemon.evaluator.Document(), source
}

func policySettingsView(document policy.Document, policyConfiguration config.PolicyConfig, source string) PolicySettingsView {
	view := PolicySettingsView{
		ID:                        document.ID,
		Version:                   document.Version,
		Source:                    source,
		Scope:                     document.Rules.Scope,
		WindowSeconds:             int64(document.Rules.Window.Seconds()),
		StatusRatios:              make([]PolicyStatusRatioSettingsView, 0, len(document.Rules.Signals.StatusRatios)),
		MethodBursts:              make([]PolicyMethodBurstSettingsView, 0, len(document.Rules.Signals.MethodBursts)),
		ObserveScore:              document.Rules.Decision.ObserveScore,
		RecommendationScore:       document.Rules.Decision.RecommendationScore,
		RequireMultipleSignals:    document.Rules.Decision.RequireMultipleSignals,
		VHostOverrides:            len(document.VHosts),
		MinimumBanDurationSeconds: int64(policyConfiguration.MinimumBanDuration.Seconds()),
		DefaultBanDurationSeconds: int64(policyConfiguration.DefaultBanDuration.Seconds()),
		MaximumBanDurationSeconds: int64(policyConfiguration.MaximumBanDuration.Seconds()),
		CooldownSeconds:           int64(policyConfiguration.Cooldown.Seconds()),
		MaximumActiveBans:         policyConfiguration.MaximumActiveBans,
	}
	if document.Rules.Signals.RequestRate != nil {
		view.RequestRate = &PolicySignalSettingsView{
			Threshold: document.Rules.Signals.RequestRate.Threshold,
			Weight:    document.Rules.Signals.RequestRate.Weight,
		}
	}
	if document.Rules.Signals.PathDiversity != nil {
		view.PathDiversity = &PolicySignalSettingsView{
			Threshold: document.Rules.Signals.PathDiversity.Threshold,
			Weight:    document.Rules.Signals.PathDiversity.Weight,
		}
	}
	if document.Rules.Signals.ConnectionBurst != nil {
		view.ConnectionBurst = &PolicySignalSettingsView{
			Threshold: document.Rules.Signals.ConnectionBurst.Threshold,
			Weight:    document.Rules.Signals.ConnectionBurst.Weight,
		}
	}
	for _, signal := range document.Rules.Signals.StatusRatios {
		view.StatusRatios = append(view.StatusRatios, PolicyStatusRatioSettingsView{
			Status:    signal.Status,
			Threshold: signal.Threshold,
			Weight:    signal.Weight,
		})
	}
	for _, signal := range document.Rules.Signals.MethodBursts {
		view.MethodBursts = append(view.MethodBursts, PolicyMethodBurstSettingsView{
			Method:    signal.Method,
			Threshold: signal.Threshold,
			Weight:    signal.Weight,
		})
	}
	return view
}

func applyPolicySettingsUpdate(desired *config.Config, document policy.Document, update PolicySettingsUpdate) {
	rules := policy.Rules{
		Scope:  update.Scope,
		Window: time.Duration(update.WindowSeconds) * time.Second,
		Decision: policy.Thresholds{
			ObserveScore:           update.ObserveScore,
			RecommendationScore:    update.RecommendationScore,
			RequireMultipleSignals: update.RequireMultipleSignals,
		},
	}
	if update.RequestRate != nil {
		rules.Signals.RequestRate = &policy.CountSignal{Threshold: update.RequestRate.Threshold, Weight: update.RequestRate.Weight}
	}
	if update.PathDiversity != nil {
		rules.Signals.PathDiversity = &policy.CountSignal{Threshold: update.PathDiversity.Threshold, Weight: update.PathDiversity.Weight}
	}
	if update.ConnectionBurst != nil {
		rules.Signals.ConnectionBurst = &policy.CountSignal{Threshold: update.ConnectionBurst.Threshold, Weight: update.ConnectionBurst.Weight}
	}
	for _, signal := range update.StatusRatios {
		rules.Signals.StatusRatios = append(rules.Signals.StatusRatios, policy.StatusSignal{
			Status:    signal.Status,
			Threshold: signal.Threshold,
			Weight:    signal.Weight,
		})
	}
	for _, signal := range update.MethodBursts {
		rules.Signals.MethodBursts = append(rules.Signals.MethodBursts, policy.MethodSignal{
			Method:    signal.Method,
			Threshold: signal.Threshold,
			Weight:    signal.Weight,
		})
	}
	if len(rules.Signals.StatusRatios) == 0 {
		rules.Signals.StatusRatios = nil
	}
	if len(rules.Signals.MethodBursts) == 0 {
		rules.Signals.MethodBursts = nil
	}
	if !reflect.DeepEqual(document.Rules, rules) {
		document.Version++
	}
	if document.ID == "" {
		document.ID = "web-abuse-default"
	}
	document.Rules = rules
	desired.Policy.Rules = &document
	desired.Policy.MinimumBanDuration = time.Duration(update.MinimumBanDurationSeconds) * time.Second
	desired.Policy.DefaultBanDuration = time.Duration(update.DefaultBanDurationSeconds) * time.Second
	desired.Policy.MaximumBanDuration = time.Duration(update.MaximumBanDurationSeconds) * time.Second
	desired.Policy.Cooldown = time.Duration(update.CooldownSeconds) * time.Second
	desired.Policy.MaximumActiveBans = update.MaximumActiveBans
}
