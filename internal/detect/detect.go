// Package detect generates side-effect-free policy signals from aggregation snapshots.
package detect

import (
	"fmt"
	"sort"

	"github.com/nginx-guard/nginx-guard/internal/aggregate"
)

const (
	ReasonRequestRate     = "request_rate_exceeded"
	ReasonStatusRatio401  = "status_ratio_401_exceeded"
	ReasonStatusRatio403  = "status_ratio_403_exceeded"
	ReasonStatusRatio404  = "status_ratio_404_exceeded"
	ReasonStatusRatio429  = "status_ratio_429_exceeded"
	ReasonPathDiversity   = "path_diversity_exceeded"
	ReasonMethodBurst     = "method_burst_exceeded"
	ReasonConnectionBurst = "connection_burst_exceeded"
)

// Signal is one explainable threshold observation.
type Signal struct {
	Code        string  `json:"code"`
	Description string  `json:"description"`
	Observed    float64 `json:"observed"`
	Threshold   float64 `json:"threshold"`
	WindowMS    int64   `json:"window_ms"`
	Weight      int     `json:"weight"`
}

// Config defines one policy's enabled signals and thresholds.
type Config struct {
	RequestRate     CountRule
	StatusRatios    []RatioRule
	PathDiversity   CountRule
	MethodBursts    []MethodRule
	ConnectionBurst CountRule
}

// CountRule enables a count-based signal.
type CountRule struct {
	Enabled   bool
	Threshold int
	Weight    int
}

// RatioRule enables a status-code ratio signal.
type RatioRule struct {
	Status    int
	Threshold float64
	Weight    int
}

// MethodRule enables a method-specific count signal.
type MethodRule struct {
	Method    string
	Threshold int
	Weight    int
}

// Evaluate returns active signals in stable code order.
func Evaluate(snapshot aggregate.Snapshot, configuration Config) []Signal {
	signals := make([]Signal, 0, 1+len(configuration.StatusRatios)+len(configuration.MethodBursts)+2)
	windowMS := snapshot.Window.Milliseconds()
	if rule := configuration.RequestRate; rule.Enabled && snapshot.RequestCount >= rule.Threshold {
		signals = append(signals, countSignal(ReasonRequestRate, "Request rate exceeded the configured threshold.", snapshot.RequestCount, rule, windowMS))
	}
	for _, rule := range configuration.StatusRatios {
		if snapshot.RequestCount == 0 || rule.Threshold <= 0 {
			continue
		}
		ratio := float64(snapshot.StatusCounts[rule.Status]) / float64(snapshot.RequestCount)
		if ratio >= rule.Threshold {
			signals = append(signals, Signal{
				Code:        statusReason(rule.Status),
				Description: fmt.Sprintf("HTTP %d response ratio exceeded the configured threshold.", rule.Status),
				Observed:    ratio,
				Threshold:   rule.Threshold,
				WindowMS:    windowMS,
				Weight:      rule.Weight,
			})
		}
	}
	if rule := configuration.PathDiversity; rule.Enabled && snapshot.UniquePaths >= rule.Threshold {
		signals = append(signals, countSignal(ReasonPathDiversity, "Unique path diversity exceeded the configured threshold.", snapshot.UniquePaths, rule, windowMS))
	}
	for _, rule := range configuration.MethodBursts {
		if rule.Threshold <= 0 {
			continue
		}
		if observed := snapshot.MethodCounts[rule.Method]; observed >= rule.Threshold {
			signals = append(signals, Signal{
				Code:        ReasonMethodBurst + ":" + rule.Method,
				Description: fmt.Sprintf("%s method count exceeded the configured threshold.", rule.Method),
				Observed:    float64(observed),
				Threshold:   float64(rule.Threshold),
				WindowMS:    windowMS,
				Weight:      rule.Weight,
			})
		}
	}
	if rule := configuration.ConnectionBurst; rule.Enabled && snapshot.ConnectionRequestMax >= rule.Threshold {
		signals = append(signals, countSignal(ReasonConnectionBurst, "Requests observed on one Nginx connection exceeded the configured threshold.", snapshot.ConnectionRequestMax, rule, windowMS))
	}
	sort.Slice(signals, func(left, right int) bool { return signals[left].Code < signals[right].Code })
	return signals
}

func countSignal(code, description string, observed int, rule CountRule, windowMS int64) Signal {
	return Signal{Code: code, Description: description, Observed: float64(observed), Threshold: float64(rule.Threshold), WindowMS: windowMS, Weight: rule.Weight}
}

func statusReason(status int) string {
	switch status {
	case 401:
		return ReasonStatusRatio401
	case 403:
		return ReasonStatusRatio403
	case 404:
		return ReasonStatusRatio404
	case 429:
		return ReasonStatusRatio429
	default:
		return fmt.Sprintf("status_ratio_%d_exceeded", status)
	}
}
